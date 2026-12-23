//! High-throughput CPU color-space conversion and box-filter downscaling (`BGRA -> NV12`,
//! `BGRA -> I420` BT.601 limited range, and `BGRA -> YUV444` BT.709) backed by a persistent
//! reusable worker pool (0 per-frame OS thread spawns) and runtime-dispatched SIMD kernels
//! (`AVX2` / `SSE4.1` on `x86_64`, `NEON` on `aarch64`, exact scalar fallback everywhere).
//!
//! All 1:1 SIMD kernels are mathematically bit-exact with the scalar BT.601 studio formula:
//! - `Y = ((66*R + 129*G + 25*B + 128) >> 8) + 16`
//! - `U = ((-38*R - 74*G + 112*B + 128) >> 8) + 128`
//! - `V = ((112*R - 94*G - 18*B + 128) >> 8) + 128`

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

// ============================================================================
// Persistent Zero-Spawn Scoped Worker Pool
// ============================================================================

struct PoolShared {
    state: Mutex<PoolState>,
    work_cv: Condvar,
    done_cv: Condvar,
    next_task: AtomicUsize,
    remaining_workers: AtomicUsize,
}

struct PoolState {
    generation: u64,
    total_tasks: usize,
    /// Type-erased `(data_ptr, call_fn)` active strictly during `parallel_for` while the calling
    /// thread blocks on `done_cv` until all participating workers finish.
    job_data: usize,
    job_fn: Option<unsafe fn(usize, usize)>,
}

struct ConvertThreadPool {
    /// Serializes concurrent `parallel_for` callers (normally only 1 encoder thread calls this).
    call_lock: Mutex<()>,
    shared: Arc<PoolShared>,
    worker_count: usize,
}

impl ConvertThreadPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<ConvertThreadPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let total_threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(1, 8);
            let worker_count = total_threads.saturating_sub(1);
            let shared = Arc::new(PoolShared {
                state: Mutex::new(PoolState {
                    generation: 0,
                    total_tasks: 0,
                    job_data: 0,
                    job_fn: None,
                }),
                work_cv: Condvar::new(),
                done_cv: Condvar::new(),
                next_task: AtomicUsize::new(0),
                remaining_workers: AtomicUsize::new(0),
            });
            for idx in 0..worker_count {
                let s = Arc::clone(&shared);
                let _ = std::thread::Builder::new()
                    .name(format!("aether-csc-{idx}"))
                    .spawn(move || worker_loop(s));
            }
            ConvertThreadPool {
                call_lock: Mutex::new(()),
                shared,
                worker_count,
            }
        })
    }

    fn total_threads(&self) -> usize {
        self.worker_count + 1
    }

    /// Executes `f(0..total_tasks)` across the persistent worker pool + calling thread, returning
    /// only after every task has completed (same lifetime safety guarantee as `std::thread::scope`,
    /// with 0 OS thread spawns per frame).
    fn parallel_for<F>(&self, total_tasks: usize, f: &F)
    where
        F: Fn(usize) + Sync,
    {
        if total_tasks == 0 {
            return;
        }
        if total_tasks == 1 || self.worker_count == 0 {
            for i in 0..total_tasks {
                f(i);
            }
            return;
        }

        unsafe fn trampoline<F: Fn(usize) + Sync>(data: usize, idx: usize) {
            let func = &*(data as *const F);
            func(idx);
        }

        let _call_guard = self.call_lock.lock().unwrap_or_else(|e| e.into_inner());
        let active_workers = self.worker_count;
        self.shared.next_task.store(0, Ordering::Relaxed);
        self.shared
            .remaining_workers
            .store(active_workers, Ordering::Release);

        {
            let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            st.total_tasks = total_tasks;
            st.job_data = (f as *const F) as usize;
            st.job_fn = Some(trampoline::<F>);
            st.generation = st.generation.wrapping_add(1);
            self.shared.work_cv.notify_all();
        }

        // Calling thread participates directly so we avoid wasting a thread wakeup & context switch.
        loop {
            let idx = self.shared.next_task.fetch_add(1, Ordering::Relaxed);
            if idx >= total_tasks {
                break;
            }
            f(idx);
        }

        // Wait strictly until all woken workers finish the current generation before `f` can drop.
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        while self.shared.remaining_workers.load(Ordering::Acquire) > 0 {
            st = self
                .shared
                .done_cv
                .wait(st)
                .unwrap_or_else(|e| e.into_inner());
        }
        st.job_fn = None;
        st.job_data = 0;
        st.total_tasks = 0;
    }
}

fn worker_loop(shared: Arc<PoolShared>) {
    let mut seen_gen = 0u64;
    loop {
        let (total_tasks, job_data, job_fn) = {
            let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            while st.generation == seen_gen {
                st = shared.work_cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            seen_gen = st.generation;
            (st.total_tasks, st.job_data, st.job_fn)
        };

        if let Some(func) = job_fn {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| loop {
                let idx = shared.next_task.fetch_add(1, Ordering::Relaxed);
                if idx >= total_tasks {
                    break;
                }
                unsafe {
                    func(job_data, idx);
                }
            }));
        }

        if shared.remaining_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            shared.done_cv.notify_one();
        }
    }
}

/// Wrapper allowing disjoint slice base pointers to be shared across worker bands.
#[derive(Clone, Copy)]
struct SendMutPtr(*mut u8);
unsafe impl Send for SendMutPtr {}
unsafe impl Sync for SendMutPtr {}

impl SendMutPtr {
    #[inline(always)]
    fn as_ptr(&self) -> *mut u8 {
        self.0
    }
}

// ============================================================================
// Area-Span Helper (Downscale Path)
// ============================================================================

/// Source pixel span `[start, end)` covered by each destination pixel when shrinking `src` to `dst`
/// (area / box filter). Each span is at least one source pixel wide.
fn area_spans(src: usize, dst: usize) -> Vec<(usize, usize)> {
    (0..dst)
        .map(|d| {
            let start = ((d * src) / dst).min(src - 1);
            let end = (((d + 1) * src) / dst).clamp(start + 1, src);
            (start, end)
        })
        .collect()
}

// ============================================================================
// Scalar BT.601 Studio Kernels
// ============================================================================

#[inline(always)]
fn luma(rgb: [u16; 3]) -> u8 {
    let (r, g, b) = (i32::from(rgb[0]), i32::from(rgb[1]), i32::from(rgb[2]));
    (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16).clamp(0, 255) as u8
}

#[inline(always)]
fn chroma(rgb: [u16; 3]) -> (u8, u8) {
    let (r, g, b) = (i32::from(rgb[0]), i32::from(rgb[1]), i32::from(rgb[2]));
    let u = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
    let v = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
    (u, v)
}

#[inline(always)]
fn convert_pair_rows_nv12_scalar(
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    uv: &mut [u8],
    start_x: usize,
    width: usize,
) {
    let mut x = start_x;
    while x + 1 < width {
        let p00 = x * 4;
        let p01 = p00 + 4;
        let b00 = u16::from(row0[p00]);
        let g00 = u16::from(row0[p00 + 1]);
        let r00 = u16::from(row0[p00 + 2]);
        let b01 = u16::from(row0[p01]);
        let g01 = u16::from(row0[p01 + 1]);
        let r01 = u16::from(row0[p01 + 2]);

        let b10 = u16::from(row1[p00]);
        let g10 = u16::from(row1[p00 + 1]);
        let r10 = u16::from(row1[p00 + 2]);
        let b11 = u16::from(row1[p01]);
        let g11 = u16::from(row1[p01 + 1]);
        let r11 = u16::from(row1[p01 + 2]);

        y0[x] = luma([r00, g00, b00]);
        y0[x + 1] = luma([r01, g01, b01]);
        y1[x] = luma([r10, g10, b10]);
        y1[x + 1] = luma([r11, g11, b11]);

        let avg = [
            (r00 + r01 + r10 + r11 + 2) >> 2,
            (g00 + g01 + g10 + g11 + 2) >> 2,
            (b00 + b01 + b10 + b11 + 2) >> 2,
        ];
        let (u, v) = chroma(avg);
        uv[x] = u;
        uv[x + 1] = v;
        x += 2;
    }
}

#[inline(always)]
fn convert_pair_rows_i420_scalar(
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    u_row: &mut [u8],
    v_row: &mut [u8],
    start_x: usize,
    width: usize,
) {
    let mut x = start_x;
    while x + 1 < width {
        let p00 = x * 4;
        let p01 = p00 + 4;
        let b00 = u16::from(row0[p00]);
        let g00 = u16::from(row0[p00 + 1]);
        let r00 = u16::from(row0[p00 + 2]);
        let b01 = u16::from(row0[p01]);
        let g01 = u16::from(row0[p01 + 1]);
        let r01 = u16::from(row0[p01 + 2]);

        let b10 = u16::from(row1[p00]);
        let g10 = u16::from(row1[p00 + 1]);
        let r10 = u16::from(row1[p00 + 2]);
        let b11 = u16::from(row1[p01]);
        let g11 = u16::from(row1[p01 + 1]);
        let r11 = u16::from(row1[p01 + 2]);

        y0[x] = luma([r00, g00, b00]);
        y0[x + 1] = luma([r01, g01, b01]);
        y1[x] = luma([r10, g10, b10]);
        y1[x + 1] = luma([r11, g11, b11]);

        let avg = [
            (r00 + r01 + r10 + r11 + 2) >> 2,
            (g00 + g01 + g10 + g11 + 2) >> 2,
            (b00 + b01 + b10 + b11 + 2) >> 2,
        ];
        let (u, v) = chroma(avg);
        let cx = x >> 1;
        u_row[cx] = u;
        v_row[cx] = v;
        x += 2;
    }
}

// ============================================================================
// x86_64 AVX2 & SSE4.1 SIMD 1:1 Kernels (Bit-Exact BT.601 Studio)
// ============================================================================

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn convert_pair_rows_nv12_avx2(
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    uv: &mut [u8],
    width: usize,
) {
    use std::arch::x86_64::*;

    let mask_ff = _mm256_set1_epi32(0xFF);
    let c66 = _mm256_set1_epi16(66);
    let c129 = _mm256_set1_epi16(129);
    let c25 = _mm256_set1_epi16(25);
    let c128_256 = _mm256_set1_epi16(128);
    let c16_256 = _mm256_set1_epi16(16);

    let c2_128 = _mm_set1_epi16(2);
    let c128_128 = _mm_set1_epi16(128);
    let cm38 = _mm_set1_epi16(-38);
    let cm74 = _mm_set1_epi16(-74);
    let c112 = _mm_set1_epi16(112);
    let cm94 = _mm_set1_epi16(-94);
    let cm18 = _mm_set1_epi16(-18);

    let aligned = width & !7;
    let mut x = 0usize;
    while x < aligned {
        let p0 = _mm256_loadu_si256(row0.as_ptr().add(x * 4) as *const __m256i);
        let p1 = _mm256_loadu_si256(row1.as_ptr().add(x * 4) as *const __m256i);

        let b0 = _mm256_and_si256(p0, mask_ff);
        let g0 = _mm256_and_si256(_mm256_srli_epi32::<8>(p0), mask_ff);
        let r0 = _mm256_and_si256(_mm256_srli_epi32::<16>(p0), mask_ff);

        let b1 = _mm256_and_si256(p1, mask_ff);
        let g1 = _mm256_and_si256(_mm256_srli_epi32::<8>(p1), mask_ff);
        let r1 = _mm256_and_si256(_mm256_srli_epi32::<16>(p1), mask_ff);

        // Layout per lane: [row0(4), row1(4)] across lanes 0 (px 0..4) and 1 (px 4..8).
        let b16 = _mm256_packus_epi32(b0, b1);
        let g16 = _mm256_packus_epi32(g0, g1);
        let r16 = _mm256_packus_epi32(r0, r1);

        // Max unsigned sum = 255 * (66 + 129 + 25) + 128 = 56,228 <= 65,535 (no u16 overflow).
        let y_sum = _mm256_add_epi16(
            _mm256_add_epi16(
                _mm256_add_epi16(_mm256_mullo_epi16(r16, c66), _mm256_mullo_epi16(g16, c129)),
                _mm256_mullo_epi16(b16, c25),
            ),
            c128_256,
        );
        let y16 = _mm256_add_epi16(_mm256_srli_epi16::<8>(y_sum), c16_256);
        let y_perm = _mm256_permute4x64_epi64::<0xD8>(y16);
        let y_bytes = _mm_packus_epi16(
            _mm256_castsi256_si128(y_perm),
            _mm256_extracti128_si256::<1>(y_perm),
        );
        std::ptr::write_unaligned(
            y0.as_mut_ptr().add(x) as *mut u64,
            _mm_cvtsi128_si64(y_bytes) as u64,
        );
        std::ptr::write_unaligned(
            y1.as_mut_ptr().add(x) as *mut u64,
            _mm_extract_epi64::<1>(y_bytes) as u64,
        );

        // Chroma 2x2 average -> 4 interleaved (U, V) pairs (8 bytes).
        let rp = _mm256_permute4x64_epi64::<0xD8>(r16);
        let gp = _mm256_permute4x64_epi64::<0xD8>(g16);
        let bp = _mm256_permute4x64_epi64::<0xD8>(b16);

        let rv = _mm_add_epi16(_mm256_castsi256_si128(rp), _mm256_extracti128_si256::<1>(rp));
        let gv = _mm_add_epi16(_mm256_castsi256_si128(gp), _mm256_extracti128_si256::<1>(gp));
        let bv = _mm_add_epi16(_mm256_castsi256_si128(bp), _mm256_extracti128_si256::<1>(bp));

        let ra = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(rv, rv), c2_128));
        let ga = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(gv, gv), c2_128));
        let ba = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(bv, bv), c2_128));

        // Signed intermediate range strictly in [-28,560, +28,688] (no i16 overflow).
        let u16_v = _mm_add_epi16(
            _mm_srai_epi16::<8>(_mm_add_epi16(
                _mm_add_epi16(
                    _mm_add_epi16(_mm_mullo_epi16(ra, cm38), _mm_mullo_epi16(ga, cm74)),
                    _mm_mullo_epi16(ba, c112),
                ),
                c128_128,
            )),
            c128_128,
        );
        let v16_v = _mm_add_epi16(
            _mm_srai_epi16::<8>(_mm_add_epi16(
                _mm_add_epi16(
                    _mm_add_epi16(_mm_mullo_epi16(ga, cm94), _mm_mullo_epi16(ba, cm18)),
                    _mm_mullo_epi16(ra, c112),
                ),
                c128_128,
            )),
            c128_128,
        );
        let u_b = _mm_packus_epi16(u16_v, u16_v);
        let v_b = _mm_packus_epi16(v16_v, v16_v);
        let uv_interleaved = _mm_unpacklo_epi8(u_b, v_b);
        std::ptr::write_unaligned(
            uv.as_mut_ptr().add(x) as *mut u64,
            _mm_cvtsi128_si64(uv_interleaved) as u64,
        );
        x += 8;
    }

    if x < width {
        convert_pair_rows_nv12_scalar(row0, row1, y0, y1, uv, x, width);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn convert_pair_rows_i420_avx2(
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    u_row: &mut [u8],
    v_row: &mut [u8],
    width: usize,
) {
    use std::arch::x86_64::*;

    let mask_ff = _mm256_set1_epi32(0xFF);
    let c66 = _mm256_set1_epi16(66);
    let c129 = _mm256_set1_epi16(129);
    let c25 = _mm256_set1_epi16(25);
    let c128_256 = _mm256_set1_epi16(128);
    let c16_256 = _mm256_set1_epi16(16);

    let c2_128 = _mm_set1_epi16(2);
    let c128_128 = _mm_set1_epi16(128);
    let cm38 = _mm_set1_epi16(-38);
    let cm74 = _mm_set1_epi16(-74);
    let c112 = _mm_set1_epi16(112);
    let cm94 = _mm_set1_epi16(-94);
    let cm18 = _mm_set1_epi16(-18);

    let aligned = width & !7;
    let mut x = 0usize;
    while x < aligned {
        let p0 = _mm256_loadu_si256(row0.as_ptr().add(x * 4) as *const __m256i);
        let p1 = _mm256_loadu_si256(row1.as_ptr().add(x * 4) as *const __m256i);

        let b0 = _mm256_and_si256(p0, mask_ff);
        let g0 = _mm256_and_si256(_mm256_srli_epi32::<8>(p0), mask_ff);
        let r0 = _mm256_and_si256(_mm256_srli_epi32::<16>(p0), mask_ff);

        let b1 = _mm256_and_si256(p1, mask_ff);
        let g1 = _mm256_and_si256(_mm256_srli_epi32::<8>(p1), mask_ff);
        let r1 = _mm256_and_si256(_mm256_srli_epi32::<16>(p1), mask_ff);

        let b16 = _mm256_packus_epi32(b0, b1);
        let g16 = _mm256_packus_epi32(g0, g1);
        let r16 = _mm256_packus_epi32(r0, r1);

        let y_sum = _mm256_add_epi16(
            _mm256_add_epi16(
                _mm256_add_epi16(_mm256_mullo_epi16(r16, c66), _mm256_mullo_epi16(g16, c129)),
                _mm256_mullo_epi16(b16, c25),
            ),
            c128_256,
        );
        let y16 = _mm256_add_epi16(_mm256_srli_epi16::<8>(y_sum), c16_256);
        let y_perm = _mm256_permute4x64_epi64::<0xD8>(y16);
        let y_bytes = _mm_packus_epi16(
            _mm256_castsi256_si128(y_perm),
            _mm256_extracti128_si256::<1>(y_perm),
        );
        std::ptr::write_unaligned(
            y0.as_mut_ptr().add(x) as *mut u64,
            _mm_cvtsi128_si64(y_bytes) as u64,
        );
        std::ptr::write_unaligned(
            y1.as_mut_ptr().add(x) as *mut u64,
            _mm_extract_epi64::<1>(y_bytes) as u64,
        );

        let rp = _mm256_permute4x64_epi64::<0xD8>(r16);
        let gp = _mm256_permute4x64_epi64::<0xD8>(g16);
        let bp = _mm256_permute4x64_epi64::<0xD8>(b16);

        let rv = _mm_add_epi16(_mm256_castsi256_si128(rp), _mm256_extracti128_si256::<1>(rp));
        let gv = _mm_add_epi16(_mm256_castsi256_si128(gp), _mm256_extracti128_si256::<1>(gp));
        let bv = _mm_add_epi16(_mm256_castsi256_si128(bp), _mm256_extracti128_si256::<1>(bp));

        let ra = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(rv, rv), c2_128));
        let ga = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(gv, gv), c2_128));
        let ba = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(bv, bv), c2_128));

        let u16_v = _mm_add_epi16(
            _mm_srai_epi16::<8>(_mm_add_epi16(
                _mm_add_epi16(
                    _mm_add_epi16(_mm_mullo_epi16(ra, cm38), _mm_mullo_epi16(ga, cm74)),
                    _mm_mullo_epi16(ba, c112),
                ),
                c128_128,
            )),
            c128_128,
        );
        let v16_v = _mm_add_epi16(
            _mm_srai_epi16::<8>(_mm_add_epi16(
                _mm_add_epi16(
                    _mm_add_epi16(_mm_mullo_epi16(ga, cm94), _mm_mullo_epi16(ba, cm18)),
                    _mm_mullo_epi16(ra, c112),
                ),
                c128_128,
            )),
            c128_128,
        );
        let uv_b = _mm_packus_epi16(u16_v, v16_v);
        let cx = x >> 1;
        std::ptr::write_unaligned(
            u_row.as_mut_ptr().add(cx) as *mut u32,
            _mm_cvtsi128_si32(uv_b) as u32,
        );
        std::ptr::write_unaligned(
            v_row.as_mut_ptr().add(cx) as *mut u32,
            _mm_extract_epi32::<2>(uv_b) as u32,
        );
        x += 8;
    }

    if x < width {
        convert_pair_rows_i420_scalar(row0, row1, y0, y1, u_row, v_row, x, width);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn convert_pair_rows_nv12_sse41(
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    uv: &mut [u8],
    width: usize,
) {
    use std::arch::x86_64::*;

    let mask_ff = _mm_set1_epi32(0xFF);
    let c66 = _mm_set1_epi16(66);
    let c129 = _mm_set1_epi16(129);
    let c25 = _mm_set1_epi16(25);
    let c128 = _mm_set1_epi16(128);
    let c16 = _mm_set1_epi16(16);
    let c2 = _mm_set1_epi16(2);
    let cm38 = _mm_set1_epi16(-38);
    let cm74 = _mm_set1_epi16(-74);
    let c112 = _mm_set1_epi16(112);
    let cm94 = _mm_set1_epi16(-94);
    let cm18 = _mm_set1_epi16(-18);

    let aligned = width & !3;
    let mut x = 0usize;
    while x < aligned {
        let p0 = _mm_loadu_si128(row0.as_ptr().add(x * 4) as *const __m128i);
        let p1 = _mm_loadu_si128(row1.as_ptr().add(x * 4) as *const __m128i);

        let b0 = _mm_and_si128(p0, mask_ff);
        let g0 = _mm_and_si128(_mm_srli_epi32::<8>(p0), mask_ff);
        let r0 = _mm_and_si128(_mm_srli_epi32::<16>(p0), mask_ff);

        let b1 = _mm_and_si128(p1, mask_ff);
        let g1 = _mm_and_si128(_mm_srli_epi32::<8>(p1), mask_ff);
        let r1 = _mm_and_si128(_mm_srli_epi32::<16>(p1), mask_ff);

        let b16 = _mm_packus_epi32(b0, b1);
        let g16 = _mm_packus_epi32(g0, g1);
        let r16 = _mm_packus_epi32(r0, r1);

        let y_sum = _mm_add_epi16(
            _mm_add_epi16(
                _mm_add_epi16(_mm_mullo_epi16(r16, c66), _mm_mullo_epi16(g16, c129)),
                _mm_mullo_epi16(b16, c25),
            ),
            c128,
        );
        let y16 = _mm_add_epi16(_mm_srli_epi16::<8>(y_sum), c16);
        let y_bytes = _mm_packus_epi16(y16, y16);
        std::ptr::write_unaligned(
            y0.as_mut_ptr().add(x) as *mut u32,
            _mm_cvtsi128_si32(y_bytes) as u32,
        );
        std::ptr::write_unaligned(
            y1.as_mut_ptr().add(x) as *mut u32,
            _mm_extract_epi32::<1>(y_bytes) as u32,
        );

        let rv = _mm_add_epi16(r16, _mm_srli_si128::<8>(r16));
        let gv = _mm_add_epi16(g16, _mm_srli_si128::<8>(g16));
        let bv = _mm_add_epi16(b16, _mm_srli_si128::<8>(b16));

        let ra = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(rv, rv), c2));
        let ga = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(gv, gv), c2));
        let ba = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(bv, bv), c2));

        let u16_v = _mm_add_epi16(
            _mm_srai_epi16::<8>(_mm_add_epi16(
                _mm_add_epi16(
                    _mm_add_epi16(_mm_mullo_epi16(ra, cm38), _mm_mullo_epi16(ga, cm74)),
                    _mm_mullo_epi16(ba, c112),
                ),
                c128,
            )),
            c128,
        );
        let v16_v = _mm_add_epi16(
            _mm_srai_epi16::<8>(_mm_add_epi16(
                _mm_add_epi16(
                    _mm_add_epi16(_mm_mullo_epi16(ga, cm94), _mm_mullo_epi16(ba, cm18)),
                    _mm_mullo_epi16(ra, c112),
                ),
                c128,
            )),
            c128,
        );
        let u_b = _mm_packus_epi16(u16_v, u16_v);
        let v_b = _mm_packus_epi16(v16_v, v16_v);
        let uv_interleaved = _mm_unpacklo_epi8(u_b, v_b);
        std::ptr::write_unaligned(
            uv.as_mut_ptr().add(x) as *mut u32,
            _mm_cvtsi128_si32(uv_interleaved) as u32,
        );
        x += 4;
    }

    if x < width {
        convert_pair_rows_nv12_scalar(row0, row1, y0, y1, uv, x, width);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn convert_pair_rows_i420_sse41(
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    u_row: &mut [u8],
    v_row: &mut [u8],
    width: usize,
) {
    use std::arch::x86_64::*;

    let mask_ff = _mm_set1_epi32(0xFF);
    let c66 = _mm_set1_epi16(66);
    let c129 = _mm_set1_epi16(129);
    let c25 = _mm_set1_epi16(25);
    let c128 = _mm_set1_epi16(128);
    let c16 = _mm_set1_epi16(16);
    let c2 = _mm_set1_epi16(2);
    let cm38 = _mm_set1_epi16(-38);
    let cm74 = _mm_set1_epi16(-74);
    let c112 = _mm_set1_epi16(112);
    let cm94 = _mm_set1_epi16(-94);
    let cm18 = _mm_set1_epi16(-18);

    let aligned = width & !3;
    let mut x = 0usize;
    while x < aligned {
        let p0 = _mm_loadu_si128(row0.as_ptr().add(x * 4) as *const __m128i);
        let p1 = _mm_loadu_si128(row1.as_ptr().add(x * 4) as *const __m128i);

        let b0 = _mm_and_si128(p0, mask_ff);
        let g0 = _mm_and_si128(_mm_srli_epi32::<8>(p0), mask_ff);
        let r0 = _mm_and_si128(_mm_srli_epi32::<16>(p0), mask_ff);

        let b1 = _mm_and_si128(p1, mask_ff);
        let g1 = _mm_and_si128(_mm_srli_epi32::<8>(p1), mask_ff);
        let r1 = _mm_and_si128(_mm_srli_epi32::<16>(p1), mask_ff);

        let b16 = _mm_packus_epi32(b0, b1);
        let g16 = _mm_packus_epi32(g0, g1);
        let r16 = _mm_packus_epi32(r0, r1);

        let y_sum = _mm_add_epi16(
            _mm_add_epi16(
                _mm_add_epi16(_mm_mullo_epi16(r16, c66), _mm_mullo_epi16(g16, c129)),
                _mm_mullo_epi16(b16, c25),
            ),
            c128,
        );
        let y16 = _mm_add_epi16(_mm_srli_epi16::<8>(y_sum), c16);
        let y_bytes = _mm_packus_epi16(y16, y16);
        std::ptr::write_unaligned(
            y0.as_mut_ptr().add(x) as *mut u32,
            _mm_cvtsi128_si32(y_bytes) as u32,
        );
        std::ptr::write_unaligned(
            y1.as_mut_ptr().add(x) as *mut u32,
            _mm_extract_epi32::<1>(y_bytes) as u32,
        );

        let rv = _mm_add_epi16(r16, _mm_srli_si128::<8>(r16));
        let gv = _mm_add_epi16(g16, _mm_srli_si128::<8>(g16));
        let bv = _mm_add_epi16(b16, _mm_srli_si128::<8>(b16));

        let ra = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(rv, rv), c2));
        let ga = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(gv, gv), c2));
        let ba = _mm_srli_epi16::<2>(_mm_add_epi16(_mm_hadd_epi16(bv, bv), c2));

        let u16_v = _mm_add_epi16(
            _mm_srai_epi16::<8>(_mm_add_epi16(
                _mm_add_epi16(
                    _mm_add_epi16(_mm_mullo_epi16(ra, cm38), _mm_mullo_epi16(ga, cm74)),
                    _mm_mullo_epi16(ba, c112),
                ),
                c128,
            )),
            c128,
        );
        let v16_v = _mm_add_epi16(
            _mm_srai_epi16::<8>(_mm_add_epi16(
                _mm_add_epi16(
                    _mm_add_epi16(_mm_mullo_epi16(ga, cm94), _mm_mullo_epi16(ba, cm18)),
                    _mm_mullo_epi16(ra, c112),
                ),
                c128,
            )),
            c128,
        );
        let uv_b = _mm_packus_epi16(u16_v, v16_v);
        let cx = x >> 1;
        std::ptr::write_unaligned(
            u_row.as_mut_ptr().add(cx) as *mut u16,
            _mm_extract_epi16::<0>(uv_b) as u16,
        );
        std::ptr::write_unaligned(
            v_row.as_mut_ptr().add(cx) as *mut u16,
            _mm_extract_epi16::<4>(uv_b) as u16,
        );
        x += 4;
    }

    if x < width {
        convert_pair_rows_i420_scalar(row0, row1, y0, y1, u_row, v_row, x, width);
    }
}

// ============================================================================
// aarch64 NEON SIMD 1:1 Kernels (Bit-Exact BT.601 Studio)
// ============================================================================

#[cfg(target_arch = "aarch64")]
unsafe fn convert_pair_rows_nv12_neon(
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    uv: &mut [u8],
    width: usize,
) {
    use std::arch::aarch64::*;

    let c66 = vdup_n_u8(66);
    let c129 = vdup_n_u8(129);
    let c25 = vdup_n_u8(25);
    let c16 = vdup_n_u8(16);
    let c2_u16 = vdup_n_u16(2);
    let c128_s16 = vdup_n_s16(128);

    let aligned = width & !7;
    let mut x = 0usize;
    while x < aligned {
        let p0 = vld4_u8(row0.as_ptr().add(x * 4));
        let p1 = vld4_u8(row1.as_ptr().add(x * 4));

        let acc0 = vmlal_u8(vmlal_u8(vmull_u8(p0.2, c66), p0.1, c129), p0.0, c25);
        let acc1 = vmlal_u8(vmlal_u8(vmull_u8(p1.2, c66), p1.1, c129), p1.0, c25);
        vst1_u8(y0.as_mut_ptr().add(x), vadd_u8(vrshrn_n_u16::<8>(acc0), c16));
        vst1_u8(y1.as_mut_ptr().add(x), vadd_u8(vrshrn_n_u16::<8>(acc1), c16));

        let ra = vreinterpret_s16_u16(vshr_n_u16::<2>(vadd_u16(
            vadd_u16(vpaddl_u8(p0.2), vpaddl_u8(p1.2)),
            c2_u16,
        )));
        let ga = vreinterpret_s16_u16(vshr_n_u16::<2>(vadd_u16(
            vadd_u16(vpaddl_u8(p0.1), vpaddl_u8(p1.1)),
            c2_u16,
        )));
        let ba = vreinterpret_s16_u16(vshr_n_u16::<2>(vadd_u16(
            vadd_u16(vpaddl_u8(p0.0), vpaddl_u8(p1.0)),
            c2_u16,
        )));

        let u_sum = vadd_s16(
            vadd_s16(
                vadd_s16(vmul_n_s16(ra, -38), vmul_n_s16(ga, -74)),
                vmul_n_s16(ba, 112),
            ),
            c128_s16,
        );
        let v_sum = vadd_s16(
            vadd_s16(
                vadd_s16(vmul_n_s16(ga, -94), vmul_n_s16(ba, -18)),
                vmul_n_s16(ra, 112),
            ),
            c128_s16,
        );
        let u_s16 = vadd_s16(vshr_n_s16::<8>(u_sum), c128_s16);
        let v_s16 = vadd_s16(vshr_n_s16::<8>(v_sum), c128_s16);
        let u_b = vqmovun_s16(vcombine_s16(u_s16, u_s16));
        let v_b = vqmovun_s16(vcombine_s16(v_s16, v_s16));
        vst1_u8(uv.as_mut_ptr().add(x), vzip1_u8(u_b, v_b));
        x += 8;
    }

    if x < width {
        convert_pair_rows_nv12_scalar(row0, row1, y0, y1, uv, x, width);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn convert_pair_rows_i420_neon(
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    u_row: &mut [u8],
    v_row: &mut [u8],
    width: usize,
) {
    use std::arch::aarch64::*;

    let c66 = vdup_n_u8(66);
    let c129 = vdup_n_u8(129);
    let c25 = vdup_n_u8(25);
    let c16 = vdup_n_u8(16);
    let c2_u16 = vdup_n_u16(2);
    let c128_s16 = vdup_n_s16(128);

    let aligned = width & !7;
    let mut x = 0usize;
    while x < aligned {
        let p0 = vld4_u8(row0.as_ptr().add(x * 4));
        let p1 = vld4_u8(row1.as_ptr().add(x * 4));

        let acc0 = vmlal_u8(vmlal_u8(vmull_u8(p0.2, c66), p0.1, c129), p0.0, c25);
        let acc1 = vmlal_u8(vmlal_u8(vmull_u8(p1.2, c66), p1.1, c129), p1.0, c25);
        vst1_u8(y0.as_mut_ptr().add(x), vadd_u8(vrshrn_n_u16::<8>(acc0), c16));
        vst1_u8(y1.as_mut_ptr().add(x), vadd_u8(vrshrn_n_u16::<8>(acc1), c16));

        let ra = vreinterpret_s16_u16(vshr_n_u16::<2>(vadd_u16(
            vadd_u16(vpaddl_u8(p0.2), vpaddl_u8(p1.2)),
            c2_u16,
        )));
        let ga = vreinterpret_s16_u16(vshr_n_u16::<2>(vadd_u16(
            vadd_u16(vpaddl_u8(p0.1), vpaddl_u8(p1.1)),
            c2_u16,
        )));
        let ba = vreinterpret_s16_u16(vshr_n_u16::<2>(vadd_u16(
            vadd_u16(vpaddl_u8(p0.0), vpaddl_u8(p1.0)),
            c2_u16,
        )));

        let u_sum = vadd_s16(
            vadd_s16(
                vadd_s16(vmul_n_s16(ra, -38), vmul_n_s16(ga, -74)),
                vmul_n_s16(ba, 112),
            ),
            c128_s16,
        );
        let v_sum = vadd_s16(
            vadd_s16(
                vadd_s16(vmul_n_s16(ga, -94), vmul_n_s16(ba, -18)),
                vmul_n_s16(ra, 112),
            ),
            c128_s16,
        );
        let u_s16 = vadd_s16(vshr_n_s16::<8>(u_sum), c128_s16);
        let v_s16 = vadd_s16(vshr_n_s16::<8>(v_sum), c128_s16);
        let uv_b = vqmovun_s16(vcombine_s16(u_s16, v_s16));
        let mut tmp = [0u8; 8];
        vst1_u8(tmp.as_mut_ptr(), uv_b);
        let cx = x >> 1;
        u_row[cx..cx + 4].copy_from_slice(&tmp[0..4]);
        v_row[cx..cx + 4].copy_from_slice(&tmp[4..8]);
        x += 8;
    }

    if x < width {
        convert_pair_rows_i420_scalar(row0, row1, y0, y1, u_row, v_row, x, width);
    }
}

#[derive(Clone, Copy)]
#[allow(dead_code)]
enum SimdBackend {
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    Sse41,
    #[cfg(target_arch = "aarch64")]
    Neon,
    Scalar,
}

#[inline]
fn detect_simd_backend() -> SimdBackend {
    static BACKEND: OnceLock<SimdBackend> = OnceLock::new();
    *BACKEND.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                return SimdBackend::Avx2;
            }
            if std::arch::is_x86_feature_detected!("sse4.1") {
                return SimdBackend::Sse41;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            return SimdBackend::Neon;
        }
        #[allow(unreachable_code)]
        SimdBackend::Scalar
    })
}

#[inline]
fn convert_pair_rows_nv12(
    backend: SimdBackend,
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    uv: &mut [u8],
    width: usize,
) {
    match backend {
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Avx2 => unsafe {
            convert_pair_rows_nv12_avx2(row0, row1, y0, y1, uv, width);
        },
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Sse41 => unsafe {
            convert_pair_rows_nv12_sse41(row0, row1, y0, y1, uv, width);
        },
        #[cfg(target_arch = "aarch64")]
        SimdBackend::Neon => unsafe {
            convert_pair_rows_nv12_neon(row0, row1, y0, y1, uv, width);
        },
        SimdBackend::Scalar => {
            convert_pair_rows_nv12_scalar(row0, row1, y0, y1, uv, 0, width);
        }
    }
}

#[inline]
fn convert_pair_rows_i420(
    backend: SimdBackend,
    row0: &[u8],
    row1: &[u8],
    y0: &mut [u8],
    y1: &mut [u8],
    u_row: &mut [u8],
    v_row: &mut [u8],
    width: usize,
) {
    match backend {
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Avx2 => unsafe {
            convert_pair_rows_i420_avx2(row0, row1, y0, y1, u_row, v_row, width);
        },
        #[cfg(target_arch = "x86_64")]
        SimdBackend::Sse41 => unsafe {
            convert_pair_rows_i420_sse41(row0, row1, y0, y1, u_row, v_row, width);
        },
        #[cfg(target_arch = "aarch64")]
        SimdBackend::Neon => unsafe {
            convert_pair_rows_i420_neon(row0, row1, y0, y1, u_row, v_row, width);
        },
        SimdBackend::Scalar => {
            convert_pair_rows_i420_scalar(row0, row1, y0, y1, u_row, v_row, 0, width);
        }
    }
}

// ============================================================================
// Public Direct BGRA -> NV12 & BGRA -> I420 Converters
// ============================================================================

/// Converts a tightly packed BGRA image (`src_w x src_h`) directly into strided NV12 (`y_out`
/// with row stride `y_stride`, `uv_out` with row stride `uv_stride`), eliminating the intermediate
/// I420 planes and `fill_nv12` re-interleave pass completely.
///
/// Uses the persistent worker pool (0 per-frame OS thread spawns) and runtime-dispatched AVX2 /
/// SSE4.1 / NEON kernels on the common 1:1 path, or box-filter area downscaling when resizing.
#[allow(clippy::too_many_arguments)]
pub fn bgra_to_nv12_area_scaled_strided(
    bgra: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    y_out: &mut [u8],
    y_stride: usize,
    uv_out: &mut [u8],
    uv_stride: usize,
) {
    let dst_w = dst_w & !1;
    let dst_h = dst_h & !1;
    let pairs = dst_h / 2;
    if dst_w == 0
        || dst_h == 0
        || src_w == 0
        || src_h == 0
        || y_stride < dst_w
        || uv_stride < dst_w
        || bgra.len() < src_w * src_h * 4
        || y_out.len() < y_stride * dst_h
        || uv_out.len() < uv_stride * pairs
    {
        return;
    }

    let pool = ConvertThreadPool::global();
    let use_parallel = dst_w * dst_h >= 640 * 360;
    let num_bands = if use_parallel {
        pool.total_threads().min(pairs).max(1)
    } else {
        1
    };
    let pairs_per_band = pairs.div_ceil(num_bands).max(1);
    let actual_bands = pairs.div_ceil(pairs_per_band);

    let y_base = SendMutPtr(y_out.as_mut_ptr());
    let uv_base = SendMutPtr(uv_out.as_mut_ptr());

    // Fast 1:1 path: 0 temporary row allocations, SIMD direct BGRA -> NV12.
    if src_w == dst_w && src_h == dst_h {
        let backend = detect_simd_backend();
        let src_row_bytes = src_w * 4;
        let run_band = |band_idx: usize| {
            let p_start = band_idx * pairs_per_band;
            let p_end = (p_start + pairs_per_band).min(pairs);
            for p in p_start..p_end {
                let sy = p * 2;
                let row0 = &bgra[sy * src_row_bytes..(sy + 1) * src_row_bytes];
                let row1 = &bgra[(sy + 1) * src_row_bytes..(sy + 2) * src_row_bytes];
                let (y0_s, y1_s, uv_s) = unsafe {
                    (
                        std::slice::from_raw_parts_mut(y_base.as_ptr().add(sy * y_stride), dst_w),
                        std::slice::from_raw_parts_mut(y_base.as_ptr().add((sy + 1) * y_stride), dst_w),
                        std::slice::from_raw_parts_mut(uv_base.as_ptr().add(p * uv_stride), dst_w),
                    )
                };
                convert_pair_rows_nv12(backend, row0, row1, y0_s, y1_s, uv_s, dst_w);
            }
        };
        if actual_bands <= 1 {
            run_band(0);
        } else {
            pool.parallel_for(actual_bands, &run_band);
        }
        return;
    }

    // Area-scaled downscale path: direct BGRA -> NV12 on the persistent pool.
    let x_spans = area_spans(src_w, dst_w);
    let y_spans = area_spans(src_h, dst_h);
    let half_w = dst_w / 2;
    let run_band = |band_idx: usize| {
        let mut row0 = vec![[0u16; 3]; dst_w];
        let mut row1 = vec![[0u16; 3]; dst_w];
        let p_start = band_idx * pairs_per_band;
        let p_end = (p_start + pairs_per_band).min(pairs);
        for p in p_start..p_end {
            let dy = p * 2;
            sample_row(bgra, src_w, &x_spans, y_spans[dy], &mut row0);
            sample_row(bgra, src_w, &x_spans, y_spans[dy + 1], &mut row1);
            let (y0_s, y1_s, uv_s) = unsafe {
                (
                    std::slice::from_raw_parts_mut(y_base.as_ptr().add(dy * y_stride), dst_w),
                    std::slice::from_raw_parts_mut(y_base.as_ptr().add((dy + 1) * y_stride), dst_w),
                    std::slice::from_raw_parts_mut(uv_base.as_ptr().add(p * uv_stride), dst_w),
                )
            };
            for (dst, px) in y0_s.iter_mut().zip(&row0) {
                *dst = luma(*px);
            }
            for (dst, px) in y1_s.iter_mut().zip(&row1) {
                *dst = luma(*px);
            }
            for cx in 0..half_w {
                let (a, b) = (row0[cx * 2], row0[cx * 2 + 1]);
                let (c, d) = (row1[cx * 2], row1[cx * 2 + 1]);
                let avg = [
                    (a[0] + b[0] + c[0] + d[0] + 2) >> 2,
                    (a[1] + b[1] + c[1] + d[1] + 2) >> 2,
                    (a[2] + b[2] + c[2] + d[2] + 2) >> 2,
                ];
                let (u, v) = chroma(avg);
                uv_s[cx * 2] = u;
                uv_s[cx * 2 + 1] = v;
            }
        }
    };
    if actual_bands <= 1 {
        run_band(0);
    } else {
        pool.parallel_for(actual_bands, &run_band);
    }
}

/// Convenience wrapper converting tightly packed BGRA directly into a contiguous NV12 buffer
/// (`dst_w * dst_h` Y followed immediately by `dst_w * (dst_h / 2)` interleaved UV).
pub fn bgra_to_nv12_area_scaled(
    bgra: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    nv12_out: &mut [u8],
) {
    let dst_w = dst_w & !1;
    let dst_h = dst_h & !1;
    let y_len = dst_w * dst_h;
    let uv_len = dst_w * (dst_h / 2);
    if nv12_out.len() < y_len + uv_len {
        return;
    }
    let (y_out, uv_out) = nv12_out.split_at_mut(y_len);
    bgra_to_nv12_area_scaled_strided(bgra, src_w, src_h, dst_w, dst_h, y_out, dst_w, uv_out, dst_w);
}

/// Downscales a tightly packed BGRA image (`src_w x src_h`) to `dst_w x dst_h` with an area filter
/// and converts it to I420 (BT.601 limited range, as expected by the Viewer shader) in one pass.
/// When the sizes match this runs our zero-spawn persistent pool + SIMD AVX2/SSE4.1/NEON kernel.
#[allow(clippy::too_many_arguments)]
pub fn bgra_to_i420_area_scaled(
    bgra: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    y_out: &mut [u8],
    u_out: &mut [u8],
    v_out: &mut [u8],
) {
    let dst_w = dst_w & !1;
    let dst_h = dst_h & !1;
    let half_w = dst_w / 2;
    let pairs = dst_h / 2;
    if dst_w == 0
        || dst_h == 0
        || src_w == 0
        || src_h == 0
        || bgra.len() < src_w * src_h * 4
        || y_out.len() < dst_w * dst_h
        || u_out.len() < half_w * pairs
        || v_out.len() < half_w * pairs
    {
        return;
    }

    let pool = ConvertThreadPool::global();
    let use_parallel = dst_w * dst_h >= 640 * 360;
    let num_bands = if use_parallel {
        pool.total_threads().min(pairs).max(1)
    } else {
        1
    };
    let pairs_per_band = pairs.div_ceil(num_bands).max(1);
    let actual_bands = pairs.div_ceil(pairs_per_band);

    let y_base = SendMutPtr(y_out.as_mut_ptr());
    let u_base = SendMutPtr(u_out.as_mut_ptr());
    let v_base = SendMutPtr(v_out.as_mut_ptr());

    // Fast 1:1 path: SIMD direct BGRA -> I420 without intermediate `[u16; 3]` row buffers.
    if src_w == dst_w && src_h == dst_h {
        let backend = detect_simd_backend();
        let src_row_bytes = src_w * 4;
        let run_band = |band_idx: usize| {
            let p_start = band_idx * pairs_per_band;
            let p_end = (p_start + pairs_per_band).min(pairs);
            for p in p_start..p_end {
                let sy = p * 2;
                let row0 = &bgra[sy * src_row_bytes..(sy + 1) * src_row_bytes];
                let row1 = &bgra[(sy + 1) * src_row_bytes..(sy + 2) * src_row_bytes];
                let (y0_s, y1_s, u_s, v_s) = unsafe {
                    (
                        std::slice::from_raw_parts_mut(y_base.as_ptr().add(sy * dst_w), dst_w),
                        std::slice::from_raw_parts_mut(y_base.as_ptr().add((sy + 1) * dst_w), dst_w),
                        std::slice::from_raw_parts_mut(u_base.as_ptr().add(p * half_w), half_w),
                        std::slice::from_raw_parts_mut(v_base.as_ptr().add(p * half_w), half_w),
                    )
                };
                convert_pair_rows_i420(backend, row0, row1, y0_s, y1_s, u_s, v_s, dst_w);
            }
        };
        if actual_bands <= 1 {
            run_band(0);
        } else {
            pool.parallel_for(actual_bands, &run_band);
        }
        return;
    }

    let x_spans = area_spans(src_w, dst_w);
    let y_spans = area_spans(src_h, dst_h);
    let run_band = |band_idx: usize| {
        let mut row0 = vec![[0u16; 3]; dst_w];
        let mut row1 = vec![[0u16; 3]; dst_w];
        let p_start = band_idx * pairs_per_band;
        let p_end = (p_start + pairs_per_band).min(pairs);
        for p in p_start..p_end {
            let dy = p * 2;
            sample_row(bgra, src_w, &x_spans, y_spans[dy], &mut row0);
            sample_row(bgra, src_w, &x_spans, y_spans[dy + 1], &mut row1);
            let (y0_s, y1_s, u_s, v_s) = unsafe {
                (
                    std::slice::from_raw_parts_mut(y_base.as_ptr().add(dy * dst_w), dst_w),
                    std::slice::from_raw_parts_mut(y_base.as_ptr().add((dy + 1) * dst_w), dst_w),
                    std::slice::from_raw_parts_mut(u_base.as_ptr().add(p * half_w), half_w),
                    std::slice::from_raw_parts_mut(v_base.as_ptr().add(p * half_w), half_w),
                )
            };
            for (dst, px) in y0_s.iter_mut().zip(&row0) {
                *dst = luma(*px);
            }
            for (dst, px) in y1_s.iter_mut().zip(&row1) {
                *dst = luma(*px);
            }
            for cx in 0..half_w {
                let (a, b) = (row0[cx * 2], row0[cx * 2 + 1]);
                let (c, d) = (row1[cx * 2], row1[cx * 2 + 1]);
                let avg = [
                    (a[0] + b[0] + c[0] + d[0] + 2) >> 2,
                    (a[1] + b[1] + c[1] + d[1] + 2) >> 2,
                    (a[2] + b[2] + c[2] + d[2] + 2) >> 2,
                ];
                let (u, v) = chroma(avg);
                u_s[cx] = u;
                v_s[cx] = v;
            }
        }
    };
    if actual_bands <= 1 {
        run_band(0);
    } else {
        pool.parallel_for(actual_bands, &run_band);
    }
}

/// Averages the source rows `ys` into one destination row of `[r, g, b]` values.
fn sample_row(
    bgra: &[u8],
    src_w: usize,
    x_spans: &[(usize, usize)],
    ys: (usize, usize),
    out: &mut [[u16; 3]],
) {
    let rows = ys.1 - ys.0;
    for (dst, &(x0, x1)) in out.iter_mut().zip(x_spans) {
        let cols = x1 - x0;
        if rows == 1 && cols == 1 {
            let p = (ys.0 * src_w + x0) * 4;
            *dst = [
                u16::from(bgra[p + 2]),
                u16::from(bgra[p + 1]),
                u16::from(bgra[p]),
            ];
            continue;
        }
        let (mut r, mut g, mut b) = (0u32, 0u32, 0u32);
        for sy in ys.0..ys.1 {
            let row = sy * src_w * 4;
            for sx in x0..x1 {
                let p = row + sx * 4;
                b += u32::from(bgra[p]);
                g += u32::from(bgra[p + 1]);
                r += u32::from(bgra[p + 2]);
            }
        }
        let n = (rows * cols) as u32;
        let half = n / 2;
        *dst = [
            ((r + half) / n) as u16,
            ((g + half) / n) as u16,
            ((b + half) / n) as u16,
        ];
    }
}

pub(crate) fn bgra_to_yuv444_bt709(
    bgra: &[u8],
    src_width_px: usize,
    width: usize,
    height: usize,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let len = width * height;
    let mut y_plane = vec![0u8; len];
    let mut u_plane = vec![128u8; len];
    let mut v_plane = vec![128u8; len];
    let src_stride = src_width_px * 4;

    for row in 0..height {
        let src_row = row * src_stride;
        let dst_row = row * width;
        for col in 0..width {
            let p = src_row + col * 4;
            let (b, g, r) = (i32::from(bgra[p]), i32::from(bgra[p + 1]), i32::from(bgra[p + 2]));
            y_plane[dst_row + col] = ((54 * r + 183 * g + 19 * b) >> 8).clamp(0, 255) as u8;
            u_plane[dst_row + col] =
                (((-29 * r - 99 * g + 128 * b) >> 8) + 128).clamp(0, 255) as u8;
            v_plane[dst_row + col] =
                (((128 * r - 116 * g - 12 * b) >> 8) + 128).clamp(0, 255) as u8;
        }
    }
    (y_plane, u_plane, v_plane)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pattern_bgra(w: usize, h: usize) -> Vec<u8> {
        let mut out = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let idx = (y * w + x) * 4;
                // Cover full 0..=255 corner values (including 0 and 255 extremes) to stress overflow.
                out[idx] = ((x * 7 + y * 13) & 0xFF) as u8;
                out[idx + 1] = ((x * 11 + y * 5 + 127) & 0xFF) as u8;
                out[idx + 2] = ((x * 17 + y * 3 + 255) & 0xFF) as u8;
                out[idx + 3] = 255;
            }
        }
        // Inject pure primary & white/black 2x2 blocks in row 0..2.
        let corners: [[u8; 4]; 6] = [
            [0, 0, 0, 255],
            [255, 255, 255, 255],
            [255, 0, 0, 255],
            [0, 255, 0, 255],
            [0, 0, 255, 255],
            [255, 255, 0, 255],
        ];
        for (i, c) in corners.iter().enumerate() {
            if (i + 1) * 2 <= w && h >= 2 {
                for dy in 0..2 {
                    for dx in 0..2 {
                        let p = (dy * w + i * 2 + dx) * 4;
                        out[p..p + 4].copy_from_slice(c);
                    }
                }
            }
        }
        out
    }

    #[test]
    fn bgra_to_i420_and_yuv444_produce_expected_neutral_planes() {
        let black = vec![0u8; 4 * 4 * 4];
        let (mut y, mut u, mut v) = (vec![0u8; 16], vec![0u8; 4], vec![0u8; 4]);
        bgra_to_i420_area_scaled(&black, 4, 4, 4, 4, &mut y, &mut u, &mut v);
        assert!(y.iter().all(|&p| p == 16));
        assert!(u.iter().all(|&p| p == 128));
        assert!(v.iter().all(|&p| p == 128));

        let white = vec![255u8; 4 * 4 * 4];
        let (y4, u4, v4) = bgra_to_yuv444_bt709(&white, 4, 4, 4);
        assert!(y4.iter().all(|&p| p >= 254));
        assert!(u4.iter().all(|&p| (127..=129).contains(&p)));
        assert!(v4.iter().all(|&p| (127..=129).contains(&p)));
    }

    #[test]
    fn simd_nv12_and_i420_are_bit_exact_with_scalar_across_widths_and_parallel_pool() {
        // Test small (single-threaded), non-multiple-of-8 even widths, and large (parallel pool).
        for &(w, h) in &[(18usize, 6usize), (30, 8), (640, 360), (770, 402)] {
            let bgra = make_pattern_bgra(w, h);
            let y_len = w * h;
            let uv_len = w * (h / 2);
            let c_len = (w / 2) * (h / 2);

            // Reference scalar output
            let mut ref_y_nv12 = vec![0u8; y_len];
            let mut ref_uv_nv12 = vec![0u8; uv_len];
            let mut ref_y_i420 = vec![0u8; y_len];
            let mut ref_u_i420 = vec![0u8; c_len];
            let mut ref_v_i420 = vec![0u8; c_len];
            for p in 0..(h / 2) {
                let sy = p * 2;
                let r0 = &bgra[sy * w * 4..(sy + 1) * w * 4];
                let r1 = &bgra[(sy + 1) * w * 4..(sy + 2) * w * 4];
                let (y0, rest) = ref_y_nv12[sy * w..].split_at_mut(w);
                convert_pair_rows_nv12_scalar(
                    r0,
                    r1,
                    y0,
                    &mut rest[..w],
                    &mut ref_uv_nv12[p * w..(p + 1) * w],
                    0,
                    w,
                );
                let (iy0, irest) = ref_y_i420[sy * w..].split_at_mut(w);
                convert_pair_rows_i420_scalar(
                    r0,
                    r1,
                    iy0,
                    &mut irest[..w],
                    &mut ref_u_i420[p * (w / 2)..(p + 1) * (w / 2)],
                    &mut ref_v_i420[p * (w / 2)..(p + 1) * (w / 2)],
                    0,
                    w,
                );
            }

            // Dispatched SIMD + persistent pool NV12
            let mut simd_nv12 = vec![0u8; y_len + uv_len];
            bgra_to_nv12_area_scaled(&bgra, w, h, w, h, &mut simd_nv12);
            assert_eq!(
                &simd_nv12[..y_len],
                &ref_y_nv12[..],
                "NV12 Y mismatch for {w}x{h}"
            );
            assert_eq!(
                &simd_nv12[y_len..],
                &ref_uv_nv12[..],
                "NV12 UV mismatch for {w}x{h}"
            );

            // Dispatched SIMD + persistent pool I420
            let (mut simd_y, mut simd_u, mut simd_v) =
                (vec![0u8; y_len], vec![0u8; c_len], vec![0u8; c_len]);
            bgra_to_i420_area_scaled(&bgra, w, h, w, h, &mut simd_y, &mut simd_u, &mut simd_v);
            assert_eq!(simd_y, ref_y_i420, "I420 Y mismatch for {w}x{h}");
            assert_eq!(simd_u, ref_u_i420, "I420 U mismatch for {w}x{h}");
            assert_eq!(simd_v, ref_v_i420, "I420 V mismatch for {w}x{h}");

            // Strided NV12 (4-byte aligned stride for GStreamer odd widths like 18 -> 20)
            let stride = (w + 3) & !3;
            let mut strided_y = vec![0xAAu8; stride * h];
            let mut strided_uv = vec![0x55u8; stride * (h / 2)];
            bgra_to_nv12_area_scaled_strided(
                &bgra,
                w,
                h,
                w,
                h,
                &mut strided_y,
                stride,
                &mut strided_uv,
                stride,
            );
            for row in 0..h {
                assert_eq!(
                    &strided_y[row * stride..row * stride + w],
                    &ref_y_nv12[row * w..(row + 1) * w],
                    "strided NV12 Y row {row} mismatch for {w}x{h}"
                );
            }
            for row in 0..(h / 2) {
                assert_eq!(
                    &strided_uv[row * stride..row * stride + w],
                    &ref_uv_nv12[row * w..(row + 1) * w],
                    "strided NV12 UV row {row} mismatch for {w}x{h}"
                );
            }
        }
    }

    #[test]
    fn scaled_nv12_matches_scaled_i420_interleaved() {
        let (sw, sh, dw, dh) = (64usize, 48usize, 32usize, 24usize);
        let bgra = make_pattern_bgra(sw, sh);
        let (mut y, mut u, mut v) = (
            vec![0u8; dw * dh],
            vec![0u8; (dw / 2) * (dh / 2)],
            vec![0u8; (dw / 2) * (dh / 2)],
        );
        bgra_to_i420_area_scaled(&bgra, sw, sh, dw, dh, &mut y, &mut u, &mut v);

        let mut nv12 = vec![0u8; dw * dh + dw * (dh / 2)];
        bgra_to_nv12_area_scaled(&bgra, sw, sh, dw, dh, &mut nv12);

        assert_eq!(&nv12[..dw * dh], &y[..]);
        for i in 0..u.len() {
            assert_eq!(nv12[dw * dh + i * 2], u[i]);
            assert_eq!(nv12[dw * dh + i * 2 + 1], v[i]);
        }
    }
}
