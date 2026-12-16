//! Multi-threaded CPU color-space conversion and box-filter downscaling (`BGRA -> I420` BT.601
//! limited range and `BGRA -> YUV444` BT.709).
//!
//! Extracted from `aether-codec/src/lib.rs` so pixel-conversion kernels are isolated and
//! independently unit-tested.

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

/// Downscales a tightly packed BGRA image (`src_w x src_h`) to `dst_w x dst_h` with an area filter
/// and converts it to I420 (BT.601 limited range, as expected by the Viewer shader) in one pass.
/// When the sizes match this is a plain colour conversion. Large frames are split across threads.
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
    let x_spans = area_spans(src_w, dst_w);
    let y_spans = area_spans(src_h, dst_h);

    let threads = if dst_w * dst_h >= 640 * 360 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
    } else {
        1
    };
    let pairs_per_band = pairs.div_ceil(threads).max(1);

    let job = |band_idx: usize, y_band: &mut [u8], u_band: &mut [u8], v_band: &mut [u8]| {
        let mut row0 = vec![[0u16; 3]; dst_w];
        let mut row1 = vec![[0u16; 3]; dst_w];
        let first_pair = band_idx * pairs_per_band;
        let band_pairs = u_band.len() / half_w;
        for p in 0..band_pairs {
            let dy = (first_pair + p) * 2;
            sample_row(bgra, src_w, &x_spans, y_spans[dy], &mut row0);
            sample_row(bgra, src_w, &x_spans, y_spans[dy + 1], &mut row1);
            for (dst, px) in y_band[(p * 2) * dst_w..(p * 2 + 1) * dst_w]
                .iter_mut()
                .zip(&row0)
            {
                *dst = luma(*px);
            }
            for (dst, px) in y_band[(p * 2 + 1) * dst_w..(p * 2 + 2) * dst_w]
                .iter_mut()
                .zip(&row1)
            {
                *dst = luma(*px);
            }
            for cx in 0..half_w {
                let (a, b) = (row0[cx * 2], row0[cx * 2 + 1]);
                let (c, d) = (row1[cx * 2], row1[cx * 2 + 1]);
                let avg = [
                    (a[0] + b[0] + c[0] + d[0] + 2) / 4,
                    (a[1] + b[1] + c[1] + d[1] + 2) / 4,
                    (a[2] + b[2] + c[2] + d[2] + 2) / 4,
                ];
                let (u, v) = chroma(avg);
                u_band[p * half_w + cx] = u;
                v_band[p * half_w + cx] = v;
            }
        }
    };

    let y_chunk = pairs_per_band * 2 * dst_w;
    let c_chunk = pairs_per_band * half_w;
    let c_len = half_w * pairs;
    let bands = y_out[..dst_w * dst_h]
        .chunks_mut(y_chunk)
        .zip(u_out[..c_len].chunks_mut(c_chunk))
        .zip(v_out[..c_len].chunks_mut(c_chunk))
        .enumerate();

    if threads <= 1 {
        for (idx, ((yb, ub), vb)) in bands {
            job(idx, yb, ub, vb);
        }
    } else {
        let job_ref = &job;
        std::thread::scope(|scope| {
            for (idx, ((yb, ub), vb)) in bands {
                scope.spawn(move || job_ref(idx, yb, ub, vb));
            }
        });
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

#[inline]
fn luma(rgb: [u16; 3]) -> u8 {
    let (r, g, b) = (i32::from(rgb[0]), i32::from(rgb[1]), i32::from(rgb[2]));
    (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16).clamp(0, 255) as u8
}

#[inline]
fn chroma(rgb: [u16; 3]) -> (u8, u8) {
    let (r, g, b) = (i32::from(rgb[0]), i32::from(rgb[1]), i32::from(rgb[2]));
    let u = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
    let v = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
    (u, v)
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
            u_plane[dst_row + col] = (((-29 * r - 99 * g + 128 * b) >> 8) + 128).clamp(0, 255) as u8;
            v_plane[dst_row + col] = (((128 * r - 116 * g - 12 * b) >> 8) + 128).clamp(0, 255) as u8;
        }
    }
    (y_plane, u_plane, v_plane)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
