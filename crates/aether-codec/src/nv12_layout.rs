//! Geometry and zero-poison sanity checks for locked/staged decoder NV12 surfaces, kept free of
//! COM types so they are 100% unit-testable on any platform.
//!
//! The decoder hands back a surface whose rows are `pitch` bytes apart. The luma plane occupies
//! `rows` rows and the interleaved `UV` plane starts right after it (`rows` can exceed the picture
//! height because decoders pad it). The packet header carries the size the Host *announced*, which
//! disagrees with the surface for the picture still in flight when the stream is resized, so every
//! copy bound has to come from the surface and mapped buffer ceiling, never from the header alone.

/// Validated copy region inside a locked or staged NV12 surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nv12Copy {
    /// Picture width in luma samples (even, never wider than the stride).
    pub width: usize,
    /// Picture height in luma rows (even).
    pub height: usize,
    /// Distance in bytes between consecutive rows.
    pub pitch: usize,
    /// Byte offset of the first `UV` row.
    pub uv_base: usize,
    /// Number of bytes of the surface that may be read.
    pub total: usize,
}

/// Plans how much of a surface may be copied.
///
/// * `announced`: picture size from the packet header.
/// * `decoded`: output size the decoder reports (`0` = unknown, fall back to `announced`).
/// * `pitch`: row stride in bytes.
/// * `surface_rows`: luma rows of the surface (padding included); raised to the picture height
///   when smaller.
/// Aligns cropped display dimensions up to the hardware SPS coded CTU/macroblock grid:
/// * HEVC (`is_hevc = true`): 32x32 CTU alignment (`880 -> 896`, `1080 -> 1088`, `2160 -> 2176`),
///   matching NVIDIA NVENC (`maxCUSize = 32x32`) and Intel oneVPL SPS coded dimensions.
/// * H.264 (`is_hevc = false`): 16x16 macroblock alignment (`1080 -> 1088`).
#[inline]
pub const fn align_coded_decode_dims(is_hevc: bool, width: u32, height: u32) -> (u32, u32) {
    let align = if is_hevc { 32u32 } else { 16u32 };
    let mask = !(align - 1);
    let w = if width < 2 { 2 } else { width };
    let h = if height < 2 { 2 } else { height };
    ((w.saturating_add(align - 1)) & mask, (h.saturating_add(align - 1)) & mask)
}

/// Computes the 64-pixel-aligned DX11 NV12 decoder surface pool dimensions `(pool_w, pool_h)` for
/// AMD AMF VCN hardware decoding (`AMF_VIDEO_DECODER_ADAPTIVE_RESOLUTION_CHANGE = true`).
///
/// Why the VCN decoder `ID3D11Texture2D` pool itself (not a post-decode staging copy!) must be
/// at least `(1920, 1088)` and 64-row aligned:
/// 1. When `AdaptiveResolutionChange = false` and `Init` is given a 16-aligned but non-32-aligned
///    height (such as `1792x1008`, `1008 = 63 * 16`, `1008 % 32 = 16`), AMD VCN allocates its
///    `D3D11_BIND_DECODER` `NV12` surface with `Height = 1008` (`UV` starts at row `1008`), while
///    the incoming HEVC bitstream encodes `32` `32x32` CTU rows (`1024` Luma rows `0..1023`). VCN's
///    32nd Luma CTU write (`rows 1008..1023`, containing edge-replicated bottom-taskbar Luma `Y`)
///    physically overwrites `UV` rows `0..15` inside the DX11 decoder texture in VRAM, rendering
///    the top 32 pixels of the viewport neon green (`RGB(88, 255, 63)`).
/// 2. Conversely, D3D11 requires planar `DXGI_FORMAT_NV12` `CopySubresourceRegion` (`pSrcBox = NULL`)
///    to have identical source and destination dimensions (`staging == src_tex`).
/// 3. Keeping VCN's decoder DPB pool at `(1920, 1088)` (`1920 = 30 * 64`, `1088 = 17 * 64`) for all
///    `<= 1080p` streams (and 64-aligned `((w + 63) & !63, (h + 63) & !63)` above `1920x1088`, e.g.
///    `3840x2176` for 4K) ensures `src_tex.Height >= align32(h)` with zero Plane-0/Plane-1 overlap,
///    zero component teardowns during window dragging, and exact `1:1` staging subresource copies.
#[inline]
pub const fn align_amf_decode_pool_dims(width: u32, height: u32) -> (u32, u32) {
    let w = if width <= 1920 {
        1920
    } else {
        (width.saturating_add(63)) & !63
    };
    let h = if height <= 1088 {
        1088
    } else {
        (height.saturating_add(63)) & !63
    };
    (w, h)
}

/// Height to initialise AMD's AMF decoder with, given the stream's coding block size (HEVC CTB
/// or AV1 superblock).
///
/// AMF sizes its NV12 surfaces from the `Init` height, padded only to 16 rows, while the video
/// engine writes whole blocks. A 3840x2160 picture in 32x32 CTUs writes 2176 luma rows into a
/// 2160-row surface; the last 16 land on the chroma plane and show as a green band across the top
/// 32 pixels. Heights that the 16-row padding already covers are returned unchanged.
#[inline]
pub const fn amf_decode_surface_height(height: u32, block: u32) -> u32 {
    let row_padded = height.saturating_add(15) / 16 * 16;
    let block_padded = height.saturating_add(block - 1) / block * block;
    if block_padded > row_padded {
        block_padded
    } else {
        height
    }
}

/// Infers the true vertical Luma row pitch (`VPitch`, i.e. row index where the interleaved `UV`
/// plane starts) of a mapped 1:1 `D3D11_USAGE_STAGING` `DXGI_FORMAT_NV12` subresource ONLY when
/// `D3D11_MAPPED_SUBRESOURCE.DepthPitch` explicitly proves WDDM mapped `implied_rows * 3 / 2 * pitch`
/// bytes (never extending beyond `st_h` when `DepthPitch == 0`).
#[inline]
pub fn infer_nv12_surface_rows(st_h: u32, pitch: usize, depth_pitch: u32) -> usize {
    let base_rows = (st_h as usize).max(2);
    if pitch == 0 || depth_pitch == 0 {
        return base_rows;
    }
    let dp = depth_pitch as usize;
    let implied_rows = dp.saturating_mul(2) / (3 * pitch);
    if implied_rows > base_rows
        && (implied_rows & 1) == 0
        && implied_rows.saturating_mul(3).saturating_mul(pitch) == dp.saturating_mul(2)
        && implied_rows <= base_rows + 128
    {
        implied_rows
    } else {
        base_rows
    }
}

/// Counts leading zero-padded rows (`U <= 1, V <= 1` across the entire row) at the start of an
/// NV12 `UV` plane region (`0` when row 0 already holds valid chroma or when the whole plane is
/// zero-poisoned with no valid chroma row after the gap).
pub fn count_leading_zero_uv_rows(
    uv_region: &[u8],
    pitch: usize,
    width: usize,
    max_scan_rows: usize,
) -> usize {
    let w = width & !1;
    if w < 4 || pitch < w || max_scan_rows == 0 {
        return 0;
    }

    let row_is_all_zero_uv = |row_slice: &[u8]| -> bool {
        const SAMPLES: usize = 16;
        let pairs = w / 2;
        for s in 0..SAMPLES {
            let pair_idx = ((s * (pairs - 1)) / (SAMPLES - 1)).min(pairs - 1);
            let off = pair_idx * 2;
            if row_slice[off] > 1 || row_slice[off + 1] > 1 {
                return false;
            }
        }
        true
    };

    let limit = max_scan_rows.min(64);
    let mut zero_rows = 0usize;
    for r in 0..=limit {
        let start = r.saturating_mul(pitch);
        let Some(row_slice) = uv_region.get(start..start + w) else {
            return 0;
        };
        if row_is_all_zero_uv(row_slice) {
            if r == limit {
                return 0;
            }
            zero_rows += 1;
        } else {
            return zero_rows;
        }
    }
    0
}

/// Pure-CPU in-place shift repair for packed `width * chroma_rows` NV12 `UV` planes when a WDDM
/// driver inserted `leading_zero_rows` of `0x00` vertical Luma padding before the real `UV` plane
/// without reporting the enlarged slice in `DepthPitch` (zero D3D11 / AMF calls, zero OOB reads).
pub fn repair_shifted_uv_plane_in_place(
    uv_plane: &mut [u8],
    width: usize,
    chroma_rows: usize,
    leading_zero_rows: usize,
) {
    let w = width & !1;
    if w == 0
        || chroma_rows == 0
        || leading_zero_rows == 0
        || leading_zero_rows >= chroma_rows
        || uv_plane.len() < w * chroma_rows
    {
        return;
    }
    let valid_rows = chroma_rows - leading_zero_rows;
    uv_plane.copy_within(leading_zero_rows * w..chroma_rows * w, 0);
    let last_valid_start = (valid_rows - 1) * w;
    for r in valid_rows..chroma_rows {
        uv_plane.copy_within(last_valid_start..last_valid_start + w, r * w);
    }
}

pub fn plan_nv12_copy(
    announced: (u32, u32),
    decoded: (u32, u32),
    pitch: usize,
    surface_rows: usize,
) -> Result<Nv12Copy, String> {
    plan_nv12_copy_bounded(announced, decoded, pitch, surface_rows, None)
}

/// Like [`plan_nv12_copy`], additionally constrained by the physical byte ceiling `mapped_len`
/// reported by `IMF2DBuffer2::Lock2DSize` / `IMFMediaBuffer::Lock`.
///
/// On AMD APU WDDM drivers, `ID3D11Texture2D::GetDesc` on a pre-allocated 4K DXVA pool can report
/// `Height = 2160` while `Lock2DSize` for an active `1920x1080` frame only maps `pitch * 1088 * 3 / 2`
/// bytes (`mapped_len`). Clamping `surface_rows` to the mapped NV12 capacity and rejecting any plan
/// whose read range exceeds `mapped_len` eliminates `0xC0000005` out-of-bounds read crashes.
pub fn plan_nv12_copy_bounded(
    announced: (u32, u32),
    decoded: (u32, u32),
    pitch: usize,
    surface_rows: usize,
    mapped_len: Option<usize>,
) -> Result<Nv12Copy, String> {
    let limit_w = if decoded.0 > 0 { decoded.0 } else { announced.0 };
    let limit_h = if decoded.1 > 0 { decoded.1 } else { announced.1 };
    let width = ((announced.0.min(limit_w) & !1) as usize).min(pitch & !1);
    let height = (announced.1.min(limit_h) & !1) as usize;
    if width == 0 || height == 0 {
        return Err(format!(
            "empty decoded picture ({width}x{height}, pitch {pitch})"
        ));
    }

    let mut rows = surface_rows.max(height);
    if let Some(buf_len) = mapped_len {
        let max_mapped_rows = ((buf_len.saturating_mul(2)) / (3 * pitch.max(1))) & !1;
        if rows > max_mapped_rows && max_mapped_rows >= height {
            rows = max_mapped_rows;
        }
    }

    let uv_base = pitch
        .checked_mul(rows)
        .ok_or_else(|| "NV12 surface geometry overflow (uv_base)".to_string())?;
    let uv_bytes = pitch
        .checked_mul(rows / 2)
        .ok_or_else(|| "NV12 surface geometry overflow (uv_bytes)".to_string())?;
    let total = uv_base
        .checked_add(uv_bytes)
        .ok_or_else(|| "NV12 surface geometry overflow (total)".to_string())?;
    let luma_end = (height - 1)
        .checked_mul(pitch)
        .and_then(|v| v.checked_add(width))
        .ok_or_else(|| "NV12 surface geometry overflow (luma_end)".to_string())?;
    let chroma_end = (height / 2)
        .saturating_sub(1)
        .checked_mul(pitch)
        .and_then(|v| uv_base.checked_add(v))
        .and_then(|v| v.checked_add(width))
        .ok_or_else(|| "NV12 surface geometry overflow (chroma_end)".to_string())?;
    let read_end = luma_end.max(chroma_end);
    if read_end > total {
        return Err(format!(
            "decoded picture {width}x{height} exceeds surface (pitch {pitch}, rows {rows}, need {read_end}, have {total})"
        ));
    }
    if let Some(buf_len) = mapped_len {
        if read_end > buf_len {
            return Err(format!(
                "decoded picture {width}x{height} exceeds mapped buffer ({buf_len} < {read_end}, pitch {pitch}, rows {rows})"
            ));
        }
        return Ok(Nv12Copy {
            width,
            height,
            pitch,
            uv_base,
            total: total.min(buf_len),
        });
    }
    Ok(Nv12Copy {
        width,
        height,
        pitch,
        uv_base,
        total,
    })
}

/// Fast (`<0.01 ms`) 64-point uniform grid canary detecting unmapped/un-detiled zero-filled GPU
/// NV12 surfaces (`Y <= 1, U <= 1, V <= 1`).
///
/// Under every YUV standard (BT.601/BT.709 Studio AND Full-Range), `(Y <= 1, U <= 1, V <= 1)` lies
/// outside the valid RGB `[0, 255]^3` color cube (pitch-black RGB `(0,0,0)` has neutral chroma
/// `U = 128, V = 128`; pure green has `Y ~ 173`), and when fed to the YUV->RGB presenter shader
/// renders as a solid green screen (`RGB(0, 77, 0)`). Catching it here prevents green flashes and
/// triggers immediate hardware failover / codec degradation.
pub fn is_nv12_zero_poisoned(
    y_plane: &[u8],
    uv_plane: &[u8],
    width: usize,
    height: usize,
) -> bool {
    let w = width & !1;
    let h = height & !1;
    if w == 0 || h == 0 {
        return true;
    }
    let ch = h / 2;
    if y_plane.len() < w * h || uv_plane.len() < w * ch {
        return true;
    }

    const GRID: usize = 8;
    let mut total_samples = 0usize;
    let mut illegal_zero_samples = 0usize;
    for gy in 0..GRID {
        let py = ((gy * (h - 1)) / (GRID - 1)).min(h - 1);
        let cy = (py / 2).min(ch - 1);
        for gx in 0..GRID {
            let px = ((gx * (w - 1)) / (GRID - 1)).min(w - 1);
            let uv_x = (px & !1).min(w - 2);
            let y = y_plane[py * w + px];
            let u = uv_plane[cy * w + uv_x];
            let v = uv_plane[cy * w + uv_x + 1];
            total_samples += 1;
            if y <= 1 && u <= 1 && v <= 1 {
                illegal_zero_samples += 1;
            }
        }
    }
    // >= 61 / 64 (~95%) illegal `(0, 0, 0)` YUV samples indicates an uninitialized/un-detiled GPU buffer.
    illegal_zero_samples * 20 >= total_samples * 19
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Last byte offset (exclusive) a row-by-row copy of `plan` touches.
    fn copy_end(plan: &Nv12Copy) -> usize {
        let luma = (plan.height - 1) * plan.pitch + plan.width;
        let chroma = plan.uv_base + (plan.height / 2 - 1) * plan.pitch + plan.width;
        luma.max(chroma)
    }

    #[test]
    fn test_normal_picture_is_cropped_out_of_a_padded_surface() {
        let plan = plan_nv12_copy((1614, 908), (1616, 912), 1664, 912).unwrap();
        assert_eq!((plan.width, plan.height), (1614, 908));
        assert_eq!(plan.uv_base, 1664 * 912);
        assert_eq!(plan.total, 1664 * 912 * 3 / 2);
        assert!(copy_end(&plan) <= plan.total);
    }

    #[test]
    fn test_in_flight_picture_of_the_old_size_is_not_read_with_the_new_header() {
        let plan = plan_nv12_copy((1672, 940), (1616, 912), 1664, 912).unwrap();
        assert_eq!((plan.width, plan.height), (1616, 912));
        assert!(copy_end(&plan) <= plan.total);
    }

    #[test]
    fn test_width_is_never_larger_than_the_stride_even_if_the_decoder_size_is_unknown() {
        let plan = plan_nv12_copy((1672, 940), (0, 0), 1664, 940).unwrap();
        assert_eq!(plan.width, 1664);
        assert!(copy_end(&plan) <= plan.total);
        assert_eq!(copy_end(&plan), plan.total, "last chroma row ends exactly at the surface end");
    }

    #[test]
    fn test_surface_rows_smaller_than_the_picture_are_raised() {
        let plan = plan_nv12_copy((640, 480), (640, 480), 640, 100).unwrap();
        assert_eq!(plan.uv_base, 640 * 480);
        assert!(copy_end(&plan) <= plan.total);
    }

    #[test]
    fn test_bounded_copy_clamps_4k_placeholder_rows_to_actual_1080p_mapped_buffer() {
        // Reproduces the AMD APU Lock2DSize crash: 4K DXVA placeholder reported 2160 surface_rows,
        // while Lock2DSize mapped a 1920x1088 NV12 staging buffer (buf_len = 1920 * 1088 * 3 / 2).
        let buf_len = 1920 * 1088 * 3 / 2;
        let plan =
            plan_nv12_copy_bounded((1920, 1080), (1920, 1088), 1920, 2160, Some(buf_len)).unwrap();
        assert_eq!((plan.width, plan.height), (1920, 1080));
        assert_eq!(plan.uv_base, 1920 * 1088);
        assert!(copy_end(&plan) <= buf_len);
        assert!(plan.total <= buf_len);

        // Truly truncated mapped buffer smaller than 1920x1080 NV12 is rejected cleanly instead of crashing.
        assert!(plan_nv12_copy_bounded((1920, 1080), (1920, 1080), 1920, 1080, Some(1024)).is_err());
    }

    #[test]
    fn test_zero_poisoned_green_frame_canary_distinguishes_zero_buffer_from_black_and_green() {
        let (w, h) = (1920usize, 1080usize);
        // 1. Un-detiled / unmapped AMD zero buffer (Y=0, U=0, V=0 -> RGB(0, 77, 0) green screen): caught!
        let zero_y = vec![0u8; w * h];
        let zero_uv = vec![0u8; w * (h / 2)];
        assert!(is_nv12_zero_poisoned(&zero_y, &zero_uv, w, h));

        // 2. Valid Studio-range pitch-black desktop (Y=16, U=128, V=128): NOT poisoned!
        let black_y = vec![16u8; w * h];
        let neutral_uv = vec![128u8; w * (h / 2)];
        assert!(!is_nv12_zero_poisoned(&black_y, &neutral_uv, w, h));

        // 3. Valid Full-range pitch-black desktop (Y=0, U=128, V=128): NOT poisoned!
        assert!(!is_nv12_zero_poisoned(&zero_y, &neutral_uv, w, h));

        // 4. Genuine bright-green desktop wallpaper (BT.709 RGB(0,255,0) -> Y=173, U=42, V=26): NOT poisoned!
        let green_y = vec![173u8; w * h];
        let mut green_uv = Vec::with_capacity(w * (h / 2));
        for _ in 0..(w / 2) * (h / 2) {
            green_uv.push(42);
            green_uv.push(26);
        }
        assert!(!is_nv12_zero_poisoned(&green_y, &green_uv, w, h));
    }

    #[test]
    fn test_align_coded_decode_dims_prevents_nvenc_to_amf_resolution_changed_loop() {
        // Reproduces exact dimensions from NVIDIA NVENC Direct HEVC -> AMD AMF UVD/VCN logs:
        // - Windowed 1536x880 -> HEVC 32-CTU padded SPS 1536x896
        // - 1080p 1920x1080   -> HEVC 32-CTU padded SPS 1920x1088
        // - 4K UHD 3840x2160  -> HEVC 32-CTU padded SPS 3840x2176
        assert_eq!(align_coded_decode_dims(true, 1536, 880), (1536, 896));
        assert_eq!(align_coded_decode_dims(true, 1920, 1080), (1920, 1088));
        assert_eq!(align_coded_decode_dims(true, 3840, 2160), (3840, 2176));
        assert_eq!(align_coded_decode_dims(true, 2560, 1440), (2560, 1440));
        // H.264 uses 16x16 macroblock alignment:
        assert_eq!(align_coded_decode_dims(false, 1536, 880), (1536, 880));
        assert_eq!(align_coded_decode_dims(false, 1920, 1080), (1920, 1088));
        assert_eq!(align_coded_decode_dims(false, 3840, 2160), (3840, 2160));
    }

    #[test]
    fn test_amf_decode_surface_height_covers_coding_blocks_the_16_row_padding_misses() {
        // (stream height, coding block size, Init height)
        for (h, block, exp) in [
            // 4K in NVENC's 32x32 CTUs or in 64x64 blocks: 2176 rows are written.
            (2160, 32, 2176),
            (2160, 64, 2176),
            (720, 32, 736),
            (1200, 64, 1216),
            (1440, 64, 1472),
            // Already covered by the 16-row padding: left exactly as announced.
            (1080, 32, 1080),
            (1080, 64, 1080),
            (1440, 32, 1440),
            (1600, 64, 1600),
            // H.264 macroblocks never need more than the 16-row padding.
            (2160, 16, 2160),
            (1080, 16, 1080),
        ] {
            assert_eq!(
                amf_decode_surface_height(h, block),
                exp,
                "height {h} with {block}px blocks"
            );
        }
    }

    #[test]
    fn test_amd_amf_decode_pool_dims_prevent_ctu_luma_overrun_into_uv_plane() {
        for (w, h, exp) in [
            (1280, 720, (1920, 1088)),
            (1536, 880, (1920, 1088)),
            (1568, 864, (1920, 1088)),
            (1792, 992, (1920, 1088)),
            (1792, 1008, (1920, 1088)),
            (1920, 1080, (1920, 1088)),
            (1920, 1200, (1920, 1216)),
            (2560, 1440, (2560, 1472)),
            (2624, 1760, (2624, 1792)),
            (2880, 1920, (2880, 1920)),
            (3840, 2160, (3840, 2176)),
        ] {
            let (pw, ph) = align_amf_decode_pool_dims(w, h);
            assert_eq!((pw, ph), exp, "unexpected pool for {w}x{h}");
            let (ctu_w, ctu_h) = align_coded_decode_dims(true, w, h);
            assert!(pw >= ctu_w && ph >= ctu_h, "pool {pw}x{ph} smaller than HEVC CTU {ctu_w}x{ctu_h}");
            assert_eq!(pw % 64, 0);
            assert_eq!(ph % 64, 0);
        }

        // Verify exact staging copy from `(1920, 1088)` adaptive pool crops `(1792, 1008)` & `(1792, 992)`
        // cleanly within `1920 * 1088 * 3 / 2` mapped bytes with zero OOB reads:
        let mapped_bytes = 1920 * 1088 * 3 / 2;
        for &(rw, rh) in &[(1792u32, 1008u32), (1792, 992), (1568, 864), (1920, 1080)] {
            let plan =
                plan_nv12_copy_bounded((rw, rh), (1920, 1088), 1920, 1088, Some(mapped_bytes))
                    .unwrap();
            assert_eq!((plan.width, plan.height), (rw as usize, rh as usize));
            assert_eq!(plan.uv_base, 1920 * 1088);
            assert!(copy_end(&plan) <= mapped_bytes);
        }

        // Also verify pure-CPU zero-UV gap detection & in-place repair when `DepthPitch == 0`:
        let pitch = 1792usize;
        assert_eq!(infer_nv12_surface_rows(1008, pitch, 0), 1008);
        let dp_1024 = (1024 * 3 / 2 * pitch) as u32;
        assert_eq!(infer_nv12_surface_rows(1008, pitch, dp_1024), 1024);

        let (w, ch, gap) = (1792usize, 504usize, 16usize);
        let mut packed_uv = vec![0u8; ch * w];
        packed_uv[gap * w..(gap + 1) * w].fill(96);
        packed_uv[(gap + 1) * w..].fill(140);
        assert_eq!(count_leading_zero_uv_rows(&packed_uv, w, w, 64), 16);
        repair_shifted_uv_plane_in_place(&mut packed_uv, w, ch, gap);
        assert_eq!(count_leading_zero_uv_rows(&packed_uv, w, w, 64), 0);
        assert!(packed_uv[..w].iter().all(|&b| b == 96));
        assert!(packed_uv[(ch - 1) * w..ch * w].iter().all(|&b| b == 140));
    }

    #[test]
    fn test_empty_pictures_are_rejected() {
        assert!(plan_nv12_copy((0, 480), (0, 0), 640, 480).is_err());
        assert!(plan_nv12_copy((640, 1), (640, 1), 640, 480).is_err());
        assert!(plan_nv12_copy((640, 480), (640, 480), 1, 480).is_err());
    }

    #[test]
    fn test_no_combination_of_sizes_can_read_outside_the_surface() {
        let sizes = [0u32, 2, 638, 640, 1000, 1614, 1616, 1672, 1920, 2080, 3840];
        let pitches = [2usize, 640, 1664, 1920, 2048, 3840];
        let rows = [0usize, 480, 912, 940, 1088, 2160];
        for &aw in &sizes {
            for &ah in &sizes {
                for &dw in &sizes {
                    for &dh in &sizes {
                        for &pitch in &pitches {
                            for &r in &rows {
                                if let Ok(plan) = plan_nv12_copy((aw, ah), (dw, dh), pitch, r) {
                                    assert!(
                                        copy_end(&plan) <= plan.total,
                                        "announced {aw}x{ah} decoded {dw}x{dh} pitch {pitch} rows {r}: {} > {}",
                                        copy_end(&plan),
                                        plan.total
                                    );
                                    assert!(plan.width <= pitch && plan.width % 2 == 0 && plan.height % 2 == 0);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
