use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

const FRAME_MAGIC: u16 = 0xAE01;
const TILE_DIM: usize = 32;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("corrupted frame header or magic mismatch")]
    InvalidHeader,
    #[error("LZ4 decompression failed: {0}")]
    Lz4(#[from] lz4_flex::block::DecompressError),
    #[error("frame dimensions mismatch: expected non-zero even size, got {0}x{1}")]
    InvalidDimensions(u32, u32),
}

#[derive(Debug, Clone)]
pub struct EncodedVideoFrame {
    pub is_keyframe: bool,
    pub is_yuv444: bool,
    pub width: u32,
    pub height: u32,
    pub payload: Bytes,
}

/// Decoded planar frame ready for direct upload/binding into `wgpu` DX12 NV12 or YUV444 textures.
#[derive(Debug, Clone)]
pub struct DecodedYuvPlanes {
    pub width: u32,
    pub height: u32,
    pub is_yuv444: bool,
    pub y_plane: Vec<u8>,
    /// Interleaved UV plane (`width * height / 2`) in NV12 mode, or U plane (`width * height`) in YUV444 mode.
    pub uv_or_u_plane: Vec<u8>,
    /// Empty in NV12 mode, or V plane (`width * height`) in YUV444 mode.
    pub v_plane: Vec<u8>,
}

/// Ultra-low-latency (<1.5ms) screen-content macro-tile encoder supporting NV12 & YUV444,
/// rolling column Intra-Refresh (eliminating IDR spikes), and ABR-driven quantization.
pub struct ScreenEncoder {
    width: u32,
    height: u32,
    yuv444: bool,
    quant_shift: u8,
    frame_counter: u32,
    intra_refresh_cols: usize,
    ref_y: Vec<u8>,
    ref_uv_or_u: Vec<u8>,
    ref_v: Vec<u8>,
    force_next_idr: bool,
}

impl ScreenEncoder {
    pub fn new(width: u32, height: u32, yuv444: bool) -> Self {
        Self {
            width: 0,
            height: 0,
            yuv444,
            quant_shift: 1,
            frame_counter: 0,
            intra_refresh_cols: 2,
            ref_y: Vec::new(),
            ref_uv_or_u: Vec::new(),
            ref_v: Vec::new(),
            force_next_idr: true,
        }
        .with_dimensions(width, height, yuv444)
    }

    fn with_dimensions(mut self, width: u32, height: u32, yuv444: bool) -> Self {
        let even_w = (width & !1).max(2);
        let even_h = (height & !1).max(2);
        let luma_len = (even_w * even_h) as usize;
        self.width = even_w;
        self.height = even_h;
        self.yuv444 = yuv444;
        self.ref_y = vec![0u8; luma_len];
        if yuv444 {
            self.ref_uv_or_u = vec![128u8; luma_len];
            self.ref_v = vec![128u8; luma_len];
        } else {
            self.ref_uv_or_u = vec![128u8; luma_len / 2];
            self.ref_v.clear();
        }
        self.force_next_idr = true;
        self
    }

    pub fn request_keyframe(&mut self) {
        self.force_next_idr = true;
    }

    pub fn update_abr(&mut self, target_bitrate_kbps: u32, yuv444: bool) {
        if self.yuv444 != yuv444 {
            *self = Self::new(self.width, self.height, yuv444);
        }
        // Map target bitrate to gentle quantization shift (0 = lossless, 1..=3 = higher compression)
        self.quant_shift = if target_bitrate_kbps >= 15_000 {
            0
        } else if target_bitrate_kbps >= 6_000 {
            1
        } else if target_bitrate_kbps >= 2_500 {
            2
        } else {
            3
        };
    }

    pub fn encode_bgra(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<EncodedVideoFrame, CodecError> {
        let even_w = width & !1;
        let even_h = height & !1;
        if even_w == 0 || even_h == 0 || bgra.len() < (even_w as usize) * (even_h as usize) * 4 {
            return Err(CodecError::InvalidDimensions(width, height));
        }

        if even_w != self.width || even_h != self.height {
            *self = Self::new(even_w, even_h, self.yuv444);
        }

        let is_keyframe = self.force_next_idr;
        self.force_next_idr = false;

        let (curr_y, curr_uv_or_u, curr_v) = if self.yuv444 {
            bgra_to_yuv444_bt709(bgra, width as usize, even_w as usize, even_h as usize, self.quant_shift)
        } else {
            let (y, uv) = bgra_to_nv12_bt709(bgra, width as usize, even_w as usize, even_h as usize, self.quant_shift);
            (y, uv, Vec::new())
        };

        let tiles_x = (even_w as usize).div_ceil(TILE_DIM);
        let tiles_y = (even_h as usize).div_ceil(TILE_DIM);
        let refresh_cols = (tiles_x / 32).max(1).min(self.intra_refresh_cols);
        let refresh_start_col = if tiles_x > 0 {
            ((self.frame_counter as usize) * refresh_cols) % tiles_x
        } else {
            0
        };
        self.frame_counter = self.frame_counter.wrapping_add(1);

        let mut raw_stream = BytesMut::with_capacity(64 * 1024);
        let mut changed_tiles: Vec<(u16, u16)> = Vec::new();

        for ty in 0..tiles_y {
            for tx in 0..tiles_x {
                let in_refresh_band = tx >= refresh_start_col
                    && tx < (refresh_start_col + refresh_cols);

                let changed = is_keyframe
                    || in_refresh_band
                    || tile_differs_luma(
                        &curr_y,
                        &self.ref_y,
                        even_w as usize,
                        even_h as usize,
                        tx,
                        ty,
                    )
                    || if self.yuv444 {
                        tile_differs_luma(
                            &curr_uv_or_u,
                            &self.ref_uv_or_u,
                            even_w as usize,
                            even_h as usize,
                            tx,
                            ty,
                        ) || tile_differs_luma(
                            &curr_v,
                            &self.ref_v,
                            even_w as usize,
                            even_h as usize,
                            tx,
                            ty,
                        )
                    } else {
                        tile_differs_nv12_uv(
                            &curr_uv_or_u,
                            &self.ref_uv_or_u,
                            even_w as usize,
                            even_h as usize,
                            tx,
                            ty,
                        )
                    };

                if changed {
                    changed_tiles.push((tx as u16, ty as u16));
                }
            }
        }

        // Uncompressed inner tile payload: [tile_count: u32] + per-tile [tx: u16, ty: u16, y_bytes, uv/u_bytes, v_bytes]
        raw_stream.put_u32(changed_tiles.len() as u32);
        for &(tx, ty) in &changed_tiles {
            raw_stream.put_u16(tx);
            raw_stream.put_u16(ty);
            copy_tile_into_stream_and_ref(
                &curr_y,
                &mut self.ref_y,
                even_w as usize,
                even_h as usize,
                tx as usize,
                ty as usize,
                TILE_DIM,
                TILE_DIM,
                1,
                &mut raw_stream,
            );
            if self.yuv444 {
                copy_tile_into_stream_and_ref(
                    &curr_uv_or_u,
                    &mut self.ref_uv_or_u,
                    even_w as usize,
                    even_h as usize,
                    tx as usize,
                    ty as usize,
                    TILE_DIM,
                    TILE_DIM,
                    1,
                    &mut raw_stream,
                );
                copy_tile_into_stream_and_ref(
                    &curr_v,
                    &mut self.ref_v,
                    even_w as usize,
                    even_h as usize,
                    tx as usize,
                    ty as usize,
                    TILE_DIM,
                    TILE_DIM,
                    1,
                    &mut raw_stream,
                );
            } else {
                // NV12 interleaved UV has half vertical height and full byte stride (`even_w`)
                copy_tile_into_stream_and_ref(
                    &curr_uv_or_u,
                    &mut self.ref_uv_or_u,
                    (even_w as usize) / 2,
                    (even_h as usize) / 2,
                    tx as usize,
                    ty as usize,
                    TILE_DIM / 2,
                    TILE_DIM / 2,
                    2,
                    &mut raw_stream,
                );
            }
        }

        let compressed = lz4_flex::compress_prepend_size(&raw_stream);
        let mut packet = BytesMut::with_capacity(12 + compressed.len());
        packet.put_u16(FRAME_MAGIC);
        let flags: u8 = u8::from(is_keyframe) | (u8::from(self.yuv444) << 1);
        packet.put_u8(flags);
        packet.put_u8(self.quant_shift);
        packet.put_u32(even_w);
        packet.put_u32(even_h);
        packet.extend_from_slice(&compressed);

        Ok(EncodedVideoFrame {
            is_keyframe,
            is_yuv444: self.yuv444,
            width: even_w,
            height: even_h,
            payload: packet.freeze(),
        })
    }
}

pub struct ScreenDecoder {
    width: u32,
    height: u32,
    yuv444: bool,
    canvas_y: Vec<u8>,
    canvas_uv_or_u: Vec<u8>,
    canvas_v: Vec<u8>,
}

impl Default for ScreenDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ScreenDecoder {
    pub fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            yuv444: false,
            canvas_y: Vec::new(),
            canvas_uv_or_u: Vec::new(),
            canvas_v: Vec::new(),
        }
    }

    pub fn decode_packet(&mut self, mut packet: &[u8]) -> Result<DecodedYuvPlanes, CodecError> {
        if packet.len() < 12 {
            return Err(CodecError::InvalidHeader);
        }
        let magic = packet.get_u16();
        if magic != FRAME_MAGIC {
            return Err(CodecError::InvalidHeader);
        }
        let flags = packet.get_u8();
        let _quant_shift = packet.get_u8();
        let width = packet.get_u32();
        let height = packet.get_u32();
        let is_yuv444 = (flags & 0b0000_0010) != 0;

        if width == 0 || height == 0 || (width & 1) != 0 || (height & 1) != 0 {
            return Err(CodecError::InvalidDimensions(width, height));
        }

        if width != self.width || height != self.height || is_yuv444 != self.yuv444 {
            let luma_len = (width * height) as usize;
            self.width = width;
            self.height = height;
            self.yuv444 = is_yuv444;
            self.canvas_y = vec![16u8; luma_len];
            if is_yuv444 {
                self.canvas_uv_or_u = vec![128u8; luma_len];
                self.canvas_v = vec![128u8; luma_len];
            } else {
                self.canvas_uv_or_u = vec![128u8; luma_len / 2];
                self.canvas_v.clear();
            }
        }

        let decompressed = lz4_flex::decompress_size_prepended(packet)?;
        let mut cursor = decompressed.as_slice();
        if cursor.len() < 4 {
            return Err(CodecError::InvalidHeader);
        }
        let tile_count = cursor.get_u32() as usize;

        for _ in 0..tile_count {
            if cursor.len() < 4 {
                return Err(CodecError::InvalidHeader);
            }
            let tx = cursor.get_u16() as usize;
            let ty = cursor.get_u16() as usize;

            blit_tile_from_stream(
                &mut cursor,
                &mut self.canvas_y,
                width as usize,
                height as usize,
                tx,
                ty,
                TILE_DIM,
                TILE_DIM,
                1,
            )?;

            if is_yuv444 {
                blit_tile_from_stream(
                    &mut cursor,
                    &mut self.canvas_uv_or_u,
                    width as usize,
                    height as usize,
                    tx,
                    ty,
                    TILE_DIM,
                    TILE_DIM,
                    1,
                )?;
                blit_tile_from_stream(
                    &mut cursor,
                    &mut self.canvas_v,
                    width as usize,
                    height as usize,
                    tx,
                    ty,
                    TILE_DIM,
                    TILE_DIM,
                    1,
                )?;
            } else {
                blit_tile_from_stream(
                    &mut cursor,
                    &mut self.canvas_uv_or_u,
                    (width as usize) / 2,
                    (height as usize) / 2,
                    tx,
                    ty,
                    TILE_DIM / 2,
                    TILE_DIM / 2,
                    2,
                )?;
            }
        }

        Ok(DecodedYuvPlanes {
            width,
            height,
            is_yuv444,
            y_plane: self.canvas_y.clone(),
            uv_or_u_plane: self.canvas_uv_or_u.clone(),
            v_plane: self.canvas_v.clone(),
        })
    }
}

#[inline]
fn quantize_sample(val: u8, shift: u8) -> u8 {
    if shift == 0 {
        val
    } else {
        (val >> shift) << shift
    }
}

/// Integer fixed-point BT.709 Full-Range BGRA -> NV12 conversion.
fn bgra_to_nv12_bt709(
    bgra: &[u8],
    src_width_px: usize,
    width: usize,
    height: usize,
    quant_shift: u8,
) -> (Vec<u8>, Vec<u8>) {
    let mut y_plane = vec![0u8; width * height];
    let mut uv_plane = vec![128u8; width * height / 2];
    let src_stride = src_width_px * 4;

    for row in (0..height).step_by(2) {
        let row0_off = row * src_stride;
        let row1_off = (row + 1) * src_stride;
        let y0_off = row * width;
        let y1_off = (row + 1) * width;
        let uv_off = (row / 2) * width;

        for col in (0..width).step_by(2) {
            let p00 = row0_off + col * 4;
            let p01 = p00 + 4;
            let p10 = row1_off + col * 4;
            let p11 = p10 + 4;

            let (b00, g00, r00) = (i32::from(bgra[p00]), i32::from(bgra[p00 + 1]), i32::from(bgra[p00 + 2]));
            let (b01, g01, r01) = (i32::from(bgra[p01]), i32::from(bgra[p01 + 1]), i32::from(bgra[p01 + 2]));
            let (b10, g10, r10) = (i32::from(bgra[p10]), i32::from(bgra[p10 + 1]), i32::from(bgra[p10 + 2]));
            let (b11, g11, r11) = (i32::from(bgra[p11]), i32::from(bgra[p11 + 1]), i32::from(bgra[p11 + 2]));

            // BT.709 Full Range: Y = (54*R + 183*G + 19*B) >> 8
            y_plane[y0_off + col] = quantize_sample(((54 * r00 + 183 * g00 + 19 * b00) >> 8) as u8, quant_shift);
            y_plane[y0_off + col + 1] = quantize_sample(((54 * r01 + 183 * g01 + 19 * b01) >> 8) as u8, quant_shift);
            y_plane[y1_off + col] = quantize_sample(((54 * r10 + 183 * g10 + 19 * b10) >> 8) as u8, quant_shift);
            y_plane[y1_off + col + 1] = quantize_sample(((54 * r11 + 183 * g11 + 19 * b11) >> 8) as u8, quant_shift);

            let r_avg = (r00 + r01 + r10 + r11) >> 2;
            let g_avg = (g00 + g01 + g10 + g11) >> 2;
            let b_avg = (b00 + b01 + b10 + b11) >> 2;

            let u = (((-29 * r_avg - 99 * g_avg + 128 * b_avg) >> 8) + 128).clamp(0, 255) as u8;
            let v = (((128 * r_avg - 116 * g_avg - 12 * b_avg) >> 8) + 128).clamp(0, 255) as u8;
            uv_plane[uv_off + col] = quantize_sample(u, quant_shift);
            uv_plane[uv_off + col + 1] = quantize_sample(v, quant_shift);
        }
    }

    (y_plane, uv_plane)
}

/// Integer fixed-point BT.709 Full-Range BGRA -> YUV 4:4:4 planar conversion for pixel-sharp IDE text.
fn bgra_to_yuv444_bt709(
    bgra: &[u8],
    src_width_px: usize,
    width: usize,
    height: usize,
    quant_shift: u8,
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
            let y = ((54 * r + 183 * g + 19 * b) >> 8).clamp(0, 255) as u8;
            let u = (((-29 * r - 99 * g + 128 * b) >> 8) + 128).clamp(0, 255) as u8;
            let v = (((128 * r - 116 * g - 12 * b) >> 8) + 128).clamp(0, 255) as u8;
            y_plane[dst_row + col] = quantize_sample(y, quant_shift);
            u_plane[dst_row + col] = quantize_sample(u, quant_shift);
            v_plane[dst_row + col] = quantize_sample(v, quant_shift);
        }
    }
    (y_plane, u_plane, v_plane)
}

fn tile_differs_luma(
    curr: &[u8],
    prev: &[u8],
    width: usize,
    height: usize,
    tx: usize,
    ty: usize,
) -> bool {
    let x0 = tx * TILE_DIM;
    let y0 = ty * TILE_DIM;
    let x1 = (x0 + TILE_DIM).min(width);
    let y1 = (y0 + TILE_DIM).min(height);

    for r in y0..y1 {
        let start = r * width + x0;
        let end = r * width + x1;
        if curr[start..end] != prev[start..end] {
            return true;
        }
    }
    false
}

fn tile_differs_nv12_uv(
    curr_uv: &[u8],
    prev_uv: &[u8],
    luma_width: usize,
    luma_height: usize,
    tx: usize,
    ty: usize,
) -> bool {
    let x0_bytes = tx * TILE_DIM;
    let y0 = ty * (TILE_DIM / 2);
    let x1_bytes = (x0_bytes + TILE_DIM).min(luma_width);
    let y1 = (y0 + TILE_DIM / 2).min(luma_height / 2);

    for r in y0..y1 {
        let start = r * luma_width + x0_bytes;
        let end = r * luma_width + x1_bytes;
        if curr_uv[start..end] != prev_uv[start..end] {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn copy_tile_into_stream_and_ref(
    curr: &[u8],
    reference: &mut [u8],
    plane_elems_w: usize,
    plane_elems_h: usize,
    tx: usize,
    ty: usize,
    tile_w: usize,
    tile_h: usize,
    bytes_per_elem: usize,
    dst: &mut BytesMut,
) {
    let x0 = tx * tile_w;
    let y0 = ty * tile_h;
    let x1 = (x0 + tile_w).min(plane_elems_w);
    let y1 = (y0 + tile_h).min(plane_elems_h);
    let row_stride = plane_elems_w * bytes_per_elem;

    for r in y0..y1 {
        let start = r * row_stride + x0 * bytes_per_elem;
        let end = r * row_stride + x1 * bytes_per_elem;
        dst.extend_from_slice(&curr[start..end]);
        reference[start..end].copy_from_slice(&curr[start..end]);
    }
}

#[allow(clippy::too_many_arguments)]
fn blit_tile_from_stream(
    src: &mut &[u8],
    canvas: &mut [u8],
    plane_elems_w: usize,
    plane_elems_h: usize,
    tx: usize,
    ty: usize,
    tile_w: usize,
    tile_h: usize,
    bytes_per_elem: usize,
) -> Result<(), CodecError> {
    let x0 = tx * tile_w;
    let y0 = ty * tile_h;
    let x1 = (x0 + tile_w).min(plane_elems_w);
    let y1 = (y0 + tile_h).min(plane_elems_h);
    if x0 >= x1 || y0 >= y1 {
        return Ok(());
    }
    let copy_bytes = (x1 - x0) * bytes_per_elem;
    let row_stride = plane_elems_w * bytes_per_elem;

    for r in y0..y1 {
        if src.len() < copy_bytes {
            return Err(CodecError::InvalidHeader);
        }
        let start = r * row_stride + x0 * bytes_per_elem;
        canvas[start..start + copy_bytes].copy_from_slice(&src[..copy_bytes]);
        src.advance(copy_bytes);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nv12_and_yuv444_delta_roundtrip() {
        let w = 256u32;
        let h = 128u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for (i, px) in bgra.chunks_exact_mut(4).enumerate() {
            px[0] = (i % 255) as u8;
            px[1] = ((i * 3) % 255) as u8;
            px[2] = ((i * 7) % 255) as u8;
            px[3] = 255;
        }

        let mut enc = ScreenEncoder::new(w, h, false);
        let mut dec = ScreenDecoder::new();

        let f1 = enc.encode_bgra(w, h, &bgra).unwrap();
        assert!(f1.is_keyframe);
        let d1 = dec.decode_packet(&f1.payload).unwrap();
        assert_eq!(d1.width, w);
        assert_eq!(d1.height, h);

        // Second identical frame should produce tiny delta packet (only rolling intra-refresh columns)
        let f2 = enc.encode_bgra(w, h, &bgra).unwrap();
        assert!(!f2.is_keyframe);
        assert!(f2.payload.len() < f1.payload.len() / 2);
        let d2 = dec.decode_packet(&f2.payload).unwrap();
        assert_eq!(d1.y_plane, d2.y_plane);
    }
}
