//! Hybrid Build-to-Lossless (BTL) Per-Tile Progressive Lossless Engine.
//!
//! Combines zero-copy hardware video coding (AV1 / HEVC / H.264 during motion) with
//! **150 ms per-tile progressive lossless RGB refinement** inspired by HP Anyware (PCoIP Ultra),
//! Amazon DCV, and Citrix HDX Build-to-Lossless:
//!
//! - **Solid tiles (1 unique RGB)**: 3-byte literal (5,461x compression on IDE margins/backgrounds).
//! - **Code / UI / Terminal tiles (2..=256 unique RGB colors)**: stack-allocated exact palette
//!   extractor + 1/2/4/8-bit packed indices + Zstd level-1 compression (~150-450 B per 64x64 tile,
//!   100% bit-exact RGB8888, crisp ClearType/CJK text on every GPU including non-NVIDIA).
//! - **Design / Photo / Gradient tiles (>256 unique RGB colors)**: 100% pure-Rust memory-safe QOI
//!   RGB24 encoder + Zstd level-1 (or LZ4) compression (~15-25x faster than WebP Lossless, zero C
//!   image decoder attack surface, 100% bit-exact RGB8888).
//! - **Zero-ghosting synchronization**: [`wrap_video_with_btl_invalidation`] prepends an 8..=264-byte
//!   [`CODEC_TAG_BTL_WRAPPED`] header ONLY onto live video frames that overwrite previously refined
//!   tiles, carrying a monotonic `epoch` and exact tile rects so the Viewer GPU mask clears
//!   synchronously with the incoming video frame while rejecting any older in-flight QUIC tile batch.

use bytes::{BufMut, Bytes, BytesMut};
use std::time::{Duration, Instant};

/// Standard BTL tile edge length in pixels (`64x64 = 4,096` pixels = `16 KiB` raw BGRA).
pub const BTL_TILE_DIM: u32 = 64;
/// Per-tile settle duration after the most recent modification before lossless refinement triggers.
pub const BTL_SETTLE_DELAY: Duration = Duration::from_millis(150);
/// Outer video packet wrapper tag carrying synchronous per-tile BTL invalidations.
pub const CODEC_TAG_BTL_WRAPPED: u8 = 0x5B;
/// Maximum desktop dimension supported by BTL tile grids (matches `ScreenDecoder` 8K safety cap).
pub const BTL_MAX_FRAME_DIM: u32 = 8192;
/// Hard ceiling on tiles encoded in a single QUIC batch message.
pub const BTL_MAX_TILES_PER_BATCH: usize = 64;
/// Maximum pixel count per tile (`64 * 64`).
pub const BTL_MAX_TILE_PIXELS: usize = (BTL_TILE_DIM as usize) * (BTL_TILE_DIM as usize);
/// Strict upper bound on decompressed bytes per tile (immune to Zstd/LZ4 OOM bombs).
const BTL_MAX_DECOMPRESSED_TILE_BYTES: usize = BTL_MAX_TILE_PIXELS * 4 + 1024;
/// Magic header for `ControlMessage::LosslessTileBatch.payload`.
const BTL_BATCH_MAGIC: [u8; 4] = *b"ABT1";
const BTL_INVAL_FLAG_ALL: u8 = 0x01;
const BTL_TILE_COMP_RAW: u8 = 0x00;
const BTL_TILE_COMP_ZSTD: u8 = 0x01;
const BTL_TILE_COMP_LZ4: u8 = 0x02;

/// Content-adaptive lossless tile codec chosen per `64x64` desktop tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BtlTileCodecMode {
    /// Single solid RGB color (3 bytes total).
    SolidColor = 0,
    /// Exact `2..=256`-color palette + 1/2/4/8-bit packed indices + Zstd-1 (code / UI / text).
    PaletteZstd = 1,
    /// Pure-Rust QOI RGB24 + Zstd-1 (design / photo / acrylic gradients, >256 colors).
    QoiZstd = 2,
    /// Pure-Rust QOI RGB24 + LZ4 (ultra-low-CPU fallback for >256 colors).
    QoiLz4 = 3,
}

impl BtlTileCodecMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::SolidColor),
            1 => Some(Self::PaletteZstd),
            2 => Some(Self::QoiZstd),
            3 => Some(Self::QoiLz4),
            _ => None,
        }
    }
}

/// Compact tile-grid rectangle (`tx, ty` origin in 64px tile units; `tw, th` extent in tiles).
/// Using `u8` coordinates supports desktops up to `255 * 64 = 16,320 px` in only 4 bytes/rect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtlTileRect {
    pub tx: u8,
    pub ty: u8,
    pub tw: u8,
    pub th: u8,
}

/// Synchronized tile invalidation attached to a live video frame packet so the Viewer clears
/// stale lossless tiles in the exact GPU submit that uploads the moving video frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtlFrameInvalidation {
    pub epoch: u32,
    pub invalidate_all: bool,
    pub rects: Vec<BtlTileRect>,
}

/// One decoded bit-exact lossless RGBA8888 tile ready for direct `wgpu::Queue::write_texture`.
#[derive(Debug, Clone)]
pub struct DecodedLosslessTile {
    pub tx: u16,
    pub ty: u16,
    pub width: u16,
    pub height: u16,
    pub mode: BtlTileCodecMode,
    /// Tightly packed RGBA8888 (`width * height * 4` bytes, `alpha = 255`).
    pub rgba: Vec<u8>,
}

/// Decoded batch of progressive lossless tiles received over the low-priority QUIC UniStream.
#[derive(Debug, Clone)]
pub struct DecodedLosslessTileBatch {
    pub epoch: u32,
    pub frame_w: u16,
    pub frame_h: u16,
    pub tile_dim: u8,
    pub tiles: Vec<DecodedLosslessTile>,
    pub wire_bytes: usize,
}

/// Encoded batch returned by [`BtlTileTracker::encode_ready_batch`].
#[derive(Debug, Clone)]
pub struct EncodedBtlBatch {
    pub epoch: u32,
    pub frame_w: u16,
    pub frame_h: u16,
    pub tile_dim: u8,
    pub tile_count: usize,
    pub solid_tiles: usize,
    pub palette_tiles: usize,
    pub qoi_tiles: usize,
    pub payload: Vec<u8>,
}

/// Wraps an already-encoded video packet (`0x26`/`0x27`/`0x28`/`0x29`) with a compact
/// `CODEC_TAG_BTL_WRAPPED` (`0x5B`) invalidation prefix while mirroring `inner[1]` in `byte 1`
/// so [`crate::is_keyframe_packet`] remains O(1) without unwrapping.
pub fn wrap_video_with_btl_invalidation(inner: Bytes, inval: &BtlFrameInvalidation) -> Bytes {
    if inner.len() < 2 || (!inval.invalidate_all && inval.rects.is_empty()) {
        return inner;
    }
    let collapse_all = inval.invalidate_all || inval.rects.len() > 64;
    let rect_count: u8 = if collapse_all {
        0
    } else {
        inval.rects.len() as u8
    };
    let flags: u8 = if collapse_all { BTL_INVAL_FLAG_ALL } else { 0 };
    let prefix_len = 8 + usize::from(rect_count) * 4;
    let mut out = BytesMut::with_capacity(prefix_len + inner.len());
    out.put_u8(CODEC_TAG_BTL_WRAPPED);
    out.put_u8(inner[1]); // Mirror inner flags (KEYFRAME / BT709) for fast O(1) inspection.
    out.put_u8(flags);
    out.put_u8(rect_count);
    out.put_u32_le(inval.epoch);
    if !collapse_all {
        for r in &inval.rects {
            out.put_u8(r.tx);
            out.put_u8(r.ty);
            out.put_u8(r.tw);
            out.put_u8(r.th);
        }
    }
    out.extend_from_slice(&inner);
    out.freeze()
}

/// Unwraps an optional `CODEC_TAG_BTL_WRAPPED` (`0x5B`) prefix in O(1), returning
/// `(invalidation, inner_video_packet)`. Non-wrapped packets pass through untouched with zero copies.
pub fn unwrap_video_btl_invalidation(packet: &[u8]) -> (Option<BtlFrameInvalidation>, &[u8]) {
    if packet.first() != Some(&CODEC_TAG_BTL_WRAPPED) {
        return (None, packet);
    }
    if packet.len() < 8 {
        return (None, packet);
    }
    let flags = packet[2];
    let rect_count = usize::from(packet[3]);
    let header_len = 8usize + rect_count * 4;
    if rect_count > 64 || header_len >= packet.len() {
        return (None, packet);
    }
    let epoch = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let invalidate_all = (flags & BTL_INVAL_FLAG_ALL) != 0;
    let mut rects = Vec::with_capacity(rect_count);
    if !invalidate_all {
        for i in 0..rect_count {
            let off = 8 + i * 4;
            let tw = packet[off + 2];
            let th = packet[off + 3];
            if tw > 0 && th > 0 {
                rects.push(BtlTileRect {
                    tx: packet[off],
                    ty: packet[off + 1],
                    tw,
                    th,
                });
            }
        }
    }
    (
        Some(BtlFrameInvalidation {
            epoch,
            invalidate_all,
            rects,
        }),
        &packet[header_len..],
    )
}

/// Computes a fast 64-bit content hash over one BGRA desktop tile (`<= 64x64`), enabling exact
/// per-tile damage detection on Linux/macOS captures without OS dirty-rect metadata and skipping
/// re-encoding when a blinking cursor reverts to identical pixels.
pub fn hash_bgra_tile(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325 ^ ((tw as u64) << 16) ^ (th as u64);
    let row_bytes = tw * 4;
    for row in 0..th {
        let start = (y0 + row).saturating_mul(stride).saturating_add(x0 * 4);
        let Some(line) = bgra.get(start..start + row_bytes) else {
            break;
        };
        let mut chunks = line.chunks_exact(8);
        for c in &mut chunks {
            // Mask off alpha bytes (index 3 and 7) so uninitialized alpha never causes false dirtying.
            let v = u64::from_le_bytes([c[0], c[1], c[2], 0, c[4], c[5], c[6], 0]);
            h ^= v;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        for px in chunks.remainder().chunks_exact(4) {
            let v = u64::from_le_bytes([px[0], px[1], px[2], 0, 0, 0, 0, 0]);
            h ^= v;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    h ^ (h >> 33)
}

// ---------------------------------------------------------------------------
// Pure-Rust QOI RGB24 Codec (opaque alpha = 255, zero C FFI, bounds-checked)
// ---------------------------------------------------------------------------

#[inline]
fn qoi_hash_rgb(r: u8, g: u8, b: u8) -> usize {
    ((usize::from(r) * 3 + usize::from(g) * 5 + usize::from(b) * 7 + 255 * 11) & 63)
}

/// Encodes tightly packed RGB24 pixels (`tw * th` pixels extracted from BGRA) into a pure-Rust
/// QOI byte stream (no file header/footer; tile dimensions are carried by the outer batch header).
fn encode_qoi_from_bgra_tile(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
    out: &mut Vec<u8>,
) {
    out.clear();
    let total_px = tw * th;
    out.reserve(total_px * 2);

    let mut index = [[0u8; 4]; 64];
    let mut pr: u8 = 0;
    let mut pg: u8 = 0;
    let mut pb: u8 = 0;
    let mut run: u8 = 0;
    let mut seen_px = 0usize;

    for row in 0..th {
        let row_off = (y0 + row) * stride + x0 * 4;
        let line = &bgra[row_off..row_off + tw * 4];
        for px in line.chunks_exact(4) {
            seen_px += 1;
            let b = px[0];
            let g = px[1];
            let r = px[2];

            if r == pr && g == pg && b == pb {
                run += 1;
                if run == 62 || seen_px == total_px {
                    out.push(0xC0 | (run - 1));
                    run = 0;
                }
                continue;
            }
            if run > 0 {
                out.push(0xC0 | (run - 1));
                run = 0;
            }

            let h = qoi_hash_rgb(r, g, b);
            if index[h] == [r, g, b, 255] {
                out.push(h as u8);
            } else {
                index[h] = [r, g, b, 255];
                let vr = r.wrapping_sub(pr) as i8;
                let vg = g.wrapping_sub(pg) as i8;
                let vb = b.wrapping_sub(pb) as i8;
                let vg_r = vr.wrapping_sub(vg);
                let vg_b = vb.wrapping_sub(vg);

                if (-2..=1).contains(&vr) && (-2..=1).contains(&vg) && (-2..=1).contains(&vb) {
                    out.push(
                        0x40 | (((vr + 2) as u8) << 4)
                            | (((vg + 2) as u8) << 2)
                            | ((vb + 2) as u8),
                    );
                } else if (-32..=31).contains(&vg)
                    && (-8..=7).contains(&vg_r)
                    && (-8..=7).contains(&vg_b)
                {
                    out.push(0x80 | ((vg + 32) as u8));
                    out.push((((vg_r + 8) as u8) << 4) | ((vg_b + 8) as u8));
                } else {
                    out.push(0xFE);
                    out.push(r);
                    out.push(g);
                    out.push(b);
                }
            }
            pr = r;
            pg = g;
            pb = b;
        }
    }
}

/// Decodes a pure-Rust QOI RGB24 stream directly into tightly packed RGBA8888 (`alpha = 255`).
fn decode_qoi_to_rgba(src: &[u8], expected_pixels: usize) -> Option<Vec<u8>> {
    if expected_pixels == 0 || expected_pixels > BTL_MAX_TILE_PIXELS {
        return None;
    }
    let mut out = vec![0u8; expected_pixels * 4];
    let mut index = [[0u8; 4]; 64];
    let mut r: u8 = 0;
    let mut g: u8 = 0;
    let mut b: u8 = 0;
    let mut pos = 0usize;
    let mut px_idx = 0usize;

    while px_idx < expected_pixels {
        let b1 = *src.get(pos)?;
        pos += 1;
        if b1 == 0xFE {
            r = *src.get(pos)?;
            g = *src.get(pos + 1)?;
            b = *src.get(pos + 2)?;
            pos += 3;
            index[qoi_hash_rgb(r, g, b)] = [r, g, b, 255];
            let o = px_idx * 4;
            out[o] = r;
            out[o + 1] = g;
            out[o + 2] = b;
            out[o + 3] = 255;
            px_idx += 1;
        } else if (b1 & 0xC0) == 0xC0 {
            let run = usize::from(b1 & 0x3F) + 1;
            if run > 62 || px_idx.saturating_add(run) > expected_pixels {
                return None;
            }
            for _ in 0..run {
                let o = px_idx * 4;
                out[o] = r;
                out[o + 1] = g;
                out[o + 2] = b;
                out[o + 3] = 255;
                px_idx += 1;
            }
        } else if (b1 & 0xC0) == 0x00 {
            let c = index[usize::from(b1 & 0x3F)];
            r = c[0];
            g = c[1];
            b = c[2];
            let o = px_idx * 4;
            out[o] = r;
            out[o + 1] = g;
            out[o + 2] = b;
            out[o + 3] = 255;
            px_idx += 1;
        } else if (b1 & 0xC0) == 0x40 {
            let dr = (((b1 >> 4) & 0x03) as i8) - 2;
            let dg = (((b1 >> 2) & 0x03) as i8) - 2;
            let db = ((b1 & 0x03) as i8) - 2;
            r = r.wrapping_add(dr as u8);
            g = g.wrapping_add(dg as u8);
            b = b.wrapping_add(db as u8);
            index[qoi_hash_rgb(r, g, b)] = [r, g, b, 255];
            let o = px_idx * 4;
            out[o] = r;
            out[o + 1] = g;
            out[o + 2] = b;
            out[o + 3] = 255;
            px_idx += 1;
        } else {
            // QOI_OP_LUMA (0x80..=0xBF)
            let b2 = *src.get(pos)?;
            pos += 1;
            let dg = ((b1 & 0x3F) as i8) - 32;
            let dr_dg = (((b2 >> 4) & 0x0F) as i8) - 8;
            let db_dg = ((b2 & 0x0F) as i8) - 8;
            r = r.wrapping_add(dg.wrapping_add(dr_dg) as u8);
            g = g.wrapping_add(dg as u8);
            b = b.wrapping_add(dg.wrapping_add(db_dg) as u8);
            index[qoi_hash_rgb(r, g, b)] = [r, g, b, 255];
            let o = px_idx * 4;
            out[o] = r;
            out[o + 1] = g;
            out[o + 2] = b;
            out[o + 3] = 255;
            px_idx += 1;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Per-Tile Classifier + Palette+Zstd / QOI+Zstd Encoder & Decoder
// ---------------------------------------------------------------------------

/// Encodes one `tw x th` BGRA tile using automatic content classification:
/// - `1` unique color -> [`BtlTileCodecMode::SolidColor`] (3 B)
/// - `2..=256` unique colors -> [`BtlTileCodecMode::PaletteZstd`] (bitpacked 1/2/4/8-bit + Zstd-1)
/// - `>256` unique colors -> [`BtlTileCodecMode::QoiZstd`] (or [`BtlTileCodecMode::QoiLz4`] if `prefer_lz4`)
pub fn encode_single_bgra_tile(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
    prefer_lz4: bool,
) -> Option<(BtlTileCodecMode, u8, Vec<u8>)> {
    let pixel_count = tw.checked_mul(th)?;
    if pixel_count == 0 || pixel_count > BTL_MAX_TILE_PIXELS {
        return None;
    }
    let last_row_end = (y0 + th - 1).checked_mul(stride)?.checked_add((x0 + tw) * 4)?;
    if last_row_end > bgra.len() {
        return None;
    }

    // Stack-allocated 512-slot open-addressing hash table (0 heap allocs during classification!).
    // Slot stores `(rgb24 << 8) | (palette_idx + 1)` with `0` meaning empty.
    // Note: since `palette_idx + 1` is `1..=256`, we store `idx` in a parallel `[u8; 512]` and
    // store `rgb24 | 0x0100_0000` as the occupied key!
    let mut keys = [0u32; 512];
    let mut vals = [0u8; 512];
    let mut palette = [0u32; 256];
    let mut pal_len = 0usize;
    let mut indices = [0u8; BTL_MAX_TILE_PIXELS];
    let mut overflow = false;
    let mut out_i = 0usize;

    'scan: for row in 0..th {
        let off = (y0 + row) * stride + x0 * 4;
        let line = &bgra[off..off + tw * 4];
        for px in line.chunks_exact(4) {
            let rgb = (u32::from(px[2]) << 16) | (u32::from(px[1]) << 8) | u32::from(px[0]);
            let key = rgb | 0x0100_0000;
            let mut slot = ((rgb.wrapping_mul(0x9E37_79B1)) >> 23) as usize & 511;
            loop {
                let k = keys[slot];
                if k == key {
                    indices[out_i] = vals[slot];
                    break;
                }
                if k == 0 {
                    if pal_len >= 256 {
                        overflow = true;
                        break 'scan;
                    }
                    let idx = pal_len as u8;
                    keys[slot] = key;
                    vals[slot] = idx;
                    palette[pal_len] = rgb;
                    pal_len += 1;
                    indices[out_i] = idx;
                    break;
                }
                slot = (slot + 1) & 511;
            }
            out_i += 1;
        }
    }

    // Mode 0: Solid color (3 bytes!)
    if !overflow && pal_len == 1 {
        let rgb = palette[0];
        return Some((
            BtlTileCodecMode::SolidColor,
            BTL_TILE_COMP_RAW,
            vec![((rgb >> 16) & 0xFF) as u8, ((rgb >> 8) & 0xFF) as u8, (rgb & 0xFF) as u8],
        ));
    }

    // Mode 1: Palette (2..=256 colors) + bitpack (1/2/4/8-bit) + Zstd-1
    if !overflow {
        let bpp: usize = if pal_len <= 2 {
            1
        } else if pal_len <= 4 {
            2
        } else if pal_len <= 16 {
            4
        } else {
            8
        };
        let packed_len = (pixel_count * bpp).div_ceil(8);
        let mut raw = Vec::with_capacity(1 + pal_len * 3 + packed_len);
        raw.push((pal_len - 1) as u8);
        for &rgb in &palette[..pal_len] {
            raw.push(((rgb >> 16) & 0xFF) as u8);
            raw.push(((rgb >> 8) & 0xFF) as u8);
            raw.push((rgb & 0xFF) as u8);
        }
        match bpp {
            1 => {
                for chunk in indices[..pixel_count].chunks(8) {
                    let mut byte = 0u8;
                    for (bit, &idx) in chunk.iter().enumerate() {
                        byte |= (idx & 1) << bit;
                    }
                    raw.push(byte);
                }
            }
            2 => {
                for chunk in indices[..pixel_count].chunks(4) {
                    let mut byte = 0u8;
                    for (slot_i, &idx) in chunk.iter().enumerate() {
                        byte |= (idx & 3) << (slot_i * 2);
                    }
                    raw.push(byte);
                }
            }
            4 => {
                for chunk in indices[..pixel_count].chunks(2) {
                    let lo = chunk[0] & 0x0F;
                    let hi = chunk.get(1).copied().unwrap_or(0) & 0x0F;
                    raw.push(lo | (hi << 4));
                }
            }
            _ => {
                raw.extend_from_slice(&indices[..pixel_count]);
            }
        }
        if let Ok(comp) = zstd::bulk::compress(&raw, 1) {
            if comp.len() < raw.len() {
                return Some((BtlTileCodecMode::PaletteZstd, BTL_TILE_COMP_ZSTD, comp));
            }
        }
        return Some((BtlTileCodecMode::PaletteZstd, BTL_TILE_COMP_RAW, raw));
    }

    // Mode 2 / 3: >256 unique colors -> Pure-Rust QOI + Zstd-1 (or LZ4)
    let mut qoi = Vec::new();
    encode_qoi_from_bgra_tile(bgra, stride, x0, y0, tw, th, &mut qoi);
    if prefer_lz4 {
        let comp = lz4_flex::compress_prepend_size(&qoi);
        if comp.len() < qoi.len() {
            return Some((BtlTileCodecMode::QoiLz4, BTL_TILE_COMP_LZ4, comp));
        }
        return Some((BtlTileCodecMode::QoiLz4, BTL_TILE_COMP_RAW, qoi));
    }
    if let Ok(comp) = zstd::bulk::compress(&qoi, 1) {
        if comp.len() < qoi.len() {
            return Some((BtlTileCodecMode::QoiZstd, BTL_TILE_COMP_ZSTD, comp));
        }
    }
    Some((BtlTileCodecMode::QoiZstd, BTL_TILE_COMP_RAW, qoi))
}

/// Decodes one compressed BTL tile payload into tightly packed RGBA8888 (`tw * th * 4` bytes).
pub fn decode_single_tile_to_rgba(
    mode: BtlTileCodecMode,
    comp: u8,
    payload: &[u8],
    tw: usize,
    th: usize,
) -> Option<Vec<u8>> {
    let pixel_count = tw.checked_mul(th)?;
    if pixel_count == 0 || pixel_count > BTL_MAX_TILE_PIXELS {
        return None;
    }

    match mode {
        BtlTileCodecMode::SolidColor => {
            if payload.len() != 3 {
                return None;
            }
            let (r, g, b) = (payload[0], payload[1], payload[2]);
            let mut rgba = vec![0u8; pixel_count * 4];
            for px in rgba.chunks_exact_mut(4) {
                px[0] = r;
                px[1] = g;
                px[2] = b;
                px[3] = 255;
            }
            Some(rgba)
        }
        BtlTileCodecMode::PaletteZstd => {
            let owned;
            let raw: &[u8] = match comp {
                BTL_TILE_COMP_RAW => payload,
                BTL_TILE_COMP_ZSTD => {
                    owned = zstd::bulk::decompress(payload, BTL_MAX_DECOMPRESSED_TILE_BYTES).ok()?;
                    &owned
                }
                _ => return None,
            };
            let pal_len = usize::from(*raw.first()?) + 1;
            let pal_bytes = pal_len * 3;
            let bpp: usize = if pal_len <= 2 {
                1
            } else if pal_len <= 4 {
                2
            } else if pal_len <= 16 {
                4
            } else {
                8
            };
            let packed_len = (pixel_count * bpp).div_ceil(8);
            if raw.len() < 1 + pal_bytes + packed_len {
                return None;
            }
            let pal_slice = &raw[1..1 + pal_bytes];
            let idx_slice = &raw[1 + pal_bytes..1 + pal_bytes + packed_len];
            let mut rgba = vec![0u8; pixel_count * 4];

            let write_px = |rgba: &mut [u8], px_i: usize, idx: usize| -> bool {
                if idx >= pal_len {
                    return false;
                }
                let p = idx * 3;
                let o = px_i * 4;
                rgba[o] = pal_slice[p];
                rgba[o + 1] = pal_slice[p + 1];
                rgba[o + 2] = pal_slice[p + 2];
                rgba[o + 3] = 255;
                true
            };

            match bpp {
                1 => {
                    for px_i in 0..pixel_count {
                        let idx = usize::from((idx_slice[px_i >> 3] >> (px_i & 7)) & 1);
                        if !write_px(&mut rgba, px_i, idx) {
                            return None;
                        }
                    }
                }
                2 => {
                    for px_i in 0..pixel_count {
                        let idx = usize::from((idx_slice[px_i >> 2] >> ((px_i & 3) * 2)) & 3);
                        if !write_px(&mut rgba, px_i, idx) {
                            return None;
                        }
                    }
                }
                4 => {
                    for px_i in 0..pixel_count {
                        let byte = idx_slice[px_i >> 1];
                        let idx = usize::from(if (px_i & 1) == 0 { byte & 0x0F } else { byte >> 4 });
                        if !write_px(&mut rgba, px_i, idx) {
                            return None;
                        }
                    }
                }
                _ => {
                    for px_i in 0..pixel_count {
                        let idx = usize::from(idx_slice[px_i]);
                        if !write_px(&mut rgba, px_i, idx) {
                            return None;
                        }
                    }
                }
            }
            Some(rgba)
        }
        BtlTileCodecMode::QoiZstd | BtlTileCodecMode::QoiLz4 => {
            let owned;
            let qoi: &[u8] = match comp {
                BTL_TILE_COMP_RAW => payload,
                BTL_TILE_COMP_ZSTD => {
                    owned = zstd::bulk::decompress(payload, BTL_MAX_DECOMPRESSED_TILE_BYTES).ok()?;
                    &owned
                }
                BTL_TILE_COMP_LZ4 => {
                    if payload.len() < 4 {
                        return None;
                    }
                    let declared =
                        u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
                            as usize;
                    if declared > BTL_MAX_DECOMPRESSED_TILE_BYTES {
                        return None;
                    }
                    owned = lz4_flex::decompress(&payload[4..], declared).ok()?;
                    &owned
                }
                _ => return None,
            };
            decode_qoi_to_rgba(qoi, pixel_count)
        }
    }
}

/// Decodes a `ControlMessage::LosslessTileBatch` binary payload into validated RGBA8888 tiles.
pub fn decode_tile_batch(
    epoch: u32,
    frame_w: u16,
    frame_h: u16,
    tile_dim: u8,
    payload: &[u8],
) -> Option<DecodedLosslessTileBatch> {
    if payload.len() < 6 || payload[0..4] != BTL_BATCH_MAGIC {
        return None;
    }
    let fw = u32::from(frame_w);
    let fh = u32::from(frame_h);
    let td = u32::from(tile_dim);
    if fw < 2 || fh < 2 || fw > BTL_MAX_FRAME_DIM || fh > BTL_MAX_FRAME_DIM {
        return None;
    }
    if td == 0 || td > BTL_TILE_DIM {
        return None;
    }
    let tiles_x = fw.div_ceil(td);
    let tiles_y = fh.div_ceil(td);
    let count = usize::from(u16::from_le_bytes([payload[4], payload[5]]));
    if count == 0 || count > BTL_MAX_TILES_PER_BATCH {
        return None;
    }

    let mut pos = 6usize;
    let mut tiles = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 8 > payload.len() {
            return None;
        }
        let tx = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        let ty = u16::from_le_bytes([payload[pos + 2], payload[pos + 3]]);
        let mode = BtlTileCodecMode::from_u8(payload[pos + 4])?;
        let comp = payload[pos + 5];
        let data_len = usize::from(u16::from_le_bytes([payload[pos + 6], payload[pos + 7]]));
        pos += 8;
        if pos.checked_add(data_len)? > payload.len() {
            return None;
        }
        if u32::from(tx) >= tiles_x || u32::from(ty) >= tiles_y {
            return None;
        }
        let x0 = u32::from(tx) * td;
        let y0 = u32::from(ty) * td;
        let tw = td.min(fw - x0) as usize;
        let th = td.min(fh - y0) as usize;
        let rgba = decode_single_tile_to_rgba(mode, comp, &payload[pos..pos + data_len], tw, th)?;
        pos += data_len;
        tiles.push(DecodedLosslessTile {
            tx,
            ty,
            width: tw as u16,
            height: th as u16,
            mode,
            rgba,
        });
    }

    Some(DecodedLosslessTileBatch {
        epoch,
        frame_w,
        frame_h,
        tile_dim,
        tiles,
        wire_bytes: payload.len(),
    })
}

// ---------------------------------------------------------------------------
// Per-Tile 150 ms Independent Settle State Machine (Host Side)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct TileTrackEntry {
    dirty_since: Option<Instant>,
    needs_refine: bool,
    /// `true` once the Host has dispatched a lossless tile for the current desktop contents.
    refined: bool,
    /// 64-bit hash of this tile's pixels from the last full-frame CPU scan or lossless send.
    last_hash: Option<u64>,
}

/// Host-side per-tile 150 ms progressive lossless tracker.
///
/// Tracks each `64x64` desktop tile independently so a blinking terminal cursor or animated badge
/// NEVER prevents the remaining 99% of the screen from upgrading to bit-exact lossless RGB!
pub struct BtlTileTracker {
    width: u32,
    height: u32,
    tiles_x: usize,
    tiles_y: usize,
    epoch: u32,
    tiles: Vec<TileTrackEntry>,
    refined_count: usize,
    settle_delay: Duration,
}

impl Default for BtlTileTracker {
    fn default() -> Self {
        Self::new(BTL_SETTLE_DELAY)
    }
}

impl BtlTileTracker {
    pub fn new(settle_delay: Duration) -> Self {
        Self {
            width: 0,
            height: 0,
            tiles_x: 0,
            tiles_y: 0,
            epoch: 1,
            tiles: Vec::new(),
            refined_count: 0,
            settle_delay,
        }
    }

    /// Resets the grid on resolution or monitor switch, bumping `epoch`.
    pub fn reset(&mut self, width: u32, height: u32, now: Instant) {
        self.width = width;
        self.height = height;
        self.tiles_x = (width as usize).div_ceil(BTL_TILE_DIM as usize);
        self.tiles_y = (height as usize).div_ceil(BTL_TILE_DIM as usize);
        self.epoch = self.epoch.wrapping_add(1).max(1);
        self.refined_count = 0;
        self.tiles.clear();
        self.tiles.resize(
            self.tiles_x.saturating_mul(self.tiles_y),
            TileTrackEntry {
                dirty_since: Some(now),
                needs_refine: true,
                refined: false,
                last_hash: None,
            },
        );
    }

    pub fn current_epoch(&self) -> u32 {
        self.epoch
    }

    pub fn refined_coverage_permille(&self) -> u16 {
        if self.tiles.is_empty() {
            return 0;
        }
        ((self.refined_count * 1000) / self.tiles.len()).min(1000) as u16
    }

    /// Marks desktop regions dirtied by a newly captured frame and returns a synchronized
    /// [`BtlFrameInvalidation`] ONLY when previously-refined lossless tiles were overwritten
    /// (`None` during continuous motion -> 0 bytes overhead!).
    ///
    /// When `dirty_rects` is empty AND CPU `cpu_bgra` is already available (e.g. Linux Wayland /
    /// X11 captures), performs fast per-tile 64-bit hashing (~0.3ms at 1080p) so unchanged tiles
    /// stay 100% lossless!
    pub fn on_frame_captured(
        &mut self,
        width: u32,
        height: u32,
        dirty_rects: &[[u32; 4]],
        cpu_bgra: Option<(&[u8], usize)>,
        now: Instant,
    ) -> Option<BtlFrameInvalidation> {
        if width < 2 || height < 2 || width > BTL_MAX_FRAME_DIM || height > BTL_MAX_FRAME_DIM {
            return None;
        }
        if self.width != width || self.height != height {
            let had_refined = self.refined_count > 0;
            self.reset(width, height, now);
            return if had_refined {
                Some(BtlFrameInvalidation {
                    epoch: self.epoch,
                    invalidate_all: true,
                    rects: Vec::new(),
                })
            } else {
                None
            };
        }

        // Fast path 1: OS supplied exact dirty rectangles (Windows DXGI / macOS SCStream).
        if !dirty_rects.is_empty() {
            let mut inval_rects: Vec<BtlTileRect> = Vec::new();
            let mut any_refined_invalidated = false;
            let td = BTL_TILE_DIM as usize;

            for &[x, y, rw, rh] in dirty_rects {
                if rw == 0 || rh == 0 {
                    continue;
                }
                let tx0 = ((x as usize) / td).min(self.tiles_x.saturating_sub(1));
                let ty0 = ((y as usize) / td).min(self.tiles_y.saturating_sub(1));
                let tx1 = (x.saturating_add(rw).saturating_sub(1) as usize / td)
                    .min(self.tiles_x.saturating_sub(1));
                let ty1 = (y.saturating_add(rh).saturating_sub(1) as usize / td)
                    .min(self.tiles_y.saturating_sub(1));
                let mut rect_touched_refined = false;

                for ty in ty0..=ty1 {
                    let row_base = ty * self.tiles_x;
                    for tx in tx0..=tx1 {
                        let entry = &mut self.tiles[row_base + tx];
                        entry.dirty_since = Some(now);
                        entry.needs_refine = true;
                        if entry.refined {
                            entry.refined = false;
                            self.refined_count = self.refined_count.saturating_sub(1);
                            rect_touched_refined = true;
                            any_refined_invalidated = true;
                        }
                    }
                }
                if rect_touched_refined && inval_rects.len() <= 64 {
                    inval_rects.push(BtlTileRect {
                        tx: tx0 as u8,
                        ty: ty0 as u8,
                        tw: (tx1 - tx0 + 1).min(255) as u8,
                        th: (ty1 - ty0 + 1).min(255) as u8,
                    });
                }
            }

            if any_refined_invalidated {
                self.epoch = self.epoch.wrapping_add(1).max(1);
                let collapse_all = inval_rects.len() > 64;
                return Some(BtlFrameInvalidation {
                    epoch: self.epoch,
                    invalidate_all: collapse_all,
                    rects: if collapse_all {
                        Vec::new()
                    } else {
                        inval_rects
                    },
                });
            }
            return None;
        }

        // Fast path 2: No OS dirty rects, but CPU BGRA is already resident (Linux Wayland/X11) ->
        // Per-Tile 64-bit hash diffing gives true per-tile damage tracking on every compositor!
        if let Some((bgra, stride)) = cpu_bgra {
            let td = BTL_TILE_DIM as usize;
            let fw = width as usize;
            let fh = height as usize;
            if stride >= fw * 4 && bgra.len() >= (fh - 1) * stride + fw * 4 {
                let mut inval_rects: Vec<BtlTileRect> = Vec::new();
                let mut any_refined_invalidated = false;

                for ty in 0..self.tiles_y {
                    let y0 = ty * td;
                    let th = td.min(fh - y0);
                    let row_base = ty * self.tiles_x;
                    let mut run_start: Option<usize> = None;

                    for tx in 0..self.tiles_x {
                        let x0 = tx * td;
                        let tw = td.min(fw - x0);
                        let h = hash_bgra_tile(bgra, stride, x0, y0, tw, th);
                        let entry = &mut self.tiles[row_base + tx];
                        let changed = entry.last_hash != Some(h);
                        if changed {
                            entry.last_hash = Some(h);
                            entry.dirty_since = Some(now);
                            entry.needs_refine = true;
                            if entry.refined {
                                entry.refined = false;
                                self.refined_count = self.refined_count.saturating_sub(1);
                                any_refined_invalidated = true;
                                if run_start.is_none() {
                                    run_start = Some(tx);
                                }
                            } else if let Some(rs) = run_start.take() {
                                if inval_rects.len() <= 64 {
                                    inval_rects.push(BtlTileRect {
                                        tx: rs as u8,
                                        ty: ty as u8,
                                        tw: (tx - rs).min(255) as u8,
                                        th: 1,
                                    });
                                }
                            }
                        } else if let Some(rs) = run_start.take() {
                            if inval_rects.len() <= 64 {
                                inval_rects.push(BtlTileRect {
                                    tx: rs as u8,
                                    ty: ty as u8,
                                    tw: (tx - rs).min(255) as u8,
                                    th: 1,
                                });
                            }
                        }
                    }
                    if let Some(rs) = run_start.take() {
                        if inval_rects.len() <= 64 {
                            inval_rects.push(BtlTileRect {
                                tx: rs as u8,
                                ty: ty as u8,
                                tw: (self.tiles_x - rs).min(255) as u8,
                                th: 1,
                            });
                        }
                    }
                }

                if any_refined_invalidated {
                    self.epoch = self.epoch.wrapping_add(1).max(1);
                    let collapse_all = inval_rects.len() > 64;
                    return Some(BtlFrameInvalidation {
                        epoch: self.epoch,
                        invalidate_all: collapse_all,
                        rects: if collapse_all {
                            Vec::new()
                        } else {
                            inval_rects
                        },
                    });
                }
                return None;
            }
        }

        // Fallback path 3: Full-motion GPU frame without dirty rects (e.g. >25% scroll/video).
        let had_refined = self.refined_count > 0;
        for entry in &mut self.tiles {
            entry.dirty_since = Some(now);
            entry.needs_refine = true;
            entry.refined = false;
        }
        self.refined_count = 0;
        if had_refined {
            self.epoch = self.epoch.wrapping_add(1).max(1);
            Some(BtlFrameInvalidation {
                epoch: self.epoch,
                invalidate_all: true,
                rects: Vec::new(),
            })
        } else {
            None
        }
    }

    /// Fast O(tiles) check (~2 us at 4K) determining whether any dirty tile has settled >= 150ms.
    /// Callers MUST check this BEFORE triggering any GPU->CPU readback!
    pub fn has_ready_tiles(&self, now: Instant) -> bool {
        self.tiles.iter().any(|t| {
            t.needs_refine
                && t.dirty_since
                    .is_some_and(|ts| now.saturating_duration_since(ts) >= self.settle_delay)
        })
    }

    /// Encodes one cursor-focus-prioritized, bandwidth-shaped batch of tiles that have been static
    /// for at least `settle_delay` (150ms). Returns `None` when no ready tiles remain.
    pub fn encode_ready_batch(
        &mut self,
        bgra: &[u8],
        stride: usize,
        now: Instant,
        focus_px: Option<(u32, u32)>,
        max_tiles: usize,
        max_wire_bytes: usize,
        prefer_lz4: bool,
    ) -> Option<EncodedBtlBatch> {
        let fw = self.width as usize;
        let fh = self.height as usize;
        if fw < 2 || fh < 2 || stride < fw * 4 || bgra.len() < (fh - 1) * stride + fw * 4 {
            return None;
        }
        let tile_cap = max_tiles.clamp(1, BTL_MAX_TILES_PER_BATCH);
        let byte_cap = max_wire_bytes.clamp(2048, 256 * 1024);
        let td = BTL_TILE_DIM as usize;

        let mut ready: Vec<(usize, usize, u64)> = Vec::new();
        let (fx, fy) = focus_px.unwrap_or((self.width / 2, self.height / 2));
        let ftx = (fx as i64) / (BTL_TILE_DIM as i64);
        let fty = (fy as i64) / (BTL_TILE_DIM as i64);

        for ty in 0..self.tiles_y {
            let row_base = ty * self.tiles_x;
            for tx in 0..self.tiles_x {
                let entry = &self.tiles[row_base + tx];
                if entry.needs_refine
                    && entry
                        .dirty_since
                        .is_some_and(|ts| now.saturating_duration_since(ts) >= self.settle_delay)
                {
                    let dx = (tx as i64) - ftx;
                    let dy = (ty as i64) - fty;
                    let dist2 = (dx * dx + dy * dy) as u64;
                    ready.push((tx, ty, dist2));
                }
            }
        }
        if ready.is_empty() {
            return None;
        }

        // Refine tiles closest to the remote cursor first so active typing/reading sharpens instantly!
        ready.sort_unstable_by_key(|&(_, _, d2)| d2);

        let mut encoded_entries: Vec<(u16, u16, BtlTileCodecMode, u8, Vec<u8>)> =
            Vec::with_capacity(tile_cap.min(ready.len()));
        let mut total_bytes = 6usize;
        let mut solid_tiles = 0usize;
        let mut palette_tiles = 0usize;
        let mut qoi_tiles = 0usize;

        for (tx, ty, _) in ready {
            if encoded_entries.len() >= tile_cap {
                break;
            }
            let x0 = tx * td;
            let y0 = ty * td;
            let tw = td.min(fw - x0);
            let th = td.min(fh - y0);
            let tile_hash = hash_bgra_tile(bgra, stride, x0, y0, tw, th);

            let Some((mode, comp, bytes)) =
                encode_single_bgra_tile(bgra, stride, x0, y0, tw, th, prefer_lz4)
            else {
                continue;
            };
            if bytes.len() > usize::from(u16::MAX) {
                // Tile unexpectedly exceeds 64 KiB (unreachable for 64x64 lossless); skip safely.
                let entry = &mut self.tiles[ty * self.tiles_x + tx];
                entry.needs_refine = false;
                continue;
            }
            let entry_wire = 8 + bytes.len();
            if !encoded_entries.is_empty() && total_bytes + entry_wire > byte_cap {
                break;
            }
            total_bytes += entry_wire;
            match mode {
                BtlTileCodecMode::SolidColor => solid_tiles += 1,
                BtlTileCodecMode::PaletteZstd => palette_tiles += 1,
                BtlTileCodecMode::QoiZstd | BtlTileCodecMode::QoiLz4 => qoi_tiles += 1,
            }
            encoded_entries.push((tx as u16, ty as u16, mode, comp, bytes));

            let entry = &mut self.tiles[ty * self.tiles_x + tx];
            entry.needs_refine = false;
            entry.last_hash = Some(tile_hash);
            if !entry.refined {
                entry.refined = true;
                self.refined_count += 1;
            }
        }

        if encoded_entries.is_empty() {
            return None;
        }

        let mut payload = Vec::with_capacity(total_bytes);
        payload.extend_from_slice(&BTL_BATCH_MAGIC);
        payload.extend_from_slice(&(encoded_entries.len() as u16).to_le_bytes());
        for (tx, ty, mode, comp, data) in &encoded_entries {
            payload.extend_from_slice(&tx.to_le_bytes());
            payload.extend_from_slice(&ty.to_le_bytes());
            payload.push(*mode as u8);
            payload.push(*comp);
            payload.extend_from_slice(&(data.len() as u16).to_le_bytes());
            payload.extend_from_slice(data);
        }

        Some(EncodedBtlBatch {
            epoch: self.epoch,
            frame_w: self.width as u16,
            frame_h: self.height as u16,
            tile_dim: BTL_TILE_DIM as u8,
            tile_count: encoded_entries.len(),
            solid_tiles,
            palette_tiles,
            qoi_tiles,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tile_rgba_expected(bgra: &[u8], stride: usize, x0: usize, y0: usize, tw: usize, th: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(tw * th * 4);
        for r in 0..th {
            let off = (y0 + r) * stride + x0 * 4;
            for px in bgra[off..off + tw * 4].chunks_exact(4) {
                out.extend_from_slice(&[px[2], px[1], px[0], 255]);
            }
        }
        out
    }

    #[test]
    fn test_btl_solid_palette_and_qoi_zstd_bit_exact_roundtrip_and_ratios() {
        let w = 192usize; // 3 tiles wide
        let h = 64usize;
        let stride = w * 4;
        let mut bgra = vec![0u8; stride * h];

        // Tile (0,0): Solid VS Code dark background (#1E1E1E)
        for y in 0..64 {
            for x in 0..64 {
                let o = y * stride + x * 4;
                bgra[o] = 0x1E;
                bgra[o + 1] = 0x1E;
                bgra[o + 2] = 0x1E;
                bgra[o + 3] = 0xFF;
            }
        }

        // Tile (1,0): Realistic syntax-highlighted code editor UI (8 distinct colors, horizontal strokes)
        let code_palette: [(u8, u8, u8); 8] = [
            (0x1E, 0x1E, 0x1E), // bg
            (0xD4, 0xD4, 0xD4), // text
            (0x56, 0x9C, 0xD6), // keyword blue
            (0xCE, 0x91, 0x78), // string orange
            (0x6A, 0x99, 0x55), // comment green
            (0xDC, 0xDC, 0xAA), // fn yellow
            (0x4E, 0xC9, 0xB0), // type cyan
            (0xC5, 0x86, 0xC0), // control purple
        ];
        for y in 0..64 {
            for x in 0..64 {
                let color = if y % 8 < 5 && (x % 6) < 4 {
                    code_palette[((y / 8) + (x / 16)) % 8]
                } else {
                    code_palette[0]
                };
                let o = y * stride + (64 + x) * 4;
                bgra[o] = color.2;
                bgra[o + 1] = color.1;
                bgra[o + 2] = color.0;
                bgra[o + 3] = 0xFF;
            }
        }

        // Tile (2,0): Continuous 4096-color design/photo smooth RGB gradient (>256 unique colors -> QOI+Zstd)
        for y in 0..64 {
            for x in 0..64 {
                let r = ((x * 4) & 0xFF) as u8;
                let g = ((y * 4) & 0xFF) as u8;
                let b = (((x + y) * 2) & 0xFF) as u8;
                let o = y * stride + (128 + x) * 4;
                bgra[o] = b;
                bgra[o + 1] = g;
                bgra[o + 2] = r;
                bgra[o + 3] = 0xFF;
            }
        }

        // 1. Solid tile -> 3 bytes!
        let (m0, c0, d0) = encode_single_bgra_tile(&bgra, stride, 0, 0, 64, 64, false).unwrap();
        assert_eq!(m0, BtlTileCodecMode::SolidColor);
        assert_eq!(d0.len(), 3);
        let dec0 = decode_single_tile_to_rgba(m0, c0, &d0, 64, 64).unwrap();
        assert_eq!(dec0, make_tile_rgba_expected(&bgra, stride, 0, 0, 64, 64));

        // 2. Code UI tile -> PaletteZstd, huge compression ratio (>25x vs 16 KiB raw!) & bit-exact!
        let (m1, c1, d1) = encode_single_bgra_tile(&bgra, stride, 64, 0, 64, 64, false).unwrap();
        assert_eq!(m1, BtlTileCodecMode::PaletteZstd);
        assert!(
            d1.len() < 600,
            "expected Palette+Zstd code UI tile < 600 B (vs 16384 B raw), got {} B",
            d1.len()
        );
        let dec1 = decode_single_tile_to_rgba(m1, c1, &d1, 64, 64).unwrap();
        assert_eq!(dec1, make_tile_rgba_expected(&bgra, stride, 64, 0, 64, 64));

        // 3. 4096-color photo gradient -> QoiZstd & QoiLz4 both bit-exact lossless!
        let (m2, c2, d2) = encode_single_bgra_tile(&bgra, stride, 128, 0, 64, 64, false).unwrap();
        assert_eq!(m2, BtlTileCodecMode::QoiZstd);
        assert!(
            d2.len() < 2048,
            "expected QOI+Zstd gradient tile < 2048 B (vs 16384 B raw), got {} B",
            d2.len()
        );
        let dec2 = decode_single_tile_to_rgba(m2, c2, &d2, 64, 64).unwrap();
        assert_eq!(dec2, make_tile_rgba_expected(&bgra, stride, 128, 0, 64, 64));

        let (m3, c3, d3) = encode_single_bgra_tile(&bgra, stride, 128, 0, 64, 64, true).unwrap();
        assert_eq!(m3, BtlTileCodecMode::QoiLz4);
        let dec3 = decode_single_tile_to_rgba(m3, c3, &d3, 64, 64).unwrap();
        assert_eq!(dec3, make_tile_rgba_expected(&bgra, stride, 128, 0, 64, 64));
    }

    #[test]
    fn test_btl_per_tile_150ms_settle_blinking_cursor_never_starves_static_code_area() {
        let w = 256u32; // 4x2 = 8 tiles
        let h = 128u32;
        let stride = (w as usize) * 4;
        let mut bgra = vec![0x20u8; stride * (h as usize)];
        let mut tracker = BtlTileTracker::new(Duration::from_millis(150));

        let t0 = Instant::now();
        // Frame 0: full screen becomes dirty
        assert!(tracker.on_frame_captured(w, h, &[], None, t0).is_none());
        assert!(!tracker.has_ready_tiles(t0 + Duration::from_millis(100)));

        // At t0 + 80ms, a blinking cursor ONLY touches tile (0, 0) (`[8, 8, 2, 16]`)
        let t_blink = t0 + Duration::from_millis(80);
        assert!(tracker
            .on_frame_captured(w, h, &[[8, 8, 2, 16]], None, t_blink)
            .is_none());

        // At t0 + 160ms: the other 7 tiles have settled >= 150ms while tile (0,0) only settled 80ms!
        let t_refine = t0 + Duration::from_millis(160);
        assert!(tracker.has_ready_tiles(t_refine));
        let batch = tracker
            .encode_ready_batch(&bgra, stride, t_refine, Some((128, 64)), 64, 65536, false)
            .expect("7 static tiles must refine despite blinking cursor on tile (0,0)");
        assert_eq!(batch.tile_count, 7);
        let decoded =
            decode_tile_batch(batch.epoch, batch.frame_w, batch.frame_h, batch.tile_dim, &batch.payload)
                .expect("decode batch");
        assert_eq!(decoded.tiles.len(), 7);
        assert!(decoded.tiles.iter().all(|t| !(t.tx == 0 && t.ty == 0)));

        // Now modify tile (2, 1) via CPU hash diffing (Linux/Wayland path with empty dirty_rects!)
        let o = (64 + 10) * stride + (128 + 10) * 4;
        bgra[o] = 0xFF;
        bgra[o + 1] = 0x00;
        bgra[o + 2] = 0xAA;
        let inval = tracker
            .on_frame_captured(w, h, &[], Some((&bgra, stride)), t_refine + Duration::from_millis(10))
            .expect("changing refined tile (2,1) must emit exact tile invalidation");
        assert!(!inval.invalidate_all);
        assert_eq!(inval.rects.len(), 1);
        assert_eq!(inval.rects[0], BtlTileRect { tx: 2, ty: 1, tw: 1, th: 1 });
    }

    #[test]
    fn test_btl_video_invalidation_envelope_wrap_unwrap_and_malformed_bomb_rejected() {
        let fake_hevc_idr = Bytes::from_static(&[0x27, 0x03, 0, 0, 7, 0x80, 0, 0, 4, 0x38, 1, 2, 3]);
        let inval = BtlFrameInvalidation {
            epoch: 42,
            invalidate_all: false,
            rects: vec![BtlTileRect {
                tx: 3,
                ty: 5,
                tw: 2,
                th: 1,
            }],
        };
        let wrapped = wrap_video_with_btl_invalidation(fake_hevc_idr.clone(), &inval);
        assert_eq!(wrapped[0], CODEC_TAG_BTL_WRAPPED);
        assert_eq!(wrapped[1], fake_hevc_idr[1]); // Keyframe flag mirrored!
        let (got_inval, inner) = unwrap_video_btl_invalidation(&wrapped);
        assert_eq!(got_inval, Some(inval));
        assert_eq!(inner, &fake_hevc_idr[..]);

        // Malformed / OOM LZ4 bomb inside BTL tile decoder MUST return None without panicking.
        let mut bomb = vec![0xFFu8, 0xFF, 0xFF, 0x7F]; // declares ~2 GiB uncompressed!
        bomb.extend_from_slice(&[0u8; 16]);
        assert!(decode_single_tile_to_rgba(
            BtlTileCodecMode::QoiLz4,
            BTL_TILE_COMP_LZ4,
            &bomb,
            64,
            64
        )
        .is_none());
        assert!(decode_tile_batch(1, 1920, 1080, 64, b"BAD!").is_none());
    }
}
