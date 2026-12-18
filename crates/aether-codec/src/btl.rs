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
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Standard BTL tile edge length in pixels (`64x64 = 4,096` pixels = `16 KiB` raw BGRA).
pub const BTL_TILE_DIM: u32 = 64;
/// Half-width/height of the cursor/caret foveated ROI (`256px` radius -> `512x512` focus box).
pub const BTL_FOVEA_RADIUS_PX: u32 = 256;
/// Fast settle duration for tiles inside the `512x512` cursor/keyboard focus ROI.
pub const BTL_FOVEA_SETTLE_DELAY: Duration = Duration::from_millis(30);
/// Outer peripheral per-tile settle duration before lossless refinement triggers (avoids mid-scroll churn).
pub const BTL_SETTLE_DELAY: Duration = Duration::from_millis(80);
/// Delay between Stage-1 `WaveletBase` (LL preview) and Stage-2 `WaveletDetail` (bit-exact LH/HL/HH).
pub const BTL_WAVELET_DETAIL_DELAY: Duration = Duration::from_millis(16);
/// Faster Stage-2 follow-up when a previously-outer `WaveletBase` tile enters the cursor fovea.
const BTL_FOVEA_WAVELET_DETAIL_DELAY: Duration = Duration::from_millis(8);
/// Maximum cached `WaveletBase` entries in Viewer decoder (4096 tiles = full 4K photo canvas cap).
const BTL_MAX_WAVELET_CACHE_TILES: usize = 4096;
/// Maximum pre-encoded Stage-2 `WaveletDetail` entries cached on Host (avoids re-running 2D wavelet + Zstd).
const BTL_MAX_HOST_DETAIL_CACHE_TILES: usize = 2048;
/// Outer video packet wrapper tag carrying synchronous per-tile BTL invalidations.
pub const CODEC_TAG_BTL_WRAPPED: u8 = 0x5B;
/// Maximum desktop dimension supported by BTL tile grids (matches `ScreenDecoder` 8K safety cap).
pub const BTL_MAX_FRAME_DIM: u32 = 8192;
/// Hard ceiling on tiles encoded in a single QUIC batch message.
pub const BTL_MAX_TILES_PER_BATCH: usize = 64;
/// Maximum pixel count per tile (`64 * 64`).
pub const BTL_MAX_TILE_PIXELS: usize = (BTL_TILE_DIM as usize) * (BTL_TILE_DIM as usize);
/// Strict upper bound on decompressed bytes per tile (immune to Zstd/LZ4 OOM bombs).
const BTL_MAX_DECOMPRESSED_TILE_BYTES: usize = BTL_MAX_TILE_PIXELS * 8 + 1024;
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
    /// Pure-Rust QOI RGB24 + LZ4 (ultra-low-latency direct lossless for fovea 400x400 ROI).
    QoiLz4 = 3,
    /// Progressive Wavelet Stage 1: reversible `YCoCg-R` + 1-level LeGall 5/3 `LL` base subband
    /// (~20% wire size, full 4:4:4 chroma preview, zero 4:2:0 color bleed).
    WaveletBase = 4,
    /// Progressive Wavelet Stage 2: reversible `LH + HL + HH` high-frequency residual subbands
    /// combined with cached `WaveletBase` `LL` -> mathematically 100% bit-exact RGB8888 lossless.
    WaveletDetail = 5,
}

impl BtlTileCodecMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::SolidColor),
            1 => Some(Self::PaletteZstd),
            2 => Some(Self::QoiZstd),
            3 => Some(Self::QoiLz4),
            4 => Some(Self::WaveletBase),
            5 => Some(Self::WaveletDetail),
            _ => None,
        }
    }
}

/// Real-time cursor & keyboard focus state driving foveated BTL scheduling.
#[derive(Debug, Clone, Copy, Default)]
pub struct BtlFocusState {
    /// Focal point in desktop frame pixels (latest pointer position or active typing caret centroid).
    pub center: Option<(u32, u32)>,
    /// True while a mouse button is held down during active drag/scroll (suppresses mid-drag readback).
    pub active_drag: bool,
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
    pub wavelet_base_tiles: usize,
    pub wavelet_detail_tiles: usize,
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
// Reversible Integer Wavelet (YCoCg-R + 1-Level 2D LeGall 5/3 Lifting)
// ---------------------------------------------------------------------------
//
// Provides 2-stage progressive lossless transmission for >256-color photo/design tiles:
// - Stage 1 (`WaveletBase`): sends ONLY the `LL` subband (~20% of full lossless bytes) for an
//   instant full-4:4:4 chroma preview (eliminating 4:2:0 color bleed immediately).
// - Stage 2 (`WaveletDetail`): sends `LH + HL + HH` high-frequency integer residuals; combined
//   with the Viewer's cached `LL`, exact inverse lifting + inverse YCoCg-R recovers the original
//   RGB8888 pixels 100% bit-for-bit with zero rounding error.

#[inline]
fn rgb_to_ycocgr(r: u8, g: u8, b: u8) -> (i16, i16, i16) {
    let ri = i32::from(r);
    let gi = i32::from(g);
    let bi = i32::from(b);
    let co = ri - bi;
    let t = bi + (co >> 1);
    let cg = gi - t;
    let y = t + (cg >> 1);
    (y as i16, co as i16, cg as i16)
}

#[inline]
fn ycocgr_to_rgb_clamped(y: i16, co: i16, cg: i16) -> (u8, u8, u8) {
    let yi = i32::from(y);
    let coi = i32::from(co);
    let cgi = i32::from(cg);
    let t = yi - (cgi >> 1);
    let g = cgi + t;
    let b = t - (coi >> 1);
    let r = b + coi;
    (
        r.clamp(0, 255) as u8,
        g.clamp(0, 255) as u8,
        b.clamp(0, 255) as u8,
    )
}

fn forward_1d_legall53(src: &[i16], s: &mut [i16], d: &mut [i16]) {
    let n = src.len();
    let even_len = n.div_ceil(2);
    let odd_len = n / 2;
    for i in 0..even_len {
        s[i] = src[i * 2];
    }
    for i in 0..odd_len {
        d[i] = src[i * 2 + 1];
    }
    // Predict step: d[i] -= floor((s[i] + s[i+1]) / 2)
    for i in 0..odd_len {
        let sl = i32::from(s[i]);
        let sr = i32::from(s[(i + 1).min(even_len - 1)]);
        d[i] = (i32::from(d[i]) - ((sl + sr) >> 1)) as i16;
    }
    // Update step: s[i] += floor((d[i-1] + d[i] + 2) / 4)
    if odd_len > 0 {
        for i in 0..even_len {
            let dl = i32::from(d[i.saturating_sub(1)]);
            let dr = i32::from(d[i.min(odd_len - 1)]);
            s[i] = (i32::from(s[i]) + ((dl + dr + 2) >> 2)) as i16;
        }
    }
}

fn inverse_1d_legall53(s: &mut [i16], d: &mut [i16], dst: &mut [i16]) {
    let even_len = s.len();
    let odd_len = d.len();
    // Undo Update
    if odd_len > 0 {
        for i in 0..even_len {
            let dl = i32::from(d[i.saturating_sub(1)]);
            let dr = i32::from(d[i.min(odd_len - 1)]);
            s[i] = (i32::from(s[i]) - ((dl + dr + 2) >> 2)) as i16;
        }
    }
    // Undo Predict
    for i in 0..odd_len {
        let sl = i32::from(s[i]);
        let sr = i32::from(s[(i + 1).min(even_len - 1)]);
        d[i] = (i32::from(d[i]) + ((sl + sr) >> 1)) as i16;
    }
    for i in 0..even_len {
        dst[i * 2] = s[i];
    }
    for i in 0..odd_len {
        dst[i * 2 + 1] = d[i];
    }
}

struct WaveletScratch {
    py: [i16; BTL_MAX_TILE_PIXELS],
    pco: [i16; BTL_MAX_TILE_PIXELS],
    pcg: [i16; BTL_MAX_TILE_PIXELS],
    horiz: [i16; BTL_MAX_TILE_PIXELS],
    ll: [i16; BTL_MAX_TILE_PIXELS],
    hl: [i16; BTL_MAX_TILE_PIXELS],
    lh: [i16; BTL_MAX_TILE_PIXELS],
    hh: [i16; BTL_MAX_TILE_PIXELS],
    out_y: [i16; BTL_MAX_TILE_PIXELS],
    out_co: [i16; BTL_MAX_TILE_PIXELS],
    out_cg: [i16; BTL_MAX_TILE_PIXELS],
    raw_base: Vec<u8>,
    raw_detail: Vec<u8>,
}

impl WaveletScratch {
    fn new_boxed() -> Box<Self> {
        Box::new(Self {
            py: [0; BTL_MAX_TILE_PIXELS],
            pco: [0; BTL_MAX_TILE_PIXELS],
            pcg: [0; BTL_MAX_TILE_PIXELS],
            horiz: [0; BTL_MAX_TILE_PIXELS],
            ll: [0; BTL_MAX_TILE_PIXELS],
            hl: [0; BTL_MAX_TILE_PIXELS],
            lh: [0; BTL_MAX_TILE_PIXELS],
            hh: [0; BTL_MAX_TILE_PIXELS],
            out_y: [0; BTL_MAX_TILE_PIXELS],
            out_co: [0; BTL_MAX_TILE_PIXELS],
            out_cg: [0; BTL_MAX_TILE_PIXELS],
            raw_base: Vec::with_capacity(4096),
            raw_detail: Vec::with_capacity(12 * 1024),
        })
    }
}

thread_local! {
    static ZSTD_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> = const { RefCell::new(None) };
    static ZSTD_DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> = const { RefCell::new(None) };
    static WAVELET_SCRATCH: RefCell<Option<Box<WaveletScratch>>> = const { RefCell::new(None) };
}

fn with_wavelet_scratch<R>(f: impl FnOnce(&mut WaveletScratch) -> R) -> R {
    WAVELET_SCRATCH.with(|cell| {
        let mut slot = cell.borrow_mut();
        let scratch = slot.get_or_insert_with(WaveletScratch::new_boxed);
        f(scratch)
    })
}

fn zstd_compress_fast(src: &[u8]) -> Option<Vec<u8>> {
    ZSTD_COMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = zstd::bulk::Compressor::new(1).ok();
        }
        slot.as_mut()?.compress(src).ok()
    })
}

fn zstd_decompress_bounded(src: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    ZSTD_DECOMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = zstd::bulk::Decompressor::new().ok();
        }
        slot.as_mut()?.decompress(src, max_bytes).ok()
    })
}

fn compress_tile_bytes(raw: Vec<u8>, prefer_lz4: bool) -> (u8, Vec<u8>) {
    if prefer_lz4 {
        let comp = lz4_flex::compress_prepend_size(&raw);
        if comp.len() < raw.len() {
            return (BTL_TILE_COMP_LZ4, comp);
        }
        return (BTL_TILE_COMP_RAW, raw);
    }
    if let Some(comp) = zstd_compress_fast(&raw) {
        if comp.len() < raw.len() {
            return (BTL_TILE_COMP_ZSTD, comp);
        }
    }
    (BTL_TILE_COMP_RAW, raw)
}

fn btl_parallel_workers(item_count: usize, min_items: usize) -> usize {
    if item_count < min_items {
        return 1;
    }
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    // Cap to 2 workers so background BTL never saturates all CPU cores and starves DXGI/DWM/QUIC.
    avail.clamp(1, 2).min((item_count / 6).max(1))
}

#[allow(clippy::too_many_arguments)]
fn forward_2d_legall53_into(
    plane: &[i16],
    tw: usize,
    th: usize,
    horiz: &mut [i16],
    ll: &mut [i16],
    hl: &mut [i16],
    lh_band: &mut [i16],
    hh_band: &mut [i16],
) {
    let lw = tw.div_ceil(2);
    let hw = tw / 2;
    let lh = th.div_ceil(2);
    let hh = th / 2;

    let mut s_buf = [0i16; BTL_TILE_DIM as usize];
    let mut d_buf = [0i16; BTL_TILE_DIM as usize];
    for y in 0..th {
        let row = &plane[y * tw..(y + 1) * tw];
        forward_1d_legall53(row, &mut s_buf[..lw], &mut d_buf[..hw]);
        horiz[y * tw..y * tw + lw].copy_from_slice(&s_buf[..lw]);
        horiz[y * tw + lw..(y + 1) * tw].copy_from_slice(&d_buf[..hw]);
    }

    let mut col_in = [0i16; BTL_TILE_DIM as usize];
    for x in 0..tw {
        for y in 0..th {
            col_in[y] = horiz[y * tw + x];
        }
        forward_1d_legall53(&col_in[..th], &mut s_buf[..lh], &mut d_buf[..hh]);
        if x < lw {
            for y in 0..lh {
                ll[y * lw + x] = s_buf[y];
            }
            for y in 0..hh {
                lh_band[y * lw + x] = d_buf[y];
            }
        } else {
            let hx = x - lw;
            for y in 0..lh {
                hl[y * hw + hx] = s_buf[y];
            }
            for y in 0..hh {
                hh_band[y * hw + hx] = d_buf[y];
            }
        }
    }
}

fn inverse_2d_legall53_into(
    tw: usize,
    th: usize,
    ll: &[i16],
    details: Option<(&[i16], &[i16], &[i16])>,
    horiz: &mut [i16],
    plane: &mut [i16],
) {
    let lw = tw.div_ceil(2);
    let hw = tw / 2;
    let lh = th.div_ceil(2);
    let hh = th / 2;

    let mut s_buf = [0i16; BTL_TILE_DIM as usize];
    let mut d_buf = [0i16; BTL_TILE_DIM as usize];
    let mut col_out = [0i16; BTL_TILE_DIM as usize];

    for x in 0..tw {
        if x < lw {
            for y in 0..lh {
                s_buf[y] = ll[y * lw + x];
            }
            if let Some((_, lh_band, _)) = details {
                for y in 0..hh {
                    d_buf[y] = lh_band[y * lw + x];
                }
            } else {
                d_buf[..hh].fill(0);
            }
        } else {
            let hx = x - lw;
            if let Some((hl, _, hh_band)) = details {
                for y in 0..lh {
                    s_buf[y] = hl[y * hw + hx];
                }
                for y in 0..hh {
                    d_buf[y] = hh_band[y * hw + hx];
                }
            } else {
                s_buf[..lh].fill(0);
                d_buf[..hh].fill(0);
            }
        }
        inverse_1d_legall53(&mut s_buf[..lh], &mut d_buf[..hh], &mut col_out[..th]);
        for y in 0..th {
            horiz[y * tw + x] = col_out[y];
        }
    }

    for y in 0..th {
        s_buf[..lw].copy_from_slice(&horiz[y * tw..y * tw + lw]);
        d_buf[..hw].copy_from_slice(&horiz[y * tw + lw..(y + 1) * tw]);
        inverse_1d_legall53(
            &mut s_buf[..lw],
            &mut d_buf[..hw],
            &mut plane[y * tw..(y + 1) * tw],
        );
    }
}

#[cfg(test)]
struct Wavelet2DSubbands {
    ll: Vec<i16>,
    hl: Vec<i16>,
    lh: Vec<i16>,
    hh: Vec<i16>,
}

#[cfg(test)]
fn forward_2d_legall53(plane: &[i16], tw: usize, th: usize) -> Wavelet2DSubbands {
    let lw = tw.div_ceil(2);
    let hw = tw / 2;
    let lh = th.div_ceil(2);
    let hh = th / 2;
    let mut horiz = vec![0i16; tw * th];
    let mut ll = vec![0i16; lw * lh];
    let mut hl = vec![0i16; hw * lh];
    let mut lh_band = vec![0i16; lw * hh];
    let mut hh_band = vec![0i16; hw * hh];
    forward_2d_legall53_into(
        plane,
        tw,
        th,
        &mut horiz,
        &mut ll,
        &mut hl,
        &mut lh_band,
        &mut hh_band,
    );
    Wavelet2DSubbands {
        ll,
        hl,
        lh: lh_band,
        hh: hh_band,
    }
}

#[cfg(test)]
fn inverse_2d_legall53(
    tw: usize,
    th: usize,
    ll: &[i16],
    details: Option<(&[i16], &[i16], &[i16])>,
) -> Vec<i16> {
    let mut horiz = vec![0i16; tw * th];
    let mut plane = vec![0i16; tw * th];
    inverse_2d_legall53_into(tw, th, ll, details, &mut horiz, &mut plane);
    plane
}

#[inline]
fn push_zigzag_varint(out: &mut Vec<u8>, v: i32) {
    let mut zz = ((v << 1) ^ (v >> 31)) as u32;
    while zz >= 0x80 {
        out.push(((zz & 0x7F) as u8) | 0x80);
        zz >>= 7;
    }
    out.push(zz as u8);
}

#[inline]
fn pop_zigzag_varint(src: &[u8], pos: &mut usize) -> Option<i32> {
    let mut zz: u32 = 0;
    let mut shift = 0u32;
    for _ in 0..4 {
        let b = *src.get(*pos)?;
        *pos += 1;
        zz |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            let v = ((zz >> 1) as i32) ^ (-((zz & 1) as i32));
            return Some(v);
        }
        shift += 7;
    }
    None
}

fn pack_ll_dpcm(out: &mut Vec<u8>, band: &[i16], init_pred: i32) {
    let mut prev = init_pred;
    for &v in band {
        let vi = i32::from(v);
        push_zigzag_varint(out, vi - prev);
        prev = vi;
    }
}

fn unpack_ll_dpcm(src: &[u8], pos: &mut usize, count: usize, init_pred: i32) -> Option<Vec<i16>> {
    let mut out = Vec::with_capacity(count);
    let mut prev = init_pred;
    for _ in 0..count {
        let delta = pop_zigzag_varint(src, pos)?;
        let val = prev.checked_add(delta)?;
        if !(-16384..=16384).contains(&val) {
            return None;
        }
        out.push(val as i16);
        prev = val;
    }
    Some(out)
}

fn pack_raw_subband(out: &mut Vec<u8>, band: &[i16]) {
    for &v in band {
        push_zigzag_varint(out, i32::from(v));
    }
}

fn unpack_raw_subband_into(src: &[u8], pos: &mut usize, dst: &mut [i16]) -> Option<()> {
    for slot in dst.iter_mut() {
        let val = pop_zigzag_varint(src, pos)?;
        if !(-16384..=16384).contains(&val) {
            return None;
        }
        *slot = val as i16;
    }
    Some(())
}

#[allow(clippy::too_many_arguments)]
fn extract_ycocgr_planes_into(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
    py: &mut [i16],
    pco: &mut [i16],
    pcg: &mut [i16],
) {
    let mut i = 0usize;
    for row in 0..th {
        let off = (y0 + row) * stride + x0 * 4;
        for px in bgra[off..off + tw * 4].chunks_exact(4) {
            let (y, co, cg) = rgb_to_ycocgr(px[2], px[1], px[0]);
            py[i] = y;
            pco[i] = co;
            pcg[i] = cg;
            i += 1;
        }
    }
}

#[cfg(test)]
fn extract_ycocgr_planes(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
) -> (Vec<i16>, Vec<i16>, Vec<i16>) {
    let n = tw * th;
    let mut py = vec![0i16; n];
    let mut pco = vec![0i16; n];
    let mut pcg = vec![0i16; n];
    extract_ycocgr_planes_into(bgra, stride, x0, y0, tw, th, &mut py, &mut pco, &mut pcg);
    (py, pco, pcg)
}

fn reconstruct_rgba_from_ycocgr(py: &[i16], pco: &[i16], pcg: &[i16]) -> Vec<u8> {
    let n = py.len();
    let mut rgba = vec![0u8; n * 4];
    for i in 0..n {
        let (r, g, b) = ycocgr_to_rgb_clamped(py[i], pco[i], pcg[i]);
        let o = i * 4;
        rgba[o] = r;
        rgba[o + 1] = g;
        rgba[o + 2] = b;
        rgba[o + 3] = 255;
    }
    rgba
}

/// Computes BOTH Stage-1 (`WaveletBase`) and Stage-2 (`WaveletDetail`) in a SINGLE zero-allocation
/// forward 2D LeGall 5/3 lifting pass, eliminating redundant Stage-2 wavelet re-computation.
fn encode_wavelet_pair_tile(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
    prefer_lz4: bool,
) -> Option<((u8, Vec<u8>), (u8, Vec<u8>))> {
    let pixel_count = tw.checked_mul(th)?;
    if pixel_count == 0 || pixel_count > BTL_MAX_TILE_PIXELS {
        return None;
    }
    let last_row_end = (y0 + th - 1).checked_mul(stride)?.checked_add((x0 + tw) * 4)?;
    if last_row_end > bgra.len() {
        return None;
    }

    let lw = tw.div_ceil(2);
    let hw = tw / 2;
    let lh = th.div_ceil(2);
    let hh = th / 2;
    let ll_len = lw * lh;
    let hl_len = hw * lh;
    let lh_len = lw * hh;
    let hh_len = hw * hh;

    let (raw_base, raw_detail) = with_wavelet_scratch(|s| {
        extract_ycocgr_planes_into(
            bgra,
            stride,
            x0,
            y0,
            tw,
            th,
            &mut s.py[..pixel_count],
            &mut s.pco[..pixel_count],
            &mut s.pcg[..pixel_count],
        );
        s.raw_base.clear();
        s.raw_detail.clear();

        // Channel Y (DC init_pred = 128)
        forward_2d_legall53_into(
            &s.py[..pixel_count],
            tw,
            th,
            &mut s.horiz[..pixel_count],
            &mut s.ll[..ll_len],
            &mut s.hl[..hl_len],
            &mut s.lh[..lh_len],
            &mut s.hh[..hh_len],
        );
        pack_ll_dpcm(&mut s.raw_base, &s.ll[..ll_len], 128);
        pack_raw_subband(&mut s.raw_detail, &s.hl[..hl_len]);
        pack_raw_subband(&mut s.raw_detail, &s.lh[..lh_len]);
        pack_raw_subband(&mut s.raw_detail, &s.hh[..hh_len]);

        // Channel Co (DC init_pred = 0)
        forward_2d_legall53_into(
            &s.pco[..pixel_count],
            tw,
            th,
            &mut s.horiz[..pixel_count],
            &mut s.ll[..ll_len],
            &mut s.hl[..hl_len],
            &mut s.lh[..lh_len],
            &mut s.hh[..hh_len],
        );
        pack_ll_dpcm(&mut s.raw_base, &s.ll[..ll_len], 0);
        pack_raw_subband(&mut s.raw_detail, &s.hl[..hl_len]);
        pack_raw_subband(&mut s.raw_detail, &s.lh[..lh_len]);
        pack_raw_subband(&mut s.raw_detail, &s.hh[..hh_len]);

        // Channel Cg (DC init_pred = 0)
        forward_2d_legall53_into(
            &s.pcg[..pixel_count],
            tw,
            th,
            &mut s.horiz[..pixel_count],
            &mut s.ll[..ll_len],
            &mut s.hl[..hl_len],
            &mut s.lh[..lh_len],
            &mut s.hh[..hh_len],
        );
        pack_ll_dpcm(&mut s.raw_base, &s.ll[..ll_len], 0);
        pack_raw_subband(&mut s.raw_detail, &s.hl[..hl_len]);
        pack_raw_subband(&mut s.raw_detail, &s.lh[..lh_len]);
        pack_raw_subband(&mut s.raw_detail, &s.hh[..hh_len]);

        (s.raw_base.clone(), s.raw_detail.clone())
    });

    let base_out = compress_tile_bytes(raw_base, prefer_lz4);
    let detail_out = compress_tile_bytes(raw_detail, prefer_lz4);
    Some((base_out, detail_out))
}

/// Encodes Stage 1 (`WaveletBase`: LL subband across Y, Co, Cg) for progressive lossless refinement.
pub fn encode_wavelet_base_tile(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
) -> Option<(BtlTileCodecMode, u8, Vec<u8>)> {
    let pixel_count = tw.checked_mul(th)?;
    if pixel_count == 0 || pixel_count > BTL_MAX_TILE_PIXELS {
        return None;
    }
    let last_row_end = (y0 + th - 1).checked_mul(stride)?.checked_add((x0 + tw) * 4)?;
    if last_row_end > bgra.len() {
        return None;
    }
    let lw = tw.div_ceil(2);
    let hw = tw / 2;
    let lh = th.div_ceil(2);
    let hh = th / 2;
    let ll_len = lw * lh;
    let hl_len = hw * lh;
    let lh_len = lw * hh;
    let hh_len = hw * hh;

    let raw = with_wavelet_scratch(|s| {
        extract_ycocgr_planes_into(
            bgra,
            stride,
            x0,
            y0,
            tw,
            th,
            &mut s.py[..pixel_count],
            &mut s.pco[..pixel_count],
            &mut s.pcg[..pixel_count],
        );
        s.raw_base.clear();
        for (plane_sel, init_pred) in [(0u8, 128i32), (1u8, 0i32), (2u8, 0i32)] {
            let plane = match plane_sel {
                0 => &s.py[..pixel_count],
                1 => &s.pco[..pixel_count],
                _ => &s.pcg[..pixel_count],
            };
            forward_2d_legall53_into(
                plane,
                tw,
                th,
                &mut s.horiz[..pixel_count],
                &mut s.ll[..ll_len],
                &mut s.hl[..hl_len],
                &mut s.lh[..lh_len],
                &mut s.hh[..hh_len],
            );
            pack_ll_dpcm(&mut s.raw_base, &s.ll[..ll_len], init_pred);
        }
        s.raw_base.clone()
    });
    let (comp, data) = compress_tile_bytes(raw, false);
    Some((BtlTileCodecMode::WaveletBase, comp, data))
}

/// Encodes Stage 2 (`WaveletDetail`: HL + LH + HH residuals across Y, Co, Cg) for bit-exact RGB8888.
pub fn encode_wavelet_detail_tile(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
) -> Option<(BtlTileCodecMode, u8, Vec<u8>)> {
    let pixel_count = tw.checked_mul(th)?;
    if pixel_count == 0 || pixel_count > BTL_MAX_TILE_PIXELS {
        return None;
    }
    let last_row_end = (y0 + th - 1).checked_mul(stride)?.checked_add((x0 + tw) * 4)?;
    if last_row_end > bgra.len() {
        return None;
    }
    let lw = tw.div_ceil(2);
    let hw = tw / 2;
    let lh = th.div_ceil(2);
    let hh = th / 2;
    let ll_len = lw * lh;
    let hl_len = hw * lh;
    let lh_len = lw * hh;
    let hh_len = hw * hh;

    let raw = with_wavelet_scratch(|s| {
        extract_ycocgr_planes_into(
            bgra,
            stride,
            x0,
            y0,
            tw,
            th,
            &mut s.py[..pixel_count],
            &mut s.pco[..pixel_count],
            &mut s.pcg[..pixel_count],
        );
        s.raw_detail.clear();
        for plane_sel in 0u8..3u8 {
            let plane = match plane_sel {
                0 => &s.py[..pixel_count],
                1 => &s.pco[..pixel_count],
                _ => &s.pcg[..pixel_count],
            };
            forward_2d_legall53_into(
                plane,
                tw,
                th,
                &mut s.horiz[..pixel_count],
                &mut s.ll[..ll_len],
                &mut s.hl[..hl_len],
                &mut s.lh[..lh_len],
                &mut s.hh[..hh_len],
            );
            pack_raw_subband(&mut s.raw_detail, &s.hl[..hl_len]);
            pack_raw_subband(&mut s.raw_detail, &s.lh[..lh_len]);
            pack_raw_subband(&mut s.raw_detail, &s.hh[..hh_len]);
        }
        s.raw_detail.clone()
    });
    let (comp, data) = compress_tile_bytes(raw, false);
    Some((BtlTileCodecMode::WaveletDetail, comp, data))
}

#[derive(Debug, Clone)]
struct CachedWaveletBase {
    epoch: u32,
    tw: u16,
    th: u16,
    ll_y: Vec<i16>,
    ll_co: Vec<i16>,
    ll_cg: Vec<i16>,
}

fn decompress_btl_tile_stream(comp: u8, payload: &[u8]) -> Option<Vec<u8>> {
    match comp {
        BTL_TILE_COMP_RAW => {
            if payload.len() > BTL_MAX_DECOMPRESSED_TILE_BYTES {
                return None;
            }
            Some(payload.to_vec())
        }
        BTL_TILE_COMP_ZSTD => zstd_decompress_bounded(payload, BTL_MAX_DECOMPRESSED_TILE_BYTES),
        BTL_TILE_COMP_LZ4 => {
            if payload.len() < 4 {
                return None;
            }
            let declared =
                u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            if declared > BTL_MAX_DECOMPRESSED_TILE_BYTES {
                return None;
            }
            lz4_flex::decompress(&payload[4..], declared).ok()
        }
        _ => None,
    }
}

struct ParsedDecodeJob<'a> {
    tx: u16,
    ty: u16,
    tw: usize,
    th: usize,
    mode: BtlTileCodecMode,
    comp: u8,
    tile_data: &'a [u8],
    cached_base: Option<CachedWaveletBase>,
}

enum DecodedJobResult {
    Tile {
        tile: DecodedLosslessTile,
        new_cache: Option<CachedWaveletBase>,
    },
    /// Valid `WaveletDetail` packet whose Stage-1 base was evicted/stale -> skip cleanly.
    Skipped,
    /// Malformed/corrupt tile payload -> reject entire batch.
    Invalid,
}

fn execute_decode_job(epoch: u32, job: ParsedDecodeJob<'_>) -> DecodedJobResult {
    let ParsedDecodeJob {
        tx,
        ty,
        tw,
        th,
        mode,
        comp,
        tile_data,
        cached_base,
    } = job;
    let pixel_count = tw * th;

    match mode {
        BtlTileCodecMode::WaveletBase => {
            let Some(raw) = decompress_btl_tile_stream(comp, tile_data) else {
                return DecodedJobResult::Invalid;
            };
            let lw = tw.div_ceil(2);
            let lh = th.div_ceil(2);
            let ll_len = lw * lh;
            let mut rpos = 0usize;
            let (Some(ll_y), Some(ll_co), Some(ll_cg)) = (
                unpack_ll_dpcm(&raw, &mut rpos, ll_len, 128),
                unpack_ll_dpcm(&raw, &mut rpos, ll_len, 0),
                unpack_ll_dpcm(&raw, &mut rpos, ll_len, 0),
            ) else {
                return DecodedJobResult::Invalid;
            };

            let rgba = with_wavelet_scratch(|s| {
                inverse_2d_legall53_into(
                    tw,
                    th,
                    &ll_y,
                    None,
                    &mut s.horiz[..pixel_count],
                    &mut s.out_y[..pixel_count],
                );
                inverse_2d_legall53_into(
                    tw,
                    th,
                    &ll_co,
                    None,
                    &mut s.horiz[..pixel_count],
                    &mut s.out_co[..pixel_count],
                );
                inverse_2d_legall53_into(
                    tw,
                    th,
                    &ll_cg,
                    None,
                    &mut s.horiz[..pixel_count],
                    &mut s.out_cg[..pixel_count],
                );
                reconstruct_rgba_from_ycocgr(
                    &s.out_y[..pixel_count],
                    &s.out_co[..pixel_count],
                    &s.out_cg[..pixel_count],
                )
            });

            DecodedJobResult::Tile {
                tile: DecodedLosslessTile {
                    tx,
                    ty,
                    width: tw as u16,
                    height: th as u16,
                    mode,
                    rgba,
                },
                new_cache: Some(CachedWaveletBase {
                    epoch,
                    tw: tw as u16,
                    th: th as u16,
                    ll_y,
                    ll_co,
                    ll_cg,
                }),
            }
        }
        BtlTileCodecMode::WaveletDetail => {
            let Some(raw) = decompress_btl_tile_stream(comp, tile_data) else {
                return DecodedJobResult::Invalid;
            };
            let lw = tw.div_ceil(2);
            let hw = tw / 2;
            let lh = th.div_ceil(2);
            let hh = th / 2;
            let hl_len = hw * lh;
            let lh_len = lw * hh;
            let hh_len = hw * hh;

            let Some(cached) = cached_base else {
                // Validate payload bounds even when cache entry is absent.
                let mut rpos = 0usize;
                let total_vals = (hl_len + lh_len + hh_len) * 3;
                for _ in 0..total_vals {
                    let Some(v) = pop_zigzag_varint(&raw, &mut rpos) else {
                        return DecodedJobResult::Invalid;
                    };
                    if !(-16384..=16384).contains(&v) {
                        return DecodedJobResult::Invalid;
                    }
                }
                return DecodedJobResult::Skipped;
            };
            if cached.epoch != epoch
                || usize::from(cached.tw) != tw
                || usize::from(cached.th) != th
            {
                return DecodedJobResult::Skipped;
            }

            let rgba_opt = with_wavelet_scratch(|s| {
                let mut rpos = 0usize;
                // Y
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.hl[..hl_len])?;
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.lh[..lh_len])?;
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.hh[..hh_len])?;
                inverse_2d_legall53_into(
                    tw,
                    th,
                    &cached.ll_y,
                    Some((&s.hl[..hl_len], &s.lh[..lh_len], &s.hh[..hh_len])),
                    &mut s.horiz[..pixel_count],
                    &mut s.out_y[..pixel_count],
                );
                // Co
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.hl[..hl_len])?;
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.lh[..lh_len])?;
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.hh[..hh_len])?;
                inverse_2d_legall53_into(
                    tw,
                    th,
                    &cached.ll_co,
                    Some((&s.hl[..hl_len], &s.lh[..lh_len], &s.hh[..hh_len])),
                    &mut s.horiz[..pixel_count],
                    &mut s.out_co[..pixel_count],
                );
                // Cg
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.hl[..hl_len])?;
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.lh[..lh_len])?;
                unpack_raw_subband_into(&raw, &mut rpos, &mut s.hh[..hh_len])?;
                inverse_2d_legall53_into(
                    tw,
                    th,
                    &cached.ll_cg,
                    Some((&s.hl[..hl_len], &s.lh[..lh_len], &s.hh[..hh_len])),
                    &mut s.horiz[..pixel_count],
                    &mut s.out_cg[..pixel_count],
                );
                Some(reconstruct_rgba_from_ycocgr(
                    &s.out_y[..pixel_count],
                    &s.out_co[..pixel_count],
                    &s.out_cg[..pixel_count],
                ))
            });
            let Some(rgba) = rgba_opt else {
                return DecodedJobResult::Invalid;
            };
            DecodedJobResult::Tile {
                tile: DecodedLosslessTile {
                    tx,
                    ty,
                    width: tw as u16,
                    height: th as u16,
                    mode,
                    rgba,
                },
                new_cache: None,
            }
        }
        _ => {
            let Some(rgba) = decode_single_tile_to_rgba(mode, comp, tile_data, tw, th) else {
                return DecodedJobResult::Invalid;
            };
            DecodedJobResult::Tile {
                tile: DecodedLosslessTile {
                    tx,
                    ty,
                    width: tw as u16,
                    height: th as u16,
                    mode,
                    rgba,
                },
                new_cache: None,
            }
        }
    }
}

/// Stateful Viewer-side BTL batch decoder supporting both single-pass lossless tiles
/// (`Solid`, `PaletteZstd`, `QoiZstd`, `QoiLz4`) and 2-stage progressive Wavelet tiles
/// (`WaveletBase` -> `WaveletDetail` -> bit-exact RGB8888, freeing cached `LL` immediately upon Stage 2).
#[derive(Debug, Default)]
pub struct BtlBatchDecoder {
    frame_w: u16,
    frame_h: u16,
    tile_dim: u8,
    wavelet_ll_cache: HashMap<(u16, u16), CachedWaveletBase>,
}

impl BtlBatchDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.wavelet_ll_cache.clear();
    }

    pub fn cached_wavelet_base_count(&self) -> usize {
        self.wavelet_ll_cache.len()
    }

    pub fn decode_batch(
        &mut self,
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
        if self.frame_w != frame_w || self.frame_h != frame_h || self.tile_dim != tile_dim {
            self.wavelet_ll_cache.clear();
            self.frame_w = frame_w;
            self.frame_h = frame_h;
            self.tile_dim = tile_dim;
        }
        let tiles_x = fw.div_ceil(td);
        let tiles_y = fh.div_ceil(td);
        let count = usize::from(u16::from_le_bytes([payload[4], payload[5]]));
        if count == 0 || count > BTL_MAX_TILES_PER_BATCH {
            return None;
        }

        // Phase 1: Validate headers and detach any needed cached Stage-1 LL bases sequentially.
        let mut pos = 6usize;
        let mut jobs: Vec<ParsedDecodeJob<'_>> = Vec::with_capacity(count);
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
            let tile_data = &payload[pos..pos + data_len];
            pos += data_len;

            let cached_base = match mode {
                BtlTileCodecMode::WaveletDetail => self.wavelet_ll_cache.remove(&(tx, ty)),
                BtlTileCodecMode::WaveletBase => None,
                _ => {
                    self.wavelet_ll_cache.remove(&(tx, ty));
                    None
                }
            };
            jobs.push(ParsedDecodeJob {
                tx,
                ty,
                tw,
                th,
                mode,
                comp,
                tile_data,
                cached_base,
            });
        }

        // Phase 2: Parallel multi-core decompression + inverse Wavelet / QOI / Palette decode.
        let workers = btl_parallel_workers(jobs.len(), 8);
        let results: Vec<DecodedJobResult> = if workers <= 1 {
            jobs.into_iter()
                .map(|job| execute_decode_job(epoch, job))
                .collect()
        } else {
            let chunk_size = jobs.len().div_ceil(workers);
            let mut job_chunks: Vec<Vec<ParsedDecodeJob<'_>>> = Vec::with_capacity(workers);
            let mut iter = jobs.into_iter();
            loop {
                let chunk: Vec<_> = iter.by_ref().take(chunk_size).collect();
                if chunk.is_empty() {
                    break;
                }
                job_chunks.push(chunk);
            }
            let mut out_chunks: Vec<Vec<DecodedJobResult>> =
                (0..job_chunks.len()).map(|_| Vec::new()).collect();
            std::thread::scope(|scope| {
                for (chunk, out_slot) in job_chunks.into_iter().zip(out_chunks.iter_mut()) {
                    scope.spawn(move || {
                        *out_slot = chunk
                            .into_iter()
                            .map(|job| execute_decode_job(epoch, job))
                            .collect();
                    });
                }
            });
            out_chunks.into_iter().flatten().collect()
        };

        // Phase 3: Commit decoded tiles and Stage-1 LL cache entries in exact batch order.
        let mut tiles = Vec::with_capacity(count);
        for res in results {
            match res {
                DecodedJobResult::Invalid => return None,
                DecodedJobResult::Skipped => {}
                DecodedJobResult::Tile { tile, new_cache } => {
                    if let Some(cache_entry) = new_cache {
                        let key = (tile.tx, tile.ty);
                        if self.wavelet_ll_cache.len() >= BTL_MAX_WAVELET_CACHE_TILES
                            && !self.wavelet_ll_cache.contains_key(&key)
                        {
                            self.wavelet_ll_cache.retain(|_, v| v.epoch >= epoch);
                            if self.wavelet_ll_cache.len() >= BTL_MAX_WAVELET_CACHE_TILES {
                                self.wavelet_ll_cache.clear();
                            }
                        }
                        self.wavelet_ll_cache.insert(key, cache_entry);
                    }
                    tiles.push(tile);
                }
            }
        }

        if tiles.is_empty() {
            return None;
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
}

// ---------------------------------------------------------------------------
// Per-Tile Classifier + Palette+Zstd / QOI+Zstd Encoder & Decoder
// ---------------------------------------------------------------------------

/// Classification result for the fast stack-allocated palette scan (avoids double-encoding >256-color tiles).
enum PaletteClassifyResult {
    Encoded(BtlTileCodecMode, u8, Vec<u8>),
    Overflow,
}

fn classify_and_encode_palette_tile(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
) -> Option<PaletteClassifyResult> {
    let pixel_count = tw.checked_mul(th)?;
    if pixel_count == 0 || pixel_count > BTL_MAX_TILE_PIXELS {
        return None;
    }
    let last_row_end = (y0 + th - 1).checked_mul(stride)?.checked_add((x0 + tw) * 4)?;
    if last_row_end > bgra.len() {
        return None;
    }

    // Stack-allocated 512-slot open-addressing hash table (0 heap allocs during classification!).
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

    if overflow {
        return Some(PaletteClassifyResult::Overflow);
    }

    // Mode 0: Solid color (3 bytes!)
    if pal_len == 1 {
        let rgb = palette[0];
        return Some(PaletteClassifyResult::Encoded(
            BtlTileCodecMode::SolidColor,
            BTL_TILE_COMP_RAW,
            vec![
                ((rgb >> 16) & 0xFF) as u8,
                ((rgb >> 8) & 0xFF) as u8,
                (rgb & 0xFF) as u8,
            ],
        ));
    }

    // Mode 1: Palette (2..=256 colors) + bitpack (1/2/4/8-bit) + reusable Zstd-1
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
    if let Some(comp) = zstd_compress_fast(&raw) {
        if comp.len() < raw.len() {
            return Some(PaletteClassifyResult::Encoded(
                BtlTileCodecMode::PaletteZstd,
                BTL_TILE_COMP_ZSTD,
                comp,
            ));
        }
    }
    Some(PaletteClassifyResult::Encoded(
        BtlTileCodecMode::PaletteZstd,
        BTL_TILE_COMP_RAW,
        raw,
    ))
}

fn encode_qoi_tile_direct(
    bgra: &[u8],
    stride: usize,
    x0: usize,
    y0: usize,
    tw: usize,
    th: usize,
    prefer_lz4: bool,
) -> (BtlTileCodecMode, u8, Vec<u8>) {
    let mut qoi = Vec::new();
    encode_qoi_from_bgra_tile(bgra, stride, x0, y0, tw, th, &mut qoi);
    if prefer_lz4 {
        let comp = lz4_flex::compress_prepend_size(&qoi);
        if comp.len() < qoi.len() {
            return (BtlTileCodecMode::QoiLz4, BTL_TILE_COMP_LZ4, comp);
        }
        return (BtlTileCodecMode::QoiLz4, BTL_TILE_COMP_RAW, qoi);
    }
    if let Some(comp) = zstd_compress_fast(&qoi) {
        if comp.len() < qoi.len() {
            return (BtlTileCodecMode::QoiZstd, BTL_TILE_COMP_ZSTD, comp);
        }
    }
    (BtlTileCodecMode::QoiZstd, BTL_TILE_COMP_RAW, qoi)
}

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
    match classify_and_encode_palette_tile(bgra, stride, x0, y0, tw, th)? {
        PaletteClassifyResult::Encoded(m, c, d) => Some((m, c, d)),
        PaletteClassifyResult::Overflow => {
            Some(encode_qoi_tile_direct(bgra, stride, x0, y0, tw, th, prefer_lz4))
        }
    }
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
                    owned = zstd_decompress_bounded(payload, BTL_MAX_DECOMPRESSED_TILE_BYTES)?;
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
                    owned = zstd_decompress_bounded(payload, BTL_MAX_DECOMPRESSED_TILE_BYTES)?;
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
        BtlTileCodecMode::WaveletBase | BtlTileCodecMode::WaveletDetail => {
            // Progressive 2-stage wavelet tiles must be decoded via `BtlBatchDecoder` (needs Stage-1 LL cache).
            None
        }
    }
}

/// Decodes a single-pass `ControlMessage::LosslessTileBatch` binary payload into validated RGBA8888 tiles.
/// For 2-stage progressive Wavelet batches, use a persistent [`BtlBatchDecoder`] per session.
pub fn decode_tile_batch(
    epoch: u32,
    frame_w: u16,
    frame_h: u16,
    tile_dim: u8,
    payload: &[u8],
) -> Option<DecodedLosslessTileBatch> {
    BtlBatchDecoder::new().decode_batch(epoch, frame_w, frame_h, tile_dim, payload)
}

// ---------------------------------------------------------------------------
// Foveated Per-Tile Settle & Progressive Wavelet State Machine (Host Side)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum TileRefineStage {
    #[default]
    Unrefined,
    /// Stage 1 (`WaveletBase` LL preview) sent; Stage 2 (`WaveletDetail`) pending for bit-exact RGB8888.
    WaveletBaseSent,
    /// 100% mathematically bit-exact RGB8888 lossless tile delivered.
    LosslessDone,
}

#[derive(Debug, Clone, Copy, Default)]
struct TileTrackEntry {
    dirty_since: Option<Instant>,
    stage: TileRefineStage,
    stage_sent_at: Option<Instant>,
    /// 64-bit hash of this tile's pixels from the last full-frame CPU scan or lossless send.
    last_hash: Option<u64>,
}

/// Host-side foveated per-tile progressive lossless tracker.
///
/// Tracks each `64x64` desktop tile independently with:
/// - **Cursor/caret foveated ROI (`400x400`)**: ultra-fast `30ms` settle using `Solid` /
///   `PaletteZstd` (code/UI) or direct `QoiLz4` (>256 colors).
/// - **Peripheral area**: `120ms` settle using `Solid` / `PaletteZstd` for code/UI, and 2-stage
///   progressive reversible integer wavelet (`WaveletBase` -> `WaveletDetail`) for >256-color
///   design/photo canvases so full-screen retouching paints crisp 4:4:4 previews 4-5x faster before
///   completing to 100% bit-exact RGB8888 lossless.
pub struct BtlTileTracker {
    width: u32,
    height: u32,
    tiles_x: usize,
    tiles_y: usize,
    epoch: u32,
    tiles: Vec<TileTrackEntry>,
    /// Pre-encoded Stage-2 `WaveletDetail` payloads generated during Stage-1's single forward
    /// wavelet pass, keyed by `tile_idx` -> `(source_hash, comp, compressed_bytes)`.
    pending_wavelet_detail: HashMap<usize, (u64, u8, Vec<u8>)>,
    refined_count: usize,
    fovea_settle_delay: Duration,
    settle_delay: Duration,
    wavelet_detail_delay: Duration,
    progressive_wavelet: bool,
}

impl Default for BtlTileTracker {
    fn default() -> Self {
        Self::new_foveated(BTL_FOVEA_SETTLE_DELAY, BTL_SETTLE_DELAY)
    }
}

impl BtlTileTracker {
    /// Creates a tracker with uniform settle delay (single-pass lossless, backward-compatible).
    pub fn new(settle_delay: Duration) -> Self {
        Self {
            width: 0,
            height: 0,
            tiles_x: 0,
            tiles_y: 0,
            epoch: 1,
            tiles: Vec::new(),
            pending_wavelet_detail: HashMap::new(),
            refined_count: 0,
            fovea_settle_delay: settle_delay,
            settle_delay,
            wavelet_detail_delay: BTL_WAVELET_DETAIL_DELAY,
            progressive_wavelet: false,
        }
    }

    /// Creates a foveated tracker with separate cursor-ROI (`20ms`) and outer (`55ms`)
    /// settle delays plus 2-stage progressive reversible Wavelet refinement for photo/design tiles.
    pub fn new_foveated(fovea_settle_delay: Duration, outer_settle_delay: Duration) -> Self {
        Self {
            width: 0,
            height: 0,
            tiles_x: 0,
            tiles_y: 0,
            epoch: 1,
            tiles: Vec::new(),
            pending_wavelet_detail: HashMap::new(),
            refined_count: 0,
            fovea_settle_delay,
            settle_delay: outer_settle_delay,
            wavelet_detail_delay: BTL_WAVELET_DETAIL_DELAY,
            progressive_wavelet: true,
        }
    }

    /// Toggles 2-stage progressive wavelet splitting dynamically (e.g. direct 1-pass `QoiLz4`
    /// on high-bandwidth LAN/fiber links; 2-stage progressive wavelet on constrained WAN links).
    pub fn set_progressive_wavelet(&mut self, enabled: bool) {
        self.progressive_wavelet = enabled;
    }

    /// Resets the grid on resolution or monitor switch, bumping `epoch`.
    pub fn reset(&mut self, width: u32, height: u32, now: Instant) {
        self.width = width;
        self.height = height;
        self.tiles_x = (width as usize).div_ceil(BTL_TILE_DIM as usize);
        self.tiles_y = (height as usize).div_ceil(BTL_TILE_DIM as usize);
        self.epoch = self.epoch.wrapping_add(1).max(1);
        self.refined_count = 0;
        self.pending_wavelet_detail.clear();
        self.tiles.clear();
        self.tiles.resize(
            self.tiles_x.saturating_mul(self.tiles_y),
            TileTrackEntry {
                dirty_since: Some(now),
                stage: TileRefineStage::Unrefined,
                stage_sent_at: None,
                last_hash: None,
            },
        );
    }

    pub fn current_epoch(&self) -> u32 {
        self.epoch
    }

    /// Marks all tiles unrefined and bumps `epoch` (used on IDR keyframe sync barriers so a
    /// Viewer recovering from packet loss clears its entire BTL mask atomically with the IDR).
    pub fn invalidate_all_for_keyframe(&mut self, now: Instant) -> BtlFrameInvalidation {
        self.epoch = self.epoch.wrapping_add(1).max(1);
        self.refined_count = 0;
        self.pending_wavelet_detail.clear();
        for entry in &mut self.tiles {
            entry.dirty_since = Some(now);
            entry.stage = TileRefineStage::Unrefined;
            entry.stage_sent_at = None;
        }
        BtlFrameInvalidation {
            epoch: self.epoch,
            invalidate_all: true,
            rects: Vec::new(),
        }
    }

    pub fn refined_coverage_permille(&self) -> u16 {
        if self.tiles.is_empty() {
            return 0;
        }
        ((self.refined_count * 1000) / self.tiles.len()).min(1000) as u16
    }

    #[inline]
    fn tile_in_fovea(tx: usize, ty: usize, focus: BtlFocusState) -> bool {
        if focus.active_drag {
            return false;
        }
        let Some((fx, fy)) = focus.center else {
            return false;
        };
        let cx = (tx as u32)
            .saturating_mul(BTL_TILE_DIM)
            .saturating_add(BTL_TILE_DIM / 2);
        let cy = (ty as u32)
            .saturating_mul(BTL_TILE_DIM)
            .saturating_add(BTL_TILE_DIM / 2);
        cx.abs_diff(fx) <= BTL_FOVEA_RADIUS_PX && cy.abs_diff(fy) <= BTL_FOVEA_RADIUS_PX
    }

    /// Marks desktop regions dirtied by a newly captured frame and returns a synchronized
    /// [`BtlFrameInvalidation`] ONLY when previously-refined tiles were overwritten
    /// (`None` during continuous motion -> 0 bytes overhead!).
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
                        let idx = row_base + tx;
                        let entry = &mut self.tiles[idx];
                        entry.dirty_since = Some(now);
                        entry.stage_sent_at = None;
                        if entry.stage != TileRefineStage::Unrefined {
                            if entry.stage == TileRefineStage::WaveletBaseSent {
                                self.pending_wavelet_detail.remove(&idx);
                            }
                            entry.stage = TileRefineStage::Unrefined;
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
                        let idx = row_base + tx;
                        let entry = &mut self.tiles[idx];
                        let changed = entry.last_hash != Some(h);
                        if changed {
                            entry.last_hash = Some(h);
                            entry.dirty_since = Some(now);
                            entry.stage_sent_at = None;
                            if entry.stage != TileRefineStage::Unrefined {
                                if entry.stage == TileRefineStage::WaveletBaseSent {
                                    self.pending_wavelet_detail.remove(&idx);
                                }
                                entry.stage = TileRefineStage::Unrefined;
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
        self.pending_wavelet_detail.clear();
        for entry in &mut self.tiles {
            entry.dirty_since = Some(now);
            entry.stage = TileRefineStage::Unrefined;
            entry.stage_sent_at = None;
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

    /// Fast O(tiles) check (~2 us at 4K) determining whether any tile is ready for Stage-1 or Stage-2.
    pub fn has_ready_tiles(&self, now: Instant) -> bool {
        self.has_ready_tiles_with_focus(now, BtlFocusState::default())
    }

    /// Focus-aware fast readiness check; call BEFORE triggering any GPU->CPU readback!
    pub fn has_ready_tiles_with_focus(&self, now: Instant, focus: BtlFocusState) -> bool {
        for ty in 0..self.tiles_y {
            let row_base = ty * self.tiles_x;
            for tx in 0..self.tiles_x {
                let entry = &self.tiles[row_base + tx];
                match entry.stage {
                    TileRefineStage::Unrefined => {
                        let req = if Self::tile_in_fovea(tx, ty, focus) {
                            self.fovea_settle_delay
                        } else {
                            self.settle_delay
                        };
                        if entry
                            .dirty_since
                            .is_some_and(|ts| now.saturating_duration_since(ts) >= req)
                        {
                            return true;
                        }
                    }
                    TileRefineStage::WaveletBaseSent => {
                        let req = if Self::tile_in_fovea(tx, ty, focus) {
                            BTL_FOVEA_WAVELET_DETAIL_DELAY.min(self.wavelet_detail_delay)
                        } else {
                            self.wavelet_detail_delay
                        };
                        if entry
                            .stage_sent_at
                            .is_some_and(|ts| now.saturating_duration_since(ts) >= req)
                        {
                            return true;
                        }
                    }
                    TileRefineStage::LosslessDone => {}
                }
            }
        }
        false
    }

    /// Backward-compatible batch encoder (uniform focus priority without 30ms fovea shortcut).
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
        self.encode_ready_batch_with_focus(
            bgra,
            stride,
            now,
            BtlFocusState {
                center: focus_px,
                active_drag: false,
            },
            max_tiles,
            max_wire_bytes,
            prefer_lz4,
        )
    }

    /// Encodes one fovea-prioritized, bandwidth-shaped batch of ready tiles:
    /// - Tier 0: Unrefined tiles inside `400x400` focus ROI (`30ms` settle; `PaletteZstd` for code/UI,
    ///   `QoiLz4` direct lossless for >256-color content).
    /// - Tier 1: Unrefined outer tiles (`120ms` settle; `Solid` / `PaletteZstd`, or 2-stage
    ///   `WaveletBase` Stage 1 for >256-color photo/design canvases).
    /// - Tier 2 / 3: Stage 2 `WaveletDetail` residuals upgrading `WaveletBase` tiles to 100%
    ///   mathematically bit-exact RGB8888 lossless.
    pub fn encode_ready_batch_with_focus(
        &mut self,
        bgra: &[u8],
        stride: usize,
        now: Instant,
        focus: BtlFocusState,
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

        // `(tier, dist2, tx, ty, is_fovea, is_detail_pass)`
        let mut ready: Vec<(u8, u64, usize, usize, bool, bool)> = Vec::new();
        let (fx, fy) = focus.center.unwrap_or((self.width / 2, self.height / 2));
        let ftx = (fx as i64) / (BTL_TILE_DIM as i64);
        let fty = (fy as i64) / (BTL_TILE_DIM as i64);

        for ty in 0..self.tiles_y {
            let row_base = ty * self.tiles_x;
            for tx in 0..self.tiles_x {
                let entry = &self.tiles[row_base + tx];
                let in_fovea = Self::tile_in_fovea(tx, ty, focus);
                match entry.stage {
                    TileRefineStage::Unrefined => {
                        let req = if in_fovea {
                            self.fovea_settle_delay
                        } else {
                            self.settle_delay
                        };
                        if entry
                            .dirty_since
                            .is_some_and(|ts| now.saturating_duration_since(ts) >= req)
                        {
                            let dx = (tx as i64) - ftx;
                            let dy = (ty as i64) - fty;
                            let dist2 = (dx * dx + dy * dy) as u64;
                            let tier = if in_fovea { 0u8 } else { 1u8 };
                            ready.push((tier, dist2, tx, ty, in_fovea, false));
                        }
                    }
                    TileRefineStage::WaveletBaseSent => {
                        let req = if in_fovea {
                            BTL_FOVEA_WAVELET_DETAIL_DELAY.min(self.wavelet_detail_delay)
                        } else {
                            self.wavelet_detail_delay
                        };
                        if entry
                            .stage_sent_at
                            .is_some_and(|ts| now.saturating_duration_since(ts) >= req)
                        {
                            let dx = (tx as i64) - ftx;
                            let dy = (ty as i64) - fty;
                            let dist2 = (dx * dx + dy * dy) as u64;
                            let tier = if in_fovea { 2u8 } else { 3u8 };
                            ready.push((tier, dist2, tx, ty, in_fovea, true));
                        }
                    }
                    TileRefineStage::LosslessDone => {}
                }
            }
        }
        if ready.is_empty() {
            return None;
        }

        // Strict priority: Fovea Unrefined -> Outer Unrefined -> Fovea WaveletDetail -> Outer WaveletDetail.
        ready.sort_unstable_by_key(|&(tier, d2, _, _, _, _)| (tier, d2));
        ready.truncate(tile_cap);

        struct EncodeCandidate {
            tx: usize,
            ty: usize,
            idx: usize,
            in_fovea: bool,
            is_detail_pass: bool,
            prev_hash: Option<u64>,
            cached_detail: Option<(u64, u8, Vec<u8>)>,
        }

        struct EncodedCandidateResult {
            tx: usize,
            ty: usize,
            idx: usize,
            tile_hash: u64,
            mode: BtlTileCodecMode,
            comp: u8,
            bytes: Vec<u8>,
            next_stage: TileRefineStage,
            new_cached_detail: Option<(u64, u8, Vec<u8>)>,
        }

        let mut candidates: Vec<EncodeCandidate> = Vec::with_capacity(ready.len());
        let mut needs_cpu_encode_count = 0usize;
        for (_, _, tx, ty, in_fovea, is_detail_pass) in ready {
            let idx = ty * self.tiles_x + tx;
            let cached_detail = if is_detail_pass {
                self.pending_wavelet_detail.remove(&idx)
            } else {
                None
            };
            if cached_detail.is_none() {
                needs_cpu_encode_count += 1;
            }
            candidates.push(EncodeCandidate {
                tx,
                ty,
                idx,
                in_fovea,
                is_detail_pass,
                prev_hash: self.tiles[idx].last_hash,
                cached_detail,
            });
        }

        let progressive_wavelet = self.progressive_wavelet;
        let encode_one = |cand: EncodeCandidate| -> Option<EncodedCandidateResult> {
            let EncodeCandidate {
                tx,
                ty,
                idx,
                in_fovea,
                is_detail_pass,
                prev_hash,
                cached_detail,
            } = cand;
            let x0 = tx * td;
            let y0 = ty * td;
            let tw = td.min(fw - x0);
            let th = td.min(fh - y0);
            let tile_hash = hash_bgra_tile(bgra, stride, x0, y0, tw, th);

            if is_detail_pass {
                if let Some((cached_h, comp, bytes)) = cached_detail {
                    if cached_h == tile_hash && prev_hash == Some(tile_hash) {
                        return Some(EncodedCandidateResult {
                            tx,
                            ty,
                            idx,
                            tile_hash,
                            mode: BtlTileCodecMode::WaveletDetail,
                            comp,
                            bytes,
                            next_stage: TileRefineStage::LosslessDone,
                            new_cached_detail: None,
                        });
                    }
                }
                let same_source = prev_hash == Some(tile_hash);
                let (mode, comp, bytes) = if same_source {
                    encode_wavelet_detail_tile(bgra, stride, x0, y0, tw, th)?
                } else {
                    encode_single_bgra_tile(bgra, stride, x0, y0, tw, th, in_fovea || prefer_lz4)?
                };
                return Some(EncodedCandidateResult {
                    tx,
                    ty,
                    idx,
                    tile_hash,
                    mode,
                    comp,
                    bytes,
                    next_stage: TileRefineStage::LosslessDone,
                    new_cached_detail: None,
                });
            }

            // Stage 1 / single-pass classification: Solid (3B) -> PaletteZstd (<=256 colors) ->
            // Fovea/Direct QoiLz4 OR Outer 2-Stage Progressive Wavelet (single wavelet pass
            // computing BOTH WaveletBase + pre-cached WaveletDetail with zero redundant QOI work).
            match classify_and_encode_palette_tile(bgra, stride, x0, y0, tw, th)? {
                PaletteClassifyResult::Encoded(mode, comp, bytes) => Some(EncodedCandidateResult {
                    tx,
                    ty,
                    idx,
                    tile_hash,
                    mode,
                    comp,
                    bytes,
                    next_stage: TileRefineStage::LosslessDone,
                    new_cached_detail: None,
                }),
                PaletteClassifyResult::Overflow => {
                    let want_lz4 = in_fovea || prefer_lz4;
                    if progressive_wavelet && !in_fovea && tw >= 4 && th >= 4 {
                        if let Some(((base_comp, base_bytes), (detail_comp, detail_bytes))) =
                            encode_wavelet_pair_tile(bgra, stride, x0, y0, tw, th, prefer_lz4)
                        {
                            let combined = base_bytes.len().saturating_add(detail_bytes.len());
                            // Only split into 2 stages when WaveletBase genuinely provides a
                            // compact preview on a dense photo/design tile; simple gradients
                            // upgrade directly in 1 pass without any intermediate blur->sharp step!
                            if combined > 2048 && base_bytes.len() * 100 <= combined * 55 {
                                return Some(EncodedCandidateResult {
                                    tx,
                                    ty,
                                    idx,
                                    tile_hash,
                                    mode: BtlTileCodecMode::WaveletBase,
                                    comp: base_comp,
                                    bytes: base_bytes,
                                    next_stage: TileRefineStage::WaveletBaseSent,
                                    new_cached_detail: Some((tile_hash, detail_comp, detail_bytes)),
                                });
                            }
                        }
                    }
                    let (mode, comp, bytes) =
                        encode_qoi_tile_direct(bgra, stride, x0, y0, tw, th, want_lz4);
                    Some(EncodedCandidateResult {
                        tx,
                        ty,
                        idx,
                        tile_hash,
                        mode,
                        comp,
                        bytes,
                        next_stage: TileRefineStage::LosslessDone,
                        new_cached_detail: None,
                    })
                }
            }
        };

        // Run heavy multi-tile compression & wavelet lifting across up to 4 CPU cores.
        let workers = btl_parallel_workers(needs_cpu_encode_count, 8);
        let encoded_results: Vec<Option<EncodedCandidateResult>> = if workers <= 1 {
            candidates.into_iter().map(encode_one).collect()
        } else {
            let chunk_size = candidates.len().div_ceil(workers);
            let mut cand_chunks: Vec<Vec<EncodeCandidate>> = Vec::with_capacity(workers);
            let mut iter = candidates.into_iter();
            loop {
                let chunk: Vec<_> = iter.by_ref().take(chunk_size).collect();
                if chunk.is_empty() {
                    break;
                }
                cand_chunks.push(chunk);
            }
            let mut out_chunks: Vec<Vec<Option<EncodedCandidateResult>>> =
                (0..cand_chunks.len()).map(|_| Vec::new()).collect();
            let encode_ref = &encode_one;
            std::thread::scope(|scope| {
                for (chunk, out_slot) in cand_chunks.into_iter().zip(out_chunks.iter_mut()) {
                    scope.spawn(move || {
                        *out_slot = chunk.into_iter().map(encode_ref).collect();
                    });
                }
            });
            out_chunks.into_iter().flatten().collect()
        };

        let mut encoded_entries: Vec<(u16, u16, BtlTileCodecMode, u8, Vec<u8>)> =
            Vec::with_capacity(tile_cap.min(encoded_results.len()));
        let mut total_bytes = 6usize;
        let mut solid_tiles = 0usize;
        let mut palette_tiles = 0usize;
        let mut qoi_tiles = 0usize;
        let mut wavelet_base_tiles = 0usize;
        let mut wavelet_detail_tiles = 0usize;
        let mut budget_hit = false;

        for res in encoded_results.into_iter().flatten() {
            if budget_hit || encoded_entries.len() >= tile_cap {
                // If a Stage-2 WaveletDetail couldn't fit in this batch's wire budget, keep its
                // pre-encoded payload cached so the very next batch sends it with 0 CPU!
                if res.mode == BtlTileCodecMode::WaveletDetail
                    && self.pending_wavelet_detail.len() < BTL_MAX_HOST_DETAIL_CACHE_TILES
                {
                    self.pending_wavelet_detail
                        .insert(res.idx, (res.tile_hash, res.comp, res.bytes));
                }
                continue;
            }
            if res.bytes.len() > usize::from(u16::MAX) {
                let entry = &mut self.tiles[res.idx];
                entry.stage = TileRefineStage::LosslessDone;
                continue;
            }
            let entry_wire = 8 + res.bytes.len();
            if !encoded_entries.is_empty() && total_bytes + entry_wire > byte_cap {
                budget_hit = true;
                if res.mode == BtlTileCodecMode::WaveletDetail
                    && self.pending_wavelet_detail.len() < BTL_MAX_HOST_DETAIL_CACHE_TILES
                {
                    self.pending_wavelet_detail
                        .insert(res.idx, (res.tile_hash, res.comp, res.bytes));
                }
                continue;
            }
            total_bytes += entry_wire;
            match res.mode {
                BtlTileCodecMode::SolidColor => solid_tiles += 1,
                BtlTileCodecMode::PaletteZstd => palette_tiles += 1,
                BtlTileCodecMode::QoiZstd | BtlTileCodecMode::QoiLz4 => qoi_tiles += 1,
                BtlTileCodecMode::WaveletBase => wavelet_base_tiles += 1,
                BtlTileCodecMode::WaveletDetail => wavelet_detail_tiles += 1,
            }
            encoded_entries.push((res.tx as u16, res.ty as u16, res.mode, res.comp, res.bytes));

            let entry = &mut self.tiles[res.idx];
            let was_unrefined = entry.stage == TileRefineStage::Unrefined;
            entry.stage = res.next_stage;
            entry.stage_sent_at = if res.next_stage == TileRefineStage::WaveletBaseSent {
                Some(now)
            } else {
                None
            };
            entry.last_hash = Some(res.tile_hash);
            if let Some(detail_cache) = res.new_cached_detail {
                if self.pending_wavelet_detail.len() < BTL_MAX_HOST_DETAIL_CACHE_TILES {
                    self.pending_wavelet_detail.insert(res.idx, detail_cache);
                }
            }
            if was_unrefined {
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
            wavelet_base_tiles,
            wavelet_detail_tiles,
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

    #[test]
    fn test_btl_wavelet_2stage_bit_exact_lossless_and_progressive_ratio() {
        // Test standard 64x64 photo/retouching tile, extreme 0/255 checkerboard, and odd dimensions!
        for &(tw, th) in &[(64usize, 64usize), (37, 51), (64, 17), (3, 5), (1, 1)] {
            let stride = tw * 4;
            let mut bgra = vec![0u8; stride * th];
            let mut rng: u32 = 0x1234_5678 ^ ((tw as u32) << 8) ^ (th as u32);
            for y in 0..th {
                for x in 0..tw {
                    rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let noise = ((rng >> 24) & 0x1F) as u8;
                    let (r, g, b) = if (x == 0 || y == 0) && tw >= 3 {
                        // Stress extreme 0/255 bounds for lifting arithmetic!
                        if ((x + y) & 1) == 0 {
                            (255, 0, 255)
                        } else {
                            (0, 255, 0)
                        }
                    } else {
                        (
                            (((x * 4) as u8).saturating_add(noise)),
                            (((y * 4) as u8).saturating_add(noise >> 1)),
                            ((((x + y) * 2) as u8).saturating_add((noise * 3) & 0x1F)),
                        )
                    };
                    let o = y * stride + x * 4;
                    bgra[o] = b;
                    bgra[o + 1] = g;
                    bgra[o + 2] = r;
                    bgra[o + 3] = 255;
                }
            }

            let expected = make_tile_rgba_expected(&bgra, stride, 0, 0, tw, th);
            let (bm, bc, bd) = encode_wavelet_base_tile(&bgra, stride, 0, 0, tw, th).unwrap();
            let (dm, dc, dd) = encode_wavelet_detail_tile(&bgra, stride, 0, 0, tw, th).unwrap();
            assert_eq!(bm, BtlTileCodecMode::WaveletBase);
            assert_eq!(dm, BtlTileCodecMode::WaveletDetail);

            if tw == 64 && th == 64 {
                assert!(
                    bd.len() * 100 < (bd.len() + dd.len()) * 40,
                    "Stage-1 LL base ({} B) should be <40% of total lossless ({} B)",
                    bd.len(),
                    bd.len() + dd.len()
                );
            }

            let build_batch = |mode: BtlTileCodecMode, comp: u8, data: &[u8]| {
                let mut p = Vec::with_capacity(14 + data.len());
                p.extend_from_slice(&BTL_BATCH_MAGIC);
                p.extend_from_slice(&1u16.to_le_bytes());
                p.extend_from_slice(&0u16.to_le_bytes());
                p.extend_from_slice(&0u16.to_le_bytes());
                p.push(mode as u8);
                p.push(comp);
                p.extend_from_slice(&(data.len() as u16).to_le_bytes());
                p.extend_from_slice(data);
                p
            };

            let fw = tw.max(2) as u16;
            let fh = th.max(2) as u16;
            if tw >= 2 && th >= 2 {
                let mut dec = BtlBatchDecoder::new();
                let b1 = dec
                    .decode_batch(7, fw, fh, 64, &build_batch(bm, bc, &bd))
                    .expect("Stage 1 decode");
                assert_eq!(b1.tiles.len(), 1);
                assert_eq!(b1.tiles[0].mode, BtlTileCodecMode::WaveletBase);
                assert_eq!(dec.cached_wavelet_base_count(), 1);

                let b2 = dec
                    .decode_batch(7, fw, fh, 64, &build_batch(dm, dc, &dd))
                    .expect("Stage 2 decode");
                assert_eq!(b2.tiles.len(), 1);
                assert_eq!(b2.tiles[0].mode, BtlTileCodecMode::WaveletDetail);
                assert_eq!(
                    b2.tiles[0].rgba, expected,
                    "Stage-2 wavelet reconstruction MUST be 100% bit-exact RGB8888 for {tw}x{th}"
                );
                // Cached LL must be immediately released after Stage 2 finishes!
                assert_eq!(dec.cached_wavelet_base_count(), 0);
            } else {
                // Directly verify 1x1 transform exactness
                let (py, pco, pcg) = extract_ycocgr_planes(&bgra, stride, 0, 0, tw, th);
                let sy = forward_2d_legall53(&py, tw, th);
                let sco = forward_2d_legall53(&pco, tw, th);
                let scg = forward_2d_legall53(&pcg, tw, th);
                let ry = inverse_2d_legall53(tw, th, &sy.ll, Some((&sy.hl, &sy.lh, &sy.hh)));
                let rco = inverse_2d_legall53(tw, th, &sco.ll, Some((&sco.hl, &sco.lh, &sco.hh)));
                let rcg = inverse_2d_legall53(tw, th, &scg.ll, Some((&scg.hl, &scg.lh, &scg.hh)));
                assert_eq!(reconstruct_rgba_from_ycocgr(&ry, &rco, &rcg), expected);
            }
        }
    }

    #[test]
    fn test_btl_foveated_focus_30ms_qoi_lz4_and_outer_wavelet_progression() {
        // 640x128 desktop = 10x2 tiles; fill with noisy photo pixels (>256 unique colors per tile).
        let w = 640u32;
        let h = 128u32;
        let stride = (w as usize) * 4;
        let mut bgra = vec![0u8; stride * (h as usize)];
        let mut rng: u32 = 0xCAFE_BABE;
        for y in 0..(h as usize) {
            for x in 0..(w as usize) {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let o = y * stride + x * 4;
                bgra[o] = ((x.wrapping_mul(3) ^ ((rng >> 20) as usize)) & 0xFF) as u8;
                bgra[o + 1] = ((y.wrapping_mul(5) ^ ((rng >> 12) as usize)) & 0xFF) as u8;
                bgra[o + 2] = (((x + y).wrapping_mul(7) ^ ((rng >> 24) as usize)) & 0xFF) as u8;
                bgra[o + 3] = 255;
            }
        }

        let mut tracker = BtlTileTracker::default(); // 30ms fovea, 120ms outer, wavelet on
        let t0 = Instant::now();
        assert!(tracker.on_frame_captured(w, h, &[], None, t0).is_none());

        let focus = BtlFocusState {
            center: Some((64, 64)), // Cursor near left edge -> fovea covers x in [0..264]
            active_drag: false,
        };

        // At 15ms: nothing ready yet.
        assert!(!tracker.has_ready_tiles_with_focus(t0 + Duration::from_millis(15), focus));

        // While dragging at 40ms: fovea fast-path suppressed (active_drag = true)!
        let dragging = BtlFocusState {
            center: Some((64, 64)),
            active_drag: true,
        };
        assert!(!tracker.has_ready_tiles_with_focus(t0 + Duration::from_millis(40), dragging));

        // At 35ms without drag: ONLY fovea tiles refine immediately via QoiLz4!
        let t_fovea = t0 + Duration::from_millis(35);
        assert!(tracker.has_ready_tiles_with_focus(t_fovea, focus));
        let b_fovea = tracker
            .encode_ready_batch_with_focus(&bgra, stride, t_fovea, focus, 64, 256 * 1024, false)
            .expect("fovea batch at 35ms");
        assert!(b_fovea.qoi_tiles > 0 && b_fovea.wavelet_base_tiles == 0);
        assert!(b_fovea.tile_count < 20, "outer tiles must NOT refine yet at 35ms");

        let mut dec = BtlBatchDecoder::new();
        let dec_fovea = dec
            .decode_batch(b_fovea.epoch, b_fovea.frame_w, b_fovea.frame_h, b_fovea.tile_dim, &b_fovea.payload)
            .expect("decode fovea");
        for t in &dec_fovea.tiles {
            assert_eq!(t.mode, BtlTileCodecMode::QoiLz4);
            let exp = make_tile_rgba_expected(&bgra, stride, usize::from(t.tx) * 64, usize::from(t.ty) * 64, 64, 64);
            assert_eq!(t.rgba, exp);
        }

        // At 130ms: outer photo tiles emit Stage-1 WaveletBase!
        let t_outer = t0 + Duration::from_millis(130);
        let b_outer1 = tracker
            .encode_ready_batch_with_focus(&bgra, stride, t_outer, focus, 64, 256 * 1024, false)
            .expect("outer stage-1 wavelet batch at 130ms");
        assert!(b_outer1.wavelet_base_tiles > 0, "outer noisy photo tiles should emit WaveletBase");
        let dec_outer1 = dec
            .decode_batch(b_outer1.epoch, b_outer1.frame_w, b_outer1.frame_h, b_outer1.tile_dim, &b_outer1.payload)
            .expect("decode outer stage 1");
        assert_eq!(dec.cached_wavelet_base_count(), b_outer1.wavelet_base_tiles);
        assert!(!dec_outer1.tiles.is_empty());

        // At 215ms (+85ms after Stage 1): Stage-2 WaveletDetail arrives -> 100% bit-exact lossless & cache freed!
        let t_detail = t_outer + Duration::from_millis(85);
        let b_outer2 = tracker
            .encode_ready_batch_with_focus(&bgra, stride, t_detail, focus, 64, 256 * 1024, false)
            .expect("outer stage-2 wavelet detail batch");
        assert_eq!(b_outer2.wavelet_detail_tiles, b_outer1.wavelet_base_tiles);
        let dec_outer2 = dec
            .decode_batch(b_outer2.epoch, b_outer2.frame_w, b_outer2.frame_h, b_outer2.tile_dim, &b_outer2.payload)
            .expect("decode outer stage 2");
        for t in &dec_outer2.tiles {
            assert_eq!(t.mode, BtlTileCodecMode::WaveletDetail);
            let exp = make_tile_rgba_expected(&bgra, stride, usize::from(t.tx) * 64, usize::from(t.ty) * 64, 64, 64);
            assert_eq!(t.rgba, exp, "outer tile ({},{}) must be 100% bit-exact after Stage 2", t.tx, t.ty);
        }
        assert_eq!(dec.cached_wavelet_base_count(), 0);
    }

    #[test]
    fn test_btl_parallel_64tile_wavelet_precached_and_direct_mode() {
        // 512x512 = 8x8 = 64 tiles: exercises multi-core parallel encode & decode paths across
        // mixed Solid, Palette (code), and high-entropy photo tiles.
        let w = 512u32;
        let h = 512u32;
        let stride = (w as usize) * 4;
        let mut bgra = vec![0u8; stride * (h as usize)];
        let mut rng: u32 = 0x51A7_900D;
        for ty in 0..8usize {
            for tx in 0..8usize {
                for dy in 0..64usize {
                    for dx in 0..64usize {
                        let x = tx * 64 + dx;
                        let y = ty * 64 + dy;
                        let o = y * stride + x * 4;
                        match (tx + ty) % 3 {
                            0 => {
                                // Solid background tile
                                bgra[o] = 0x1E;
                                bgra[o + 1] = 0x1E;
                                bgra[o + 2] = 0x1E;
                                bgra[o + 3] = 255;
                            }
                            1 => {
                                // 4-color code/UI tile
                                let c = ((dx / 8) + (dy / 8)) & 3;
                                bgra[o] = (c * 60 + 30) as u8;
                                bgra[o + 1] = (c * 45 + 50) as u8;
                                bgra[o + 2] = (c * 50 + 20) as u8;
                                bgra[o + 3] = 255;
                            }
                            _ => {
                                // Realistic photo/retouching tile (>256 unique colors with 5-bit grain)
                                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                                let grain = ((rng >> 24) & 0x1F) as u8;
                                bgra[o] = ((dx * 4) as u8).saturating_add(grain);
                                bgra[o + 1] = ((dy * 4) as u8).saturating_add(grain >> 1);
                                bgra[o + 2] =
                                    (((dx + dy) * 2) as u8).saturating_add((grain * 3) & 0x1F);
                                bgra[o + 3] = 255;
                            }
                        }
                    }
                }
            }
        }

        // 1. Progressive 2-stage Wavelet mode with pre-cached Stage-2 detail + parallel decode.
        let mut tracker = BtlTileTracker::default();
        let t0 = Instant::now();
        assert!(tracker.on_frame_captured(w, h, &[], None, t0).is_none());
        let focus = BtlFocusState::default();
        let t1 = t0 + BTL_SETTLE_DELAY + Duration::from_millis(5);
        let b1 = tracker
            .encode_ready_batch_with_focus(&bgra, stride, t1, focus, 64, 256 * 1024, false)
            .expect("stage 1 64-tile parallel batch");
        assert_eq!(b1.tile_count, 64);
        assert!(b1.solid_tiles > 0 && b1.palette_tiles > 0 && b1.wavelet_base_tiles > 0);
        assert_eq!(tracker.pending_wavelet_detail.len(), b1.wavelet_base_tiles);

        let mut dec = BtlBatchDecoder::new();
        let dec1 = dec
            .decode_batch(b1.epoch, b1.frame_w, b1.frame_h, b1.tile_dim, &b1.payload)
            .expect("parallel decode stage 1");
        assert_eq!(dec1.tiles.len(), 64);

        // Mutate one WaveletBase tile in-place before Stage 2 to verify hash-guarded fallback!
        let mut_tx = dec1
            .tiles
            .iter()
            .find(|t| t.mode == BtlTileCodecMode::WaveletBase)
            .map(|t| (usize::from(t.tx), usize::from(t.ty)))
            .expect("at least one wavelet base tile");
        let mut_off = (mut_tx.1 * 64 + 7) * stride + (mut_tx.0 * 64 + 9) * 4;
        bgra[mut_off] ^= 0x55;
        bgra[mut_off + 1] ^= 0xAA;

        let t2 = t1 + BTL_WAVELET_DETAIL_DELAY + Duration::from_millis(2);
        let b2 = tracker
            .encode_ready_batch_with_focus(&bgra, stride, t2, focus, 64, 256 * 1024, false)
            .expect("stage 2 pre-cached detail batch");
        assert_eq!(b2.tile_count, b1.wavelet_base_tiles);
        assert!(b2.wavelet_detail_tiles >= b1.wavelet_base_tiles - 1);
        assert!(tracker.pending_wavelet_detail.is_empty());

        let dec2 = dec
            .decode_batch(b2.epoch, b2.frame_w, b2.frame_h, b2.tile_dim, &b2.payload)
            .expect("parallel decode stage 2");
        for t in &dec2.tiles {
            let exp = make_tile_rgba_expected(
                &bgra,
                stride,
                usize::from(t.tx) * 64,
                usize::from(t.ty) * 64,
                64,
                64,
            );
            assert_eq!(
                t.rgba, exp,
                "tile ({},{}) must be 100% bit-exact after Stage 2 (mode={:?})",
                t.tx, t.ty, t.mode
            );
        }
        assert_eq!(dec.cached_wavelet_base_count(), 0);

        // 2. Direct single-pass fast-link mode (`set_progressive_wavelet(false)` + `prefer_lz4`).
        // Drains across batches when 64 high-entropy QoiLz4 tiles exceed the 256 KiB per-batch cap.
        let mut fast_tracker = BtlTileTracker::default();
        fast_tracker.set_progressive_wavelet(false);
        assert!(fast_tracker.on_frame_captured(w, h, &[], None, t0).is_none());
        let mut fast_dec = BtlBatchDecoder::new();
        let mut fast_total_tiles = 0usize;
        let mut fast_qoi_tiles = 0usize;
        let mut fast_batches = 0usize;
        while let Some(b_fast) =
            fast_tracker.encode_ready_batch_with_focus(&bgra, stride, t1, focus, 64, 256 * 1024, true)
        {
            fast_batches += 1;
            assert_eq!(b_fast.wavelet_base_tiles, 0);
            fast_qoi_tiles += b_fast.qoi_tiles;
            let dec_fast = fast_dec
                .decode_batch(
                    b_fast.epoch,
                    b_fast.frame_w,
                    b_fast.frame_h,
                    b_fast.tile_dim,
                    &b_fast.payload,
                )
                .expect("decode fast batch");
            assert_eq!(dec_fast.tiles.len(), b_fast.tile_count);
            for t in &dec_fast.tiles {
                let exp = make_tile_rgba_expected(
                    &bgra,
                    stride,
                    usize::from(t.tx) * 64,
                    usize::from(t.ty) * 64,
                    64,
                    64,
                );
                assert_eq!(t.rgba, exp);
            }
            fast_total_tiles += dec_fast.tiles.len();
            assert!(fast_batches <= 4, "64 tiles should drain in <= 4 batches");
        }
        assert_eq!(fast_total_tiles, 64);
        assert!(fast_qoi_tiles > 0);
        assert!(!fast_tracker.has_ready_tiles_with_focus(t1, focus));
    }
}
