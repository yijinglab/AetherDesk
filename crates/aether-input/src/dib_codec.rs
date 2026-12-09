//! Pure-Rust Win32 DIB (`CF_DIB` / `CF_DIBV5` / `.bmp`), `CF_HDROP` (`DROPFILES`), and
//! `EnumClipboardFormats` priority codecs.
//!
//! Keeping binary layout parsing and serialization in pure Rust makes every edge case
//! (40-byte `BITMAPINFOHEADER`, 108-byte `BITMAPV4HEADER`, 124-byte `BITMAPV5HEADER`, Windows GDI
//! synthesized `BI_BITFIELDS` with trailing mask `DWORD`s, top-down negative height, 1/4/8/16/24/32-bpp,
//! GDI `0x00RRGGBB` XRGB zero-alpha screenshots, and extended `\\?\` path stripping in `DROPFILES`)
//! deterministically unit-testable across all platforms.

use aether_proto::MAX_CLIPBOARD_IMAGE_PIXELS;
use std::path::{Path, PathBuf};

const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;
const BI_PNG: u32 = 4;
const LCS_SRGB: u32 = 0x7352_4742; // 'sRGB'
const LCS_GM_IMAGES: u32 = 4;

/// Selected clipboard payload kind when multiple formats coexist on the OS clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardFormatChoice {
    Files,
    Text,
    Image,
}

/// Resolves which payload kind to synchronize from an ordered list of clipboard formats
/// (in `EnumClipboardFormats(0)` native priority order, where the source application's primary
/// format comes first and OS-synthesized fallback formats come last).
///
/// Rules:
/// 1. `has_valid_files` (`CF_HDROP` with existing local files/folders) always wins first so
///    file copies in Explorer / Desktop / IM apps preserve file paste (`Ctrl+V`).
/// 2. If ONLY text or ONLY image is present, pick whichever is present.
/// 3. When BOTH text (`CF_UNICODETEXT`) AND image (`PNG` / `CF_DIBV5` / `CF_DIB` / `CF_BITMAP`)
///    coexist:
///    - Spreadsheet & word-processor copies (Excel / WPS / Word) advertise rich document/table
///      formats (`Biff12`, `Biff8`, `XML Spreadsheet`, `CSV`, `Rich Text Format`) alongside a
///      bitmap preview of the cells -> choose `Text` so pasted cells stay editable text.
///    - Otherwise honor whichever primary format (`Image` vs `Text`) appeared FIRST in
///      `EnumClipboardFormats(0)`: browsers ("Copy Image"), screenshot tools (`Win+Shift+S`,
///      Snipaste), and IM image copies register `PNG`/`CF_DIB` before any fallback URL/alt-text
///      and therefore synchronize as lossless `Image`!
pub fn select_clipboard_kind(
    has_valid_files: bool,
    has_non_empty_text: bool,
    has_image: bool,
    has_office_tabular_or_rtf: bool,
    first_image_rank: Option<usize>,
    first_text_rank: Option<usize>,
) -> Option<ClipboardFormatChoice> {
    if has_valid_files {
        return Some(ClipboardFormatChoice::Files);
    }
    match (has_non_empty_text, has_image) {
        (false, false) => None,
        (true, false) => Some(ClipboardFormatChoice::Text),
        (false, true) => Some(ClipboardFormatChoice::Image),
        (true, true) => {
            if has_office_tabular_or_rtf {
                return Some(ClipboardFormatChoice::Text);
            }
            match (first_image_rank, first_text_rank) {
                (Some(img_r), Some(txt_r)) if img_r < txt_r => Some(ClipboardFormatChoice::Image),
                (Some(_), None) => Some(ClipboardFormatChoice::Image),
                _ => Some(ClipboardFormatChoice::Text),
            }
        }
    }
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(buf.get(off..off + 2)?.try_into().ok()?))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

#[inline]
fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

#[inline]
fn extract_masked_channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let shifted_mask = mask >> shift;
    let val = (pixel & mask) >> shift;
    if shifted_mask == 0xFF {
        val as u8
    } else if shifted_mask > 0 {
        ((u64::from(val) * 255 + u64::from(shifted_mask / 2)) / u64::from(shifted_mask))
            .min(255) as u8
    } else {
        0
    }
}

/// Parses a Win32 `CF_DIB` or `CF_DIBV5` memory block (without the 14-byte `BITMAPFILEHEADER`)
/// into tight top-down `RGBA8` (`width * height * 4` bytes).
pub fn parse_dib_to_rgba(dib: &[u8]) -> anyhow::Result<(u32, u32, Vec<u8>)> {
    if dib.len() < 40 {
        anyhow::bail!("DIB buffer too short ({} bytes)", dib.len());
    }
    let header_size = read_u32_le(dib, 0).unwrap_or(0) as usize;
    if header_size < 40 || header_size > dib.len() {
        anyhow::bail!(
            "invalid DIB biSize ({header_size}) for buffer of {} bytes",
            dib.len()
        );
    }

    let width_i = read_i32_le(dib, 4).unwrap_or(0);
    let height_i = read_i32_le(dib, 8).unwrap_or(0);
    if width_i <= 0 || height_i == 0 || height_i == i32::MIN {
        anyhow::bail!("invalid DIB dimensions ({width_i}x{height_i})");
    }
    let width = width_i as u32;
    let top_down = height_i < 0;
    let height = height_i.unsigned_abs();
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_CLIPBOARD_IMAGE_PIXELS {
        anyhow::bail!("DIB dimensions ({width}x{height}) exceed 64MP limit");
    }

    let bit_count = read_u16_le(dib, 14).unwrap_or(0);
    let compression = read_u32_le(dib, 16).unwrap_or(0);
    let clr_used = read_u32_le(dib, 32).unwrap_or(0) as usize;

    // Embedded PNG inside DIB (`biCompression == BI_PNG`)
    if compression == BI_PNG {
        return crate::clipboard::decode_png_to_rgba(&dib[header_size..]);
    }
    if compression != BI_RGB && compression != BI_BITFIELDS {
        anyhow::bail!("unsupported DIB biCompression={compression}");
    }
    if !matches!(bit_count, 1 | 4 | 8 | 16 | 24 | 32) {
        anyhow::bail!("unsupported DIB biBitCount={bit_count}");
    }

    let row_bits = (width as usize)
        .checked_mul(bit_count as usize)
        .ok_or_else(|| anyhow::anyhow!("DIB row stride overflow"))?;
    let stride = ((row_bits + 31) / 32) * 4;
    let pixel_bytes_needed = stride
        .checked_mul(height as usize)
        .ok_or_else(|| anyhow::anyhow!("DIB image byte size overflow"))?;

    // Color masks & palette offset calculation:
    // - `BITMAPINFOHEADER` (40 bytes) + `BI_BITFIELDS` places 3 (or 4) DWORD masks at offset 40.
    // - `BITMAPV2..V5HEADER` (>= 52 bytes) embeds `RedMask`, `GreenMask`, `BlueMask` (and `AlphaMask`
    //   at >= 56 bytes) inside the header itself. However, Windows GDI's `CF_DIB -> CF_DIBV5`
    //   synthesizer sometimes ALSO appends 3 redundant DWORD masks (12 bytes) after the 124-byte
    //   `BITMAPV5HEADER`! Detect that exact layout by remaining buffer size so pixel rows never shift.
    let (mut r_mask, mut g_mask, mut b_mask, mut a_mask) = if bit_count == 16 {
        (0x7C00u32, 0x03E0u32, 0x001Fu32, 0u32)
    } else {
        (0x00FF_0000u32, 0x0000_FF00u32, 0x0000_00FFu32, 0xFF00_0000u32)
    };

    let mut pixel_offset = header_size;
    if compression == BI_BITFIELDS && matches!(bit_count, 16 | 32) {
        if header_size >= 52 {
            r_mask = read_u32_le(dib, 40).unwrap_or(r_mask);
            g_mask = read_u32_le(dib, 44).unwrap_or(g_mask);
            b_mask = read_u32_le(dib, 48).unwrap_or(b_mask);
            a_mask = if header_size >= 56 {
                read_u32_le(dib, 52).unwrap_or(0)
            } else {
                0
            };
            // Windows GDI `CF_DIBV5` synthesizer quirk: 12-byte trailing mask table after V4/V5 header.
            let rem_after_hdr = dib.len().saturating_sub(header_size);
            if rem_after_hdr >= pixel_bytes_needed + 12 && rem_after_hdr < pixel_bytes_needed + 20 {
                let tr = read_u32_le(dib, header_size).unwrap_or(0);
                let tg = read_u32_le(dib, header_size + 4).unwrap_or(0);
                let tb = read_u32_le(dib, header_size + 8).unwrap_or(0);
                if (tr == r_mask && tg == g_mask && tb == b_mask)
                    || (r_mask == 0 && g_mask == 0 && b_mask == 0 && (tr | tg | tb) != 0)
                {
                    if r_mask == 0 && g_mask == 0 && b_mask == 0 {
                        r_mask = tr;
                        g_mask = tg;
                        b_mask = tb;
                    }
                    pixel_offset += 12;
                }
            }
        } else if dib.len() >= header_size + 12 {
            r_mask = read_u32_le(dib, header_size).unwrap_or(r_mask);
            g_mask = read_u32_le(dib, header_size + 4).unwrap_or(g_mask);
            b_mask = read_u32_le(dib, header_size + 8).unwrap_or(b_mask);
            a_mask = 0;
            pixel_offset += 12;
            if dib.len() >= pixel_offset + 4 + pixel_bytes_needed
                && dib.len() < pixel_offset + 8 + pixel_bytes_needed
            {
                let maybe_a = read_u32_le(dib, pixel_offset).unwrap_or(0);
                if maybe_a == 0xFF00_0000 || maybe_a == 0 {
                    a_mask = maybe_a;
                    pixel_offset += 4;
                }
            }
        }
        if r_mask == 0 && g_mask == 0 && b_mask == 0 {
            if bit_count == 16 {
                (r_mask, g_mask, b_mask) = (0xF800, 0x07E0, 0x001F);
            } else {
                (r_mask, g_mask, b_mask) = (0x00FF_0000, 0x0000_FF00, 0x0000_00FF);
            }
        }
    } else if bit_count <= 8 {
        let palette_entries = if clr_used > 0 {
            clr_used.min(1usize << bit_count)
        } else {
            1usize << bit_count
        };
        pixel_offset = pixel_offset.saturating_add(palette_entries * 4);
    }

    // Account for embedded ICC color profile placed between header and pixels in `BITMAPV5HEADER`
    // (uncommon; usually `bV5ProfileData` sits AFTER the pixel array).
    if header_size >= 124 {
        let prof_off = read_u32_le(dib, 112).unwrap_or(0) as usize;
        let prof_sz = read_u32_le(dib, 116).unwrap_or(0) as usize;
        if prof_off == header_size
            && prof_sz > 0
            && dib.len() >= header_size + prof_sz + pixel_bytes_needed
        {
            pixel_offset = header_size + prof_sz;
        }
    }

    if dib.len() < pixel_offset + pixel_bytes_needed {
        anyhow::bail!(
            "truncated DIB pixel data: need {} bytes at offset {}, got {}",
            pixel_bytes_needed,
            pixel_offset,
            dib.len()
        );
    }

    let palette_slice = if bit_count <= 8 {
        &dib[header_size..pixel_offset]
    } else {
        &[][..]
    };
    let pixel_data = &dib[pixel_offset..pixel_offset + pixel_bytes_needed];

    let w = width as usize;
    let h = height as usize;
    let mut out = vec![0u8; w * h * 4];
    let mut any_nonzero_alpha = false;

    for dst_y in 0..h {
        let src_y = if top_down { dst_y } else { h - 1 - dst_y };
        let row = &pixel_data[src_y * stride..(src_y + 1) * stride];
        let dst_row = &mut out[dst_y * w * 4..(dst_y + 1) * w * 4];

        match bit_count {
            32 => {
                if compression == BI_RGB {
                    for x in 0..w {
                        let b = row[x * 4];
                        let g = row[x * 4 + 1];
                        let r = row[x * 4 + 2];
                        let a = row[x * 4 + 3];
                        any_nonzero_alpha |= a != 0;
                        dst_row[x * 4] = r;
                        dst_row[x * 4 + 1] = g;
                        dst_row[x * 4 + 2] = b;
                        dst_row[x * 4 + 3] = a;
                    }
                } else {
                    for x in 0..w {
                        let px = u32::from_le_bytes([
                            row[x * 4],
                            row[x * 4 + 1],
                            row[x * 4 + 2],
                            row[x * 4 + 3],
                        ]);
                        let r = extract_masked_channel(px, r_mask);
                        let g = extract_masked_channel(px, g_mask);
                        let b = extract_masked_channel(px, b_mask);
                        let a = if a_mask != 0 {
                            let av = extract_masked_channel(px, a_mask);
                            any_nonzero_alpha |= av != 0;
                            av
                        } else {
                            255
                        };
                        dst_row[x * 4] = r;
                        dst_row[x * 4 + 1] = g;
                        dst_row[x * 4 + 2] = b;
                        dst_row[x * 4 + 3] = a;
                    }
                }
            }
            24 => {
                for x in 0..w {
                    dst_row[x * 4] = row[x * 3 + 2];
                    dst_row[x * 4 + 1] = row[x * 3 + 1];
                    dst_row[x * 4 + 2] = row[x * 3];
                    dst_row[x * 4 + 3] = 255;
                }
                any_nonzero_alpha = true;
            }
            16 => {
                for x in 0..w {
                    let px = u32::from(u16::from_le_bytes([row[x * 2], row[x * 2 + 1]]));
                    dst_row[x * 4] = extract_masked_channel(px, r_mask);
                    dst_row[x * 4 + 1] = extract_masked_channel(px, g_mask);
                    dst_row[x * 4 + 2] = extract_masked_channel(px, b_mask);
                    dst_row[x * 4 + 3] = 255;
                }
                any_nonzero_alpha = true;
            }
            8 | 4 | 1 => {
                for x in 0..w {
                    let idx = match bit_count {
                        8 => row[x] as usize,
                        4 => {
                            let byte = row[x / 2];
                            if x % 2 == 0 {
                                (byte >> 4) as usize
                            } else {
                                (byte & 0x0F) as usize
                            }
                        }
                        _ => {
                            let byte = row[x / 8];
                            ((byte >> (7 - (x % 8))) & 1) as usize
                        }
                    };
                    let pal_off = idx * 4;
                    let (b, g, r) = if pal_off + 3 <= palette_slice.len() {
                        (
                            palette_slice[pal_off],
                            palette_slice[pal_off + 1],
                            palette_slice[pal_off + 2],
                        )
                    } else {
                        (0, 0, 0)
                    };
                    dst_row[x * 4] = r;
                    dst_row[x * 4 + 1] = g;
                    dst_row[x * 4 + 2] = b;
                    dst_row[x * 4 + 3] = 255;
                }
                any_nonzero_alpha = true;
            }
            _ => unreachable!(),
        }
    }

    // Classic Win32 GDI `BitBlt` / `PrintScreen` / Snipping tools emit 32-bpp `0x00RRGGBB` (`XRGB`)
    // where every alpha byte is `0`. Normalize all-zero alpha to opaque `255` so PNG encoding
    // never turns screenshots completely transparent!
    if bit_count == 32 && !any_nonzero_alpha {
        for a in out.iter_mut().skip(3).step_by(4) {
            *a = 255;
        }
    }

    Ok((width, height, out))
}

/// Parses a `.bmp` file buffer (14-byte `BITMAPFILEHEADER` + DIB) into top-down `RGBA8`.
pub fn parse_bmp_file_to_rgba(bmp: &[u8]) -> anyhow::Result<(u32, u32, Vec<u8>)> {
    if bmp.len() < 54 || &bmp[0..2] != b"BM" {
        anyhow::bail!("not a valid BMP file");
    }
    let pixel_off = read_u32_le(bmp, 10).unwrap_or(0) as usize;
    let dib = &bmp[14..];
    // If `bfOffBits` points further ahead than the standard DIB header + palette, pass `dib` directly
    // (standard `bfOffBits == 14 + header_size + palette_bytes`).
    let _ = pixel_off;
    parse_dib_to_rgba(dib)
}

/// Builds a universal 40-byte `BITMAPINFOHEADER` (`CF_DIB`, `BI_RGB`, bottom-up 32-bpp BGRA)
/// readable by every Win32, GDI, Office, Paint, WeChat, QQ, and DingTalk target application.
pub fn build_cf_dib(width: u32, height: u32, rgba: &[u8]) -> anyhow::Result<Vec<u8>> {
    if width == 0 || height == 0 {
        anyhow::bail!("empty image dimensions");
    }
    let w = width as usize;
    let h = height as usize;
    let img_bytes = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| anyhow::anyhow!("CF_DIB byte size overflow"))?;
    if rgba.len() != img_bytes {
        anyhow::bail!("CF_DIB RGBA length mismatch");
    }

    let mut out = Vec::with_capacity(40 + img_bytes);
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(width as i32).to_le_bytes()); // biWidth
    out.extend_from_slice(&(height as i32).to_le_bytes()); // biHeight (positive = bottom-up; Word/WPS require positive!)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&BI_RGB.to_le_bytes()); // biCompression = BI_RGB
    out.extend_from_slice(&(img_bytes as u32).to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    out.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    for row_from_bottom in 0..h {
        let src_y = h - 1 - row_from_bottom;
        let src_row = &rgba[src_y * w * 4..(src_y + 1) * w * 4];
        for px in src_row.chunks_exact(4) {
            out.extend_from_slice(&[px[2], px[1], px[0], px[3]]); // BGRA
        }
    }
    Ok(out)
}

/// Builds a 124-byte `BITMAPV5HEADER` (`CF_DIBV5`, `BI_BITFIELDS`, `LCS_sRGB`, bottom-up 32-bpp BGRA)
/// preserving full alpha channel transparency for modern Chromium, Electron, WPF, and Office apps.
pub fn build_cf_dibv5(width: u32, height: u32, rgba: &[u8]) -> anyhow::Result<Vec<u8>> {
    if width == 0 || height == 0 {
        anyhow::bail!("empty image dimensions");
    }
    let w = width as usize;
    let h = height as usize;
    let img_bytes = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| anyhow::anyhow!("CF_DIBV5 byte size overflow"))?;
    if rgba.len() != img_bytes {
        anyhow::bail!("CF_DIBV5 RGBA length mismatch");
    }

    let mut out = Vec::with_capacity(124 + img_bytes);
    out.extend_from_slice(&124u32.to_le_bytes()); // bV5Size
    out.extend_from_slice(&(width as i32).to_le_bytes()); // bV5Width
    out.extend_from_slice(&(height as i32).to_le_bytes()); // bV5Height (bottom-up)
    out.extend_from_slice(&1u16.to_le_bytes()); // bV5Planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bV5BitCount
    out.extend_from_slice(&BI_BITFIELDS.to_le_bytes()); // bV5Compression
    out.extend_from_slice(&(img_bytes as u32).to_le_bytes()); // bV5SizeImage
    out.extend_from_slice(&0i32.to_le_bytes()); // bV5XPelsPerMeter
    out.extend_from_slice(&0i32.to_le_bytes()); // bV5YPelsPerMeter
    out.extend_from_slice(&0u32.to_le_bytes()); // bV5ClrUsed
    out.extend_from_slice(&0u32.to_le_bytes()); // bV5ClrImportant
    out.extend_from_slice(&0x00FF_0000u32.to_le_bytes()); // bV5RedMask
    out.extend_from_slice(&0x0000_FF00u32.to_le_bytes()); // bV5GreenMask
    out.extend_from_slice(&0x0000_00FFu32.to_le_bytes()); // bV5BlueMask
    out.extend_from_slice(&0xFF00_0000u32.to_le_bytes()); // bV5AlphaMask
    out.extend_from_slice(&LCS_SRGB.to_le_bytes()); // bV5CSType
    out.extend_from_slice(&[0u8; 36]); // bV5Endpoints (CIEXYZTRIPLE)
    out.extend_from_slice(&0u32.to_le_bytes()); // bV5GammaRed
    out.extend_from_slice(&0u32.to_le_bytes()); // bV5GammaGreen
    out.extend_from_slice(&0u32.to_le_bytes()); // bV5GammaBlue
    out.extend_from_slice(&LCS_GM_IMAGES.to_le_bytes()); // bV5Intent
    out.extend_from_slice(&0u32.to_le_bytes()); // bV5ProfileData
    out.extend_from_slice(&0u32.to_le_bytes()); // bV5ProfileSize
    out.extend_from_slice(&0u32.to_le_bytes()); // bV5Reserved
    debug_assert_eq!(out.len(), 124);

    for row_from_bottom in 0..h {
        let src_y = h - 1 - row_from_bottom;
        let src_row = &rgba[src_y * w * 4..(src_y + 1) * w * 4];
        for px in src_row.chunks_exact(4) {
            out.extend_from_slice(&[px[2], px[1], px[0], px[3]]); // BGRA
        }
    }
    Ok(out)
}

/// Normalizes a Windows path string for `CF_HDROP` (`DROPFILES`), stripping extended-length
/// verbatim prefixes (`\\?\UNC\server\share` -> `\\server\share`, `\\?\C:\...` -> `C:\...`)
/// because Windows Shell extensions, WeChat, QQ, and archive utilities expect standard DOS paths.
pub fn normalize_win32_drop_path_str(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc_tail) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc_tail}")
    } else if let Some(dos_tail) = raw.strip_prefix(r"\\?\") {
        dos_tail.to_string()
    } else {
        raw.into_owned()
    }
}

/// Builds the complete `CF_HDROP` (`DROPFILES` + double-NUL-terminated UTF-16LE file list) byte block.
pub fn build_cf_hdrop_payload(paths: &[PathBuf]) -> anyhow::Result<Vec<u8>> {
    let mut wide_list: Vec<u16> = Vec::new();
    let mut count = 0usize;
    for p in paths {
        let clean = normalize_win32_drop_path_str(p);
        if clean.is_empty() {
            continue;
        }
        wide_list.extend(clean.encode_utf16());
        wide_list.push(0);
        count += 1;
    }
    if count == 0 {
        anyhow::bail!("empty CF_HDROP path list");
    }
    wide_list.push(0); // Final double-NUL terminator

    // Win32 `DROPFILES` struct (20 bytes):
    //   DWORD pFiles = 20;
    //   POINT pt = { 0, 0 };
    //   BOOL  fNC = 0;
    //   BOOL  fWide = 1;
    let mut out = Vec::with_capacity(20 + wide_list.len() * 2);
    out.extend_from_slice(&20u32.to_le_bytes()); // pFiles
    out.extend_from_slice(&0i32.to_le_bytes()); // pt.x
    out.extend_from_slice(&0i32.to_le_bytes()); // pt.y
    out.extend_from_slice(&0i32.to_le_bytes()); // fNC
    out.extend_from_slice(&1i32.to_le_bytes()); // fWide = TRUE (UTF-16LE)
    for unit in wide_list {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cf_dib_and_dibv5_roundtrip_and_gdi_zero_alpha_fix() {
        let (w, h) = (7u32, 5u32);
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                rgba.extend_from_slice(&[
                    (x * 30 + 10) as u8,
                    (y * 40 + 20) as u8,
                    ((x + y) * 15) as u8,
                    255,
                ]);
            }
        }

        // 1. Standard 40-byte CF_DIB roundtrip
        let dib40 = build_cf_dib(w, h, &rgba).unwrap();
        let (dw, dh, parsed40) = parse_dib_to_rgba(&dib40).unwrap();
        assert_eq!((dw, dh), (w, h));
        assert_eq!(parsed40, rgba);

        // 2. 124-byte CF_DIBV5 with translucent alpha roundtrip
        let mut rgba_alpha = rgba.clone();
        rgba_alpha[3] = 128;
        rgba_alpha[7] = 0;
        let dibv5 = build_cf_dibv5(w, h, &rgba_alpha).unwrap();
        let (vw, vh, parsed_v5) = parse_dib_to_rgba(&dibv5).unwrap();
        assert_eq!((vw, vh), (w, h));
        assert_eq!(parsed_v5, rgba_alpha);

        // 3. Windows GDI synthesized CF_DIBV5 quirk: 12 extra mask bytes after 124-byte header
        let mut gdi_synth_v5 = Vec::new();
        gdi_synth_v5.extend_from_slice(&dibv5[..124]);
        gdi_synth_v5.extend_from_slice(&0x00FF_0000u32.to_le_bytes());
        gdi_synth_v5.extend_from_slice(&0x0000_FF00u32.to_le_bytes());
        gdi_synth_v5.extend_from_slice(&0x0000_00FFu32.to_le_bytes());
        gdi_synth_v5.extend_from_slice(&dibv5[124..]);
        let (_, _, parsed_synth) = parse_dib_to_rgba(&gdi_synth_v5).unwrap();
        assert_eq!(parsed_synth, rgba_alpha);

        // 4. Classic GDI 32-bpp BI_RGB `0x00RRGGBB` (all alpha == 0) must normalize to opaque 255
        let mut xrgb_src = rgba.clone();
        for a in xrgb_src.iter_mut().skip(3).step_by(4) {
            *a = 0;
        }
        let gdi_xrgb_dib = build_cf_dib(w, h, &xrgb_src).unwrap();
        let (_, _, normalized) = parse_dib_to_rgba(&gdi_xrgb_dib).unwrap();
        assert_eq!(normalized, rgba);
    }

    #[test]
    fn test_24bpp_padded_stride_and_top_down_dib() {
        // 3x2 24-bpp top-down (`biHeight = -2`): row bytes = 9 -> padded stride = 12 bytes
        let mut dib = Vec::new();
        dib.extend_from_slice(&40u32.to_le_bytes());
        dib.extend_from_slice(&3i32.to_le_bytes());
        dib.extend_from_slice(&(-2i32).to_le_bytes()); // top-down
        dib.extend_from_slice(&1u16.to_le_bytes());
        dib.extend_from_slice(&24u16.to_le_bytes());
        dib.extend_from_slice(&BI_RGB.to_le_bytes());
        dib.extend_from_slice(&24u32.to_le_bytes());
        dib.extend_from_slice(&[0u8; 16]);
        // Row 0 (BGR x 3 + 3 pad bytes)
        dib.extend_from_slice(&[30, 20, 10, 60, 50, 40, 90, 80, 70, 0xAA, 0xBB, 0xCC]);
        // Row 1
        dib.extend_from_slice(&[3, 2, 1, 6, 5, 4, 9, 8, 7, 0xDD, 0xEE, 0xFF]);

        let (w, h, rgba) = parse_dib_to_rgba(&dib).unwrap();
        assert_eq!((w, h), (3, 2));
        assert_eq!(
            rgba,
            vec![
                10, 20, 30, 255, 40, 50, 60, 255, 70, 80, 90, 255,
                1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255,
            ]
        );
    }

    #[test]
    fn test_cf_hdrop_payload_strips_verbatim_prefix_and_double_null_terminates() {
        let paths = vec![
            PathBuf::from(r"\\?\C:\Users\Public\AetherDesk\ClipboardCache\batch_1\报告.pdf"),
            PathBuf::from(r"\\?\UNC\nas\share\photo.png"),
        ];
        let payload = build_cf_hdrop_payload(&paths).unwrap();
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 20);
        assert_eq!(i32::from_le_bytes(payload[16..20].try_into().unwrap()), 1); // fWide = TRUE
        let wide: Vec<u16> = payload[20..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(wide.last(), Some(&0));
        assert_eq!(wide.get(wide.len() - 2), Some(&0));
        let decoded = String::from_utf16(&wide).unwrap();
        assert_eq!(
            decoded,
            "C:\\Users\\Public\\AetherDesk\\ClipboardCache\\batch_1\\报告.pdf\0\\\\nas\\share\\photo.png\0\0"
        );
    }

    #[test]
    fn test_format_priority_disambiguates_browser_copy_image_from_excel_cells() {
        // Browser "Copy Image" / WeChat image copy with trailing URL/caption text: Image rank 0 < Text rank 2
        assert_eq!(
            select_clipboard_kind(false, true, true, false, Some(0), Some(2)),
            Some(ClipboardFormatChoice::Image)
        );
        // Excel / WPS copied cells with Biff12/XML Spreadsheet + bitmap preview -> Text
        assert_eq!(
            select_clipboard_kind(false, true, true, true, Some(0), Some(2)),
            Some(ClipboardFormatChoice::Text)
        );
        // Explorer copied files -> Files always #1
        assert_eq!(
            select_clipboard_kind(true, true, true, true, Some(0), Some(1)),
            Some(ClipboardFormatChoice::Files)
        );
    }
}
