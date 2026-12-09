//! Pure-Rust cursor bitmap hashing, screen-inverting XOR pixel outlining, and Win32
//! `GetIconInfo` (`hbmColor` + `hbmMask`) RGBA conversion.

/// Computes a collision-free BLAKE3 fingerprint over cursor geometry, hotspot, and RGBA8 pixels.
pub fn compute_cursor_shape_hash(
    width: u16,
    height: u16,
    hotspot_x: u16,
    hotspot_y: u16,
    rgba: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&width.to_le_bytes());
    hasher.update(&height.to_le_bytes());
    hasher.update(&hotspot_x.to_le_bytes());
    hasher.update(&hotspot_y.to_le_bytes());
    hasher.update(rgba);
    *hasher.finalize().as_bytes()
}

/// A local hardware cursor cannot invert the screen, so screen-inverting cursor pixels (the text
/// I-beam `IDC_IBEAM`, for example) are drawn black with a 1 px white outline, staying crisp on
/// both light and dark UI backgrounds.
pub fn draw_inverting_pixels(rgba: &mut [u8], invert: &[bool], w: usize, h: usize) {
    for y in 0..h {
        for x in 0..w {
            if !invert[y * w + x] {
                continue;
            }
            let d = (y * w + x) * 4;
            rgba[d..d + 4].copy_from_slice(&[0, 0, 0, 255]);
            for ny in y.saturating_sub(1)..=(y + 1).min(h - 1) {
                for nx in x.saturating_sub(1)..=(x + 1).min(w - 1) {
                    let n = ny * w + nx;
                    if !invert[n] && rgba[n * 4 + 3] == 0 {
                        rgba[n * 4..n * 4 + 4].copy_from_slice(&[255, 255, 255, 255]);
                    }
                }
            }
        }
    }
}

/// Converts top-down 32-bpp BGRA planes read via `GetDIBits` from Win32 `GetIconInfo`
/// (`hbmMask` and optional `hbmColor`) into tight `RGBA8` (`real_w x real_h x 4` bytes).
pub fn decode_win32_icon_planes_to_rgba(
    mask_w: usize,
    mask_h: usize,
    mask_bgra: &[u8],
    color_plane: Option<(usize, usize, &[u8])>,
) -> Option<(usize, usize, Vec<u8>)> {
    if let Some((cw, ch, color_bgra)) = color_plane {
        if cw == 0 || ch == 0 || color_bgra.len() < cw.checked_mul(ch)?.checked_mul(4)? {
            return None;
        }
        let px_count = cw * ch;
        let mut out = vec![0u8; px_count * 4];
        let mut any_alpha = false;
        for i in 0..px_count {
            let b = color_bgra[i * 4];
            let g = color_bgra[i * 4 + 1];
            let r = color_bgra[i * 4 + 2];
            let a = color_bgra[i * 4 + 3];
            any_alpha |= a != 0;
            out[i * 4] = r;
            out[i * 4 + 1] = g;
            out[i * 4 + 2] = b;
            out[i * 4 + 3] = a;
        }
        if any_alpha {
            return Some((cw, ch, out));
        }

        // Legacy masked-color cursor (`alpha == 0` everywhere): combine with `hbmMask` AND plane.
        let mut invert = vec![false; px_count];
        let usable_mask = mask_w >= cw
            && mask_h >= ch
            && mask_bgra.len() >= mask_w.saturating_mul(ch).saturating_mul(4);
        for y in 0..ch {
            for x in 0..cw {
                let idx = y * cw + x;
                let r = out[idx * 4];
                let g = out[idx * 4 + 1];
                let b = out[idx * 4 + 2];
                let and_transparent = if usable_mask {
                    let m_off = (y * mask_w + x) * 4;
                    (mask_bgra[m_off] | mask_bgra[m_off + 1] | mask_bgra[m_off + 2]) != 0
                } else {
                    (r, g, b) == (0, 0, 0)
                };
                if !and_transparent {
                    out[idx * 4 + 3] = 255;
                } else if (r, g, b) != (0, 0, 0) {
                    out[idx * 4..idx * 4 + 4].copy_from_slice(&[0, 0, 0, 0]);
                    invert[idx] = true;
                } else {
                    out[idx * 4..idx * 4 + 4].copy_from_slice(&[0, 0, 0, 0]);
                }
            }
        }
        draw_inverting_pixels(&mut out, &invert, cw, ch);
        return Some((cw, ch, out));
    }

    // Monochrome AND + XOR stacked mask (`hbmColor == NULL`, e.g. Win32 `IDC_IBEAM` / `IDC_CROSS`):
    // top half (`0..half_h`) is AND mask, bottom half (`half_h..2*half_h`) is XOR mask.
    let half_h = if mask_h >= 2 && mask_h % 2 == 0 {
        mask_h / 2
    } else {
        return None;
    };
    if mask_w == 0 || mask_bgra.len() < mask_w.checked_mul(mask_h)?.checked_mul(4)? {
        return None;
    }
    let px_count = mask_w * half_h;
    let mut out = vec![0u8; px_count * 4];
    let mut invert = vec![false; px_count];
    for y in 0..half_h {
        for x in 0..mask_w {
            let and_off = (y * mask_w + x) * 4;
            let xor_off = ((y + half_h) * mask_w + x) * 4;
            let and_bit =
                (mask_bgra[and_off] | mask_bgra[and_off + 1] | mask_bgra[and_off + 2]) != 0;
            let xor_bit =
                (mask_bgra[xor_off] | mask_bgra[xor_off + 1] | mask_bgra[xor_off + 2]) != 0;
            let d = (y * mask_w + x) * 4;
            match (and_bit, xor_bit) {
                (false, false) => out[d..d + 4].copy_from_slice(&[0, 0, 0, 255]),
                (false, true) => out[d..d + 4].copy_from_slice(&[255, 255, 255, 255]),
                (true, true) => invert[y * mask_w + x] = true,
                (true, false) => out[d..d + 4].copy_from_slice(&[0, 0, 0, 0]),
            }
        }
    }
    draw_inverting_pixels(&mut out, &invert, mask_w, half_h);
    Some((mask_w, half_h, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monochrome_ibeam_cursor_renders_black_core_with_white_outline() {
        // 3x3 monochrome cursor (mask is 3x6: top 3 rows = AND, bottom 3 rows = XOR).
        // Center pixel (1,1) has AND=1, XOR=1 (screen-inverting), all other pixels transparent (AND=1, XOR=0).
        let w = 3usize;
        let mask_h = 6usize;
        let mut mask_bgra = vec![0u8; w * mask_h * 4];
        // Initialize top AND half to all-white (AND=1), bottom XOR half to all-black (XOR=0)
        for y in 0..3 {
            for x in 0..w {
                let off = (y * w + x) * 4;
                mask_bgra[off..off + 4].copy_from_slice(&[255, 255, 255, 255]);
            }
        }
        // Set center pixel (1, 1) in bottom XOR half (`y = 3 + 1 = 4, x = 1`) to white (XOR=1)
        let xor_center = (4 * w + 1) * 4;
        mask_bgra[xor_center..xor_center + 4].copy_from_slice(&[255, 255, 255, 255]);

        let (rw, rh, rgba) = decode_win32_icon_planes_to_rgba(w, mask_h, &mask_bgra, None).unwrap();
        assert_eq!((rw, rh), (3, 3));
        // Center (1,1) must be opaque black [0, 0, 0, 255]
        let c = (1 * 3 + 1) * 4;
        assert_eq!(&rgba[c..c + 4], &[0, 0, 0, 255]);
        // Surrounding neighbors (e.g. (0,0) and (1,0)) must be opaque white outline [255, 255, 255, 255]
        assert_eq!(&rgba[0..4], &[255, 255, 255, 255]);
        assert_eq!(&rgba[4..8], &[255, 255, 255, 255]);
    }

    #[test]
    fn test_argb_color_cursor_preserves_translucent_alpha() {
        let color_bgra = [
            255u8, 128, 16, 200, // pixel 0: B=255, G=128, R=16, A=200
            0, 0, 0, 0, // pixel 1: transparent
        ];
        let mask_bgra = [0u8; 8];
        let (w, h, rgba) =
            decode_win32_icon_planes_to_rgba(2, 1, &mask_bgra, Some((2, 1, &color_bgra))).unwrap();
        assert_eq!((w, h), (2, 1));
        assert_eq!(rgba, vec![16, 128, 255, 200, 0, 0, 0, 0]);
    }
}
