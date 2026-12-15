//! Pure-Rust standards-compliant 256-byte EDID 1.4 + CTA-861 binary generator for Linux DRM
//! `edid_override` virtual displays on real NVIDIA (`nvidia-drm`), AMD (`amdgpu`), and Intel
//! (`i915`/`xe`) GPUs.
//!
//! Includes:
//! - Block 0 (128 bytes): EDID 1.4 base block with CVT-RB Preferred Timing DTD #1 for the exact
//!   requested resolution/refresh, secondary DTD #2, Monitor Range Limits (`0xFD`, up to 600 MHz /
//!   240 Hz — required by NVIDIA NVKMS for high-res/high-Hz modes), and Monitor Name `"AetherDesk"`
//!   (`0xFC`).
//! - Block 1 (128 bytes): CTA-861 extension block with common Video Data Block VICs (4K60, 1080p120,
//!   1080p60, 720p60), HDMI 1.4b VSDB (340 MHz), HDMI 2.0 HF-VSDB (600 MHz — required by NVIDIA
//!   NVKMS to unlock 4K60 / 2K120 over HDMI ports), and additional 2K/4K/1080p DTDs.

use crate::VddResolution;

const EDID_BLOCK_LEN: usize = 128;
pub const EDID_TOTAL_LEN: usize = 256;

/// Builds a valid 256-byte EDID 1.4 + CTA-861 binary blob whose Preferred Timing (DTD #1) matches
/// `primary` while also advertising standard 1080p / 2K / 4K modes for seamless runtime switching.
pub fn build_edid_256(primary: VddResolution) -> [u8; EDID_TOTAL_LEN] {
    let mut edid = [0u8; EDID_TOTAL_LEN];

    // ---------- Block 0: EDID 1.4 Base Block ----------
    let b0 = &mut edid[0..EDID_BLOCK_LEN];
    // Fixed 8-byte EDID header
    b0[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    // Manufacturer ID "AET" (A=1, E=5, T=20 -> 0b0_00001_00101_10100 = 0x04B4)
    b0[8] = 0x04;
    b0[9] = 0xB4;
    // Product code (LE): 0xAD01
    b0[10] = 0x01;
    b0[11] = 0xAD;
    // Serial number (LE): 1
    b0[12..16].copy_from_slice(&1u32.to_le_bytes());
    // Week 1, Year 2026 (2026 - 1990 = 36)
    b0[16] = 1;
    b0[17] = 36;
    // EDID 1.4
    b0[18] = 1;
    b0[19] = 4;
    // Digital input, 8-bit per primary color, DisplayPort/HDMI compatible
    b0[20] = 0xA5;
    // Physical size 60 cm x 34 cm (~27" 16:9 -> sensible 100% default Wayland/Niri scale)
    b0[21] = 60;
    b0[22] = 34;
    // Gamma 2.20 -> (2.20 * 100) - 100 = 120
    b0[23] = 120;
    // Feature support: RGB 4:4:4, Preferred Timing in DTD #1, Continuous Frequency
    b0[24] = 0x26;
    // Standard sRGB chromaticity coordinates
    b0[25..35].copy_from_slice(&[0xEE, 0x91, 0xA3, 0x54, 0x4C, 0x99, 0x26, 0x0F, 0x50, 0x54]);
    // Established timings: 640x480@60, 800x600@60, 1024x768@60
    b0[35] = 0x21;
    b0[36] = 0x08;
    b0[37] = 0x00;

    // Standard timings (8 x 2 bytes): 1920x1080@60, 1600x900@60, 1280x720@60, 1920x1200@60,
    // 1680x1050@60, 1440x900@60, 1280x800@60, 1280x1024@60.
    let std_timings: [(u16, u8); 8] = [
        (1920, 3), // 16:9 @ 60
        (1600, 3), // 16:9 @ 60
        (1280, 3), // 16:9 @ 60
        (1920, 0), // 16:10 @ 60
        (1680, 0), // 16:10 @ 60
        (1440, 0), // 16:10 @ 60
        (1280, 0), // 16:10 @ 60
        (1280, 1), // 4:3 -> fallback unused? Use 1280x960@60 (4:3)
    ];
    for (i, (w, aspect_bits)) in std_timings.iter().enumerate() {
        b0[38 + i * 2] = ((w / 8).saturating_sub(31)) as u8;
        b0[39 + i * 2] = (aspect_bits & 0x03) << 6; // refresh = 60 + 0
    }

    let primary_mode = sanitize_dtd_mode(primary);
    let secondary_mode = if primary_mode.width == 1920 && primary_mode.height == 1080 {
        VddResolution::clamped(2560, 1440, 60)
    } else {
        VddResolution::clamped(1920, 1080, 60)
    };

    // Descriptor 1 (bytes 54..72): Preferred Timing (requested mode)
    b0[54..72].copy_from_slice(&encode_cvt_rb_dtd(primary_mode));
    // Descriptor 2 (bytes 72..90): Secondary fallback timing
    b0[72..90].copy_from_slice(&encode_cvt_rb_dtd(secondary_mode));
    // Descriptor 3 (bytes 90..108): Display Range Limits (0xFD)
    // Min V=24Hz, Max V=240Hz, Min H=15kHz, Max H=255kHz, Max Pixel Clock=600MHz (60 * 10MHz)
    b0[90..108].copy_from_slice(&[
        0x00, 0x00, 0x00, 0xFD, 0x00, 24, 240, 15, 255, 60, 0x00, 0x0A, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20,
    ]);
    // Descriptor 4 (bytes 108..126): Monitor Name (0xFC) = "AetherDesk\n"
    b0[108..126].copy_from_slice(&[
        0x00, 0x00, 0x00, 0xFC, 0x00, b'A', b'e', b't', b'h', b'e', b'r', b'D', b'e', b's', b'k',
        0x0A, 0x20, 0x20,
    ]);

    // Extension flag: 1 CTA-861 block follows
    b0[126] = 1;
    b0[127] = compute_edid_checksum(&b0[0..127]);

    // ---------- Block 1: CTA-861 Extension Block ----------
    let b1 = &mut edid[EDID_BLOCK_LEN..EDID_TOTAL_LEN];
    b1[0] = 0x02; // CTA-861 tag
    b1[1] = 0x03; // Revision 3

    let mut pos = 4usize;

    // Video Data Block (tag 2, len 4): VIC 97 (3840x2160@60), VIC 63 (1920x1080@120),
    // VIC 16 (1920x1080@60), VIC 4 (1280x720@60)
    let vdb = [0x44u8, 97, 63, 16, 4];
    b1[pos..pos + vdb.len()].copy_from_slice(&vdb);
    pos += vdb.len();

    // HDMI 1.4b Vendor-Specific Data Block (tag 3, len 7): IEEE 00-0C-03, Max TMDS = 340 MHz (68*5)
    let hdmi14_vsdb = [0x67u8, 0x03, 0x0C, 0x00, 0x10, 0x00, 0x38, 68];
    b1[pos..pos + hdmi14_vsdb.len()].copy_from_slice(&hdmi14_vsdb);
    pos += hdmi14_vsdb.len();

    // HDMI 2.0 Forum VSDB (tag 3, len 7): IEEE C4-5D-D8, version 1, Max TMDS = 600 MHz (120*5)
    let hf_vsdb = [0x67u8, 0xD8, 0x5D, 0xC4, 0x01, 120, 0x00, 0x00];
    b1[pos..pos + hf_vsdb.len()].copy_from_slice(&hf_vsdb);
    pos += hf_vsdb.len();

    // Byte 2: offset where DTDs start inside CTA block
    b1[2] = pos as u8;
    // Byte 3: underscan (0x80) | YCbCr 4:4:4 (0x20) | YCbCr 4:2:2 (0x10) | 2 native DTDs (0x02)
    b1[3] = 0xB2;

    // Add extra popular DTDs inside the CTA-861 block (2560x1440@60, 3840x2160@60, 1920x1200@60)
    // avoiding duplicates of primary/secondary.
    let extra_candidates = [
        VddResolution::clamped(2560, 1440, 60),
        VddResolution::clamped(3840, 2160, 60),
        VddResolution::clamped(1920, 1200, 60),
        VddResolution::clamped(2560, 1600, 60),
        VddResolution::clamped(1920, 1080, 60),
    ];
    for cand in extra_candidates {
        if pos + 18 > 127 {
            break;
        }
        if (cand.width == primary_mode.width
            && cand.height == primary_mode.height
            && cand.refresh_hz == primary_mode.refresh_hz)
            || (cand.width == secondary_mode.width
                && cand.height == secondary_mode.height
                && cand.refresh_hz == secondary_mode.refresh_hz)
        {
            continue;
        }
        b1[pos..pos + 18].copy_from_slice(&encode_cvt_rb_dtd(cand));
        pos += 18;
    }

    b1[127] = compute_edid_checksum(&b1[0..127]);
    edid
}

fn compute_edid_checksum(first_127: &[u8]) -> u8 {
    let sum: u8 = first_127.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

/// Ensures the requested mode fits within EDID 1.4 18-byte DTD field bounds (width/height <= 4095,
/// pixel clock <= 600 MHz so both 16-bit DTD clock and HDMI 2.0 / DP TMDS limits are respected).
fn sanitize_dtd_mode(mode: VddResolution) -> VddResolution {
    let w = (mode.width.clamp(640, 3840)) & !7;
    let h = (mode.height.clamp(480, 2160)) & !1;
    let mut hz = mode.refresh_hz.clamp(30, 144);
    // Estimate CVT-RB pixel clock; if above 585 MHz (e.g. 4K@120), cap refresh to 60 Hz so the
    // 18-byte DTD never overflows 655.35 MHz or exceeds HDMI 2.0 / NVKMS range limits.
    if estimate_cvt_rb_pclk_10khz(w, h, hz) > 58_500 {
        hz = 60;
    }
    VddResolution::clamped(w, h, hz)
}

fn cvt_rb_timings(width: u32, height: u32, hz: u32) -> (u32, u32, u32, u32, u32, u32, u32) {
    // CVT Reduced Blanking v1: Hblank = 160 (Hfp=48, Hsync=32, Hbp=80).
    let h_active = width & !7;
    let h_blank = 160u32;
    let h_fp = 48u32;
    let h_sync = 32u32;
    let h_total = h_active + h_blank;

    // Vblank >= 460 us (min 23 lines + Vfp=3 + Vsync=6..10).
    let v_active = height & !1;
    let v_fp = 3u32;
    let v_sync = 6u32;
    let min_vblank = ((v_active as u64 * hz as u64 * 460) / (1_000_000 - (hz as u64 * 460))).max(23) as u32;
    let v_blank = (min_vblank + 1).max(v_fp + v_sync + 6).min(255);
    let v_total = v_active + v_blank;

    // Pixel clock in 10 kHz units, rounded to 0.25 MHz (25 * 10 kHz) as per CVT-RB spec.
    let raw_hz = h_total as u64 * v_total as u64 * hz as u64;
    let pclk_10khz = (((raw_hz + 125_000) / 250_000) * 25).clamp(2_500, 65_500) as u32;
    (pclk_10khz, h_active, h_blank, h_fp, h_sync, v_active, v_blank)
}

fn estimate_cvt_rb_pclk_10khz(width: u32, height: u32, hz: u32) -> u32 {
    cvt_rb_timings(width, height, hz).0
}

fn encode_cvt_rb_dtd(mode: VddResolution) -> [u8; 18] {
    let m = sanitize_dtd_mode(mode);
    let (pclk_10khz, h_active, h_blank, h_fp, h_sync, v_active, v_blank) =
        cvt_rb_timings(m.width, m.height, m.refresh_hz);
    let v_fp = 3u32;
    let v_sync = 6u32;

    // Physical image size 600 mm x 340 mm (~27")
    let h_mm = 600u32;
    let v_mm = 340u32;

    let mut d = [0u8; 18];
    d[0] = (pclk_10khz & 0xFF) as u8;
    d[1] = ((pclk_10khz >> 8) & 0xFF) as u8;
    d[2] = (h_active & 0xFF) as u8;
    d[3] = (h_blank & 0xFF) as u8;
    d[4] = (((h_active >> 8) & 0x0F) << 4 | ((h_blank >> 8) & 0x0F)) as u8;
    d[5] = (v_active & 0xFF) as u8;
    d[6] = (v_blank & 0xFF) as u8;
    d[7] = (((v_active >> 8) & 0x0F) << 4 | ((v_blank >> 8) & 0x0F)) as u8;
    d[8] = (h_fp & 0xFF) as u8;
    d[9] = (h_sync & 0xFF) as u8;
    d[10] = (((v_fp & 0x0F) << 4) | (v_sync & 0x0F)) as u8;
    d[11] = ((((h_fp >> 8) & 0x03) << 6)
        | (((h_sync >> 8) & 0x03) << 4)
        | (((v_fp >> 4) & 0x03) << 2)
        | ((v_sync >> 4) & 0x03)) as u8;
    d[12] = (h_mm & 0xFF) as u8;
    d[13] = (v_mm & 0xFF) as u8;
    d[14] = (((h_mm >> 8) & 0x0F) << 4 | ((v_mm >> 8) & 0x0F)) as u8;
    d[15] = 0; // H border
    d[16] = 0; // V border
    // Non-interlaced, normal display, digital separate sync (+Hsync, -Vsync = standard CVT-RB)
    d[17] = 0x1A;
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_dtd_dims(d: &[u8]) -> (u32, u32, u32) {
        let pclk_10khz = u32::from(d[0]) | (u32::from(d[1]) << 8);
        let h_active = u32::from(d[2]) | (u32::from(d[4] >> 4) << 8);
        let h_blank = u32::from(d[3]) | (u32::from(d[4] & 0x0F) << 8);
        let v_active = u32::from(d[5]) | (u32::from(d[7] >> 4) << 8);
        let v_blank = u32::from(d[6]) | (u32::from(d[7] & 0x0F) << 8);
        let total = u64::from(h_active + h_blank) * u64::from(v_active + v_blank);
        let hz = ((u64::from(pclk_10khz) * 10_000 + total / 2) / total) as u32;
        (h_active, v_active, hz)
    }

    #[test]
    fn generates_valid_checksummed_256_byte_edid_for_common_modes() {
        for (w, h, hz, exp_hz) in [
            (1920, 1080, 60, 60),
            (2560, 1440, 60, 60),
            (2560, 1440, 120, 120),
            (3840, 2160, 60, 60),
            (3840, 2160, 120, 60), // clamped to fit 18-byte DTD + HDMI 2.0 600 MHz cap
            (2560, 1600, 60, 60),
            (1280, 720, 60, 60),
        ] {
            let edid = build_edid_256(VddResolution::clamped(w, h, hz));
            assert_eq!(edid.len(), 256);
            assert_eq!(&edid[0..8], &[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
            assert_eq!(edid[0..128].iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
            assert_eq!(edid[128..256].iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
            assert_eq!(edid[126], 1);
            assert_eq!(edid[128], 0x02);
            let (dw, dh, dhz) = decode_dtd_dims(&edid[54..72]);
            assert_eq!((dw, dh), (w, h));
            assert!((dhz as i32 - exp_hz as i32).abs() <= 1, "got {dhz}Hz for {w}x{h}@{hz}");
        }
    }
}
