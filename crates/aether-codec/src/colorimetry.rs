//! ITU-T H.273 (CICP) colorimetry metadata & Windows HDR scRGB-to-SDR white-level tonemapping.
//!
//! All colorimetry and tonemapping math lives here free of OS FFI types so it is deterministic and
//! unit-tested on every platform (Windows, macOS, Linux).

/// ITU-T H.273 / CICP color description embedded in H.264/HEVC/AV1 VUI metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CicpColorimetry {
    /// `1` = BT.709 / sRGB, `9` = BT.2020, `12` = Display P3 (SMPTE EG 432-1).
    pub colour_primaries: u8,
    /// `1` = BT.709, `13` = sRGB (IEC 61966-2-1), `16` = SMPTE ST 2084 (PQ).
    pub transfer_characteristics: u8,
    /// `1` = BT.709, `9` = BT.2020 NCL.
    pub matrix_coefficients: u8,
    /// `false` = studio/limited range (`16..235`), `true` = full range (`0..255`).
    pub full_range: bool,
}

impl CicpColorimetry {
    pub const BT709_STUDIO: Self = Self {
        colour_primaries: 1,
        transfer_characteristics: 1,
        matrix_coefficients: 1,
        full_range: false,
    };

    pub const BT709_FULL: Self = Self {
        colour_primaries: 1,
        transfer_characteristics: 1,
        matrix_coefficients: 1,
        full_range: true,
    };

    pub const DISPLAY_P3_BT709_STUDIO: Self = Self {
        colour_primaries: 12,
        transfer_characteristics: 1,
        matrix_coefficients: 1,
        full_range: false,
    };

    pub const DISPLAY_P3_BT709_FULL: Self = Self {
        colour_primaries: 12,
        transfer_characteristics: 1,
        matrix_coefficients: 1,
        full_range: true,
    };
}

/// Default Windows SDR white scale (`1.0` = 80 nits nominal scRGB `1.0`).
pub const DEFAULT_SDR_WHITE_SCALE: f32 = 1.0;

/// Linear knee threshold (`0.96`, corresponding to ~250/255 sRGB) below which SDR desktop content
/// is preserved 1:1 with zero contrast or gamma distortion, and above which true HDR highlights
/// roll off smoothly (`C^1` monotonic MaxRGB shoulder) toward `1.0` without channel hue clipping.
pub const HDR_SHOULDER_KNEE: f32 = 0.96;

/// Converts Windows `DISPLAYCONFIG_SDR_WHITE_LEVEL.SDRWhiteLevel` (`1000` = 80 nits,
/// `2500` = 200 nits, `3000` = 240 nits) into the linear scRGB scale factor (`W = nits / 80.0`).
#[inline]
pub fn sdr_white_scale_from_display_config_raw(raw_sdr_white_level: u32) -> f32 {
    if raw_sdr_white_level == 0 {
        return DEFAULT_SDR_WHITE_SCALE;
    }
    (raw_sdr_white_level as f32 / 1000.0).clamp(1.0, 12.5)
}

/// Decodes IEEE-754 binary16 (`DXGI_FORMAT_R16G16B16A16_FLOAT`) bits into `f32`.
/// Negative / NaN values clamp to `0.0`; +Inf clamps to `16.0` (bright specular peak).
#[inline]
pub fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = (bits >> 15) & 1;
    if sign != 0 {
        return 0.0;
    }
    let exp = ((bits >> 10) & 0x1F) as i32;
    let frac = (bits & 0x3FF) as f32;
    if exp == 0 {
        (frac / 1024.0) * 2.0f32.powi(-14)
    } else if exp == 31 {
        if frac == 0.0 {
            16.0
        } else {
            0.0 // NaN
        }
    } else {
        (1.0 + frac / 1024.0) * 2.0f32.powi(exp - 15)
    }
}

/// Exact IEC 61966-2-1 sRGB OETF (linear `[0.0, 1.0]` -> encoded sRGB `[0.0, 1.0]`).
#[inline]
pub fn linear_to_srgb_oetf(v: f32) -> f32 {
    let x = v.clamp(0.0, 1.0);
    if x <= 0.0031308 {
        12.92 * x
    } else {
        1.055 * x.powf(1.0 / 2.4) - 0.055
    }
}

/// Maps linear scRGB RGB channels (`DXGI_FORMAT_R16G16B16A16_FLOAT`) to 8-bit sRGB `[R, G, B]`
/// using the active monitor's Windows SDR white-level scale (`W = sdr_white_nits / 80.0`) and a
/// hue-preserving `C^1` MaxRGB highlight shoulder roll-off.
#[inline]
pub fn tonemap_scrgb_rgb_to_srgb8(
    r_lin: f32,
    g_lin: f32,
    b_lin: f32,
    sdr_white_scale: f32,
) -> [u8; 3] {
    let inv_w = 1.0 / sdr_white_scale.clamp(1.0, 12.5);
    let xr = r_lin.max(0.0) * inv_w;
    let xg = g_lin.max(0.0) * inv_w;
    let xb = b_lin.max(0.0) * inv_w;
    let peak = xr.max(xg).max(xb);
    let scale = if peak <= HDR_SHOULDER_KNEE {
        1.0
    } else {
        let headroom = 1.0 - HDR_SHOULDER_KNEE;
        let excess = peak - HDR_SHOULDER_KNEE;
        let mapped_peak = HDR_SHOULDER_KNEE + headroom * (excess / (excess + headroom));
        mapped_peak / peak
    };
    let to_u8 = |c: f32| -> u8 { (linear_to_srgb_oetf(c * scale) * 255.0 + 0.5).clamp(0.0, 255.0) as u8 };
    [to_u8(xr), to_u8(xg), to_u8(xb)]
}

/// D3D11 Shader Model 5.0 HLSL source implementing the exact same Windows HDR scRGB FP16 ->
/// SDR sRGB BGRA8 white-level tonemapper on the GPU (fullscreen triangle via `SV_VertexID`,
/// zero vertex buffer and zero sampler state required).
pub const HDR_TO_SDR_HLSL: &str = r#"
cbuffer TonemapParams : register(b0) {
    float sdr_white_scale;
    float3 _pad;
};

Texture2D<float4> src_tex : register(t0);

struct VSOut {
    float4 pos : SV_Position;
};

VSOut vs_main(uint vid : SV_VertexID) {
    VSOut o;
    float2 uv = float2((vid << 1) & 2, vid & 2);
    o.pos = float4(uv * float2(2.0, -2.0) + float2(-1.0, 1.0), 0.0, 1.0);
    return o;
}

float3 linear_to_srgb(float3 c) {
    float3 x = saturate(c);
    float3 lo = x * 12.92;
    float3 hi = 1.055 * pow(max(x, 1e-6), 1.0 / 2.4) - 0.055;
    return lerp(hi, lo, step(x, 0.0031308));
}

float4 ps_main(VSOut inp) : SV_Target {
    int3 coord = int3((int)inp.pos.x, (int)inp.pos.y, 0);
    float3 rgb = max(src_tex.Load(coord).rgb, 0.0) / clamp(sdr_white_scale, 1.0, 12.5);
    float peak = max(rgb.r, max(rgb.g, rgb.b));
    const float KNEE = 0.96;
    const float HEADROOM = 1.0 - KNEE;
    if (peak > KNEE) {
        float excess = peak - KNEE;
        float mapped_peak = KNEE + HEADROOM * (excess / (excess + HEADROOM));
        rgb *= (mapped_peak / peak);
    }
    return float4(linear_to_srgb(rgb), 1.0);
}
"#;

struct RbspReader {
    data: Vec<u8>,
    bit_pos: usize,
}

impl RbspReader {
    fn from_nal_payload(nal: &[u8]) -> Self {
        let mut rbsp = Vec::with_capacity(nal.len());
        let mut zeros = 0u8;
        for &b in nal {
            if zeros == 2 && b == 0x03 {
                zeros = 0;
                continue;
            }
            rbsp.push(b);
            if b == 0 {
                zeros = zeros.saturating_add(1).min(2);
            } else {
                zeros = 0;
            }
        }
        Self {
            data: rbsp,
            bit_pos: 0,
        }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte_idx = self.bit_pos >> 3;
        if byte_idx >= self.data.len() {
            return None;
        }
        let bit_idx = 7 - (self.bit_pos & 7);
        self.bit_pos += 1;
        Some(u32::from((self.data[byte_idx] >> bit_idx) & 1))
    }

    fn read_bits(&mut self, n: usize) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.read_bit()?;
        }
        Some(v)
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut zeros = 0usize;
        while self.read_bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let rest = self.read_bits(zeros)?;
        Some(((1u32 << zeros) - 1).checked_add(rest)?)
    }

    fn skip_se(&mut self) -> Option<()> {
        let _ = self.read_ue()?;
        Some(())
    }
}

/// Parses ITU-T H.273 / CICP VUI colorimetry from the first H.264 SPS NAL unit in an Annex-B
/// bitstream, returning `None` if no SPS is present or the encoder omitted `colour_description`.
pub fn parse_h264_sps_vui_cicp(annexb: &[u8]) -> Option<CicpColorimetry> {
    let mut i = 0usize;
    while i + 4 <= annexb.len() {
        let code_len = if annexb[i] == 0 && annexb[i + 1] == 0 && annexb[i + 2] == 1 {
            3
        } else if i + 5 <= annexb.len()
            && annexb[i] == 0
            && annexb[i + 1] == 0
            && annexb[i + 2] == 0
            && annexb[i + 3] == 1
        {
            4
        } else {
            i += 1;
            continue;
        };
        let nal_start = i + code_len;
        let mut nal_end = annexb.len();
        let mut j = nal_start;
        while j + 3 <= annexb.len() {
            if annexb[j] == 0
                && annexb[j + 1] == 0
                && (annexb[j + 2] == 1
                    || (j + 4 <= annexb.len() && annexb[j + 2] == 0 && annexb[j + 3] == 1))
            {
                nal_end = j;
                break;
            }
            j += 1;
        }
        if nal_start < nal_end && (annexb[nal_start] & 0x1F) == 7 {
            return parse_h264_sps_rbsp_vui(&annexb[nal_start + 1..nal_end]);
        }
        i = nal_end;
    }
    None
}

fn parse_h264_sps_rbsp_vui(sps_payload: &[u8]) -> Option<CicpColorimetry> {
    let mut r = RbspReader::from_nal_payload(sps_payload);
    let profile_idc = r.read_bits(8)?;
    let _constraint = r.read_bits(8)?;
    let _level_idc = r.read_bits(8)?;
    let _sps_id = r.read_ue()?;
    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134
    ) {
        let chroma_format_idc = r.read_ue()?;
        if chroma_format_idc == 3 {
            let _separate = r.read_bit()?;
        }
        let _bit_depth_luma = r.read_ue()?;
        let _bit_depth_chroma = r.read_ue()?;
        let _qpprime = r.read_bit()?;
        let scaling_matrix_present = r.read_bit()?;
        if scaling_matrix_present == 1 {
            let count = if chroma_format_idc != 3 { 8 } else { 12 };
            for idx in 0..count {
                if r.read_bit()? == 1 {
                    let size = if idx < 6 { 16 } else { 64 };
                    let mut last_scale = 8i32;
                    let mut next_scale = 8i32;
                    for _ in 0..size {
                        if next_scale != 0 {
                            let code = r.read_ue()?;
                            let delta = if (code & 1) != 0 {
                                ((code + 1) >> 1) as i32
                            } else {
                                -((code >> 1) as i32)
                            };
                            next_scale = (last_scale + delta + 256) % 256;
                        }
                        if next_scale != 0 {
                            last_scale = next_scale;
                        }
                    }
                }
            }
        }
    }
    let _log2_max_frame_num = r.read_ue()?;
    let poc_type = r.read_ue()?;
    if poc_type == 0 {
        let _log2_max_poc = r.read_ue()?;
    } else if poc_type == 1 {
        let _delta_pic_order = r.read_bit()?;
        r.skip_se()?;
        r.skip_se()?;
        let num_ref = r.read_ue()?;
        for _ in 0..num_ref.min(256) {
            r.skip_se()?;
        }
    }
    let _max_num_ref_frames = r.read_ue()?;
    let _gaps = r.read_bit()?;
    let _pic_w_mbs = r.read_ue()?;
    let _pic_h_map = r.read_ue()?;
    let frame_mbs_only = r.read_bit()?;
    if frame_mbs_only == 0 {
        let _mb_adaptive = r.read_bit()?;
    }
    let _direct_8x8 = r.read_bit()?;
    if r.read_bit()? == 1 {
        let _ = r.read_ue()?;
        let _ = r.read_ue()?;
        let _ = r.read_ue()?;
        let _ = r.read_ue()?;
    }
    if r.read_bit()? == 0 {
        return None; // vui_parameters_present_flag == 0
    }
    if r.read_bit()? == 1 {
        let aspect_idc = r.read_bits(8)?;
        if aspect_idc == 255 {
            let _ = r.read_bits(16)?;
            let _ = r.read_bits(16)?;
        }
    }
    if r.read_bit()? == 1 {
        let _ = r.read_bit()?; // overscan_appropriate_flag
    }
    if r.read_bit()? == 0 {
        return None; // video_signal_type_present_flag == 0
    }
    let _video_format = r.read_bits(3)?;
    let full_range = r.read_bit()? != 0;
    if r.read_bit()? == 0 {
        return None; // colour_description_present_flag == 0
    }
    let colour_primaries = r.read_bits(8)? as u8;
    let transfer_characteristics = r.read_bits(8)? as u8;
    let matrix_coefficients = r.read_bits(8)? as u8;
    Some(CicpColorimetry {
        colour_primaries,
        transfer_characteristics,
        matrix_coefficients,
        full_range,
    })
}

/// Size of the stripe image used to detect a GPU colour conversion that point-samples chroma.
pub const CHROMA_ALIAS_PROBE_W: usize = 256;
pub const CHROMA_ALIAS_PROBE_H: usize = 64;

const ALIAS_EVEN_BGRA: [u8; 4] = [200, 120, 110, 255];
const ALIAS_ODD_BGRA: [u8; 4] = [50, 140, 120, 255];

/// Four 64-column bands: flat "even" colour, flat "odd" colour, 1 px vertical stripes of both,
/// 1 px horizontal stripes of both.
pub fn synth_chroma_alias_bgra() -> Vec<u8> {
    let mut out = Vec::with_capacity(CHROMA_ALIAS_PROBE_W * CHROMA_ALIAS_PROBE_H * 4);
    for y in 0..CHROMA_ALIAS_PROBE_H {
        for x in 0..CHROMA_ALIAS_PROBE_W {
            let even = match x / 64 {
                0 => true,
                1 => false,
                2 => x % 2 == 0,
                _ => y % 2 == 0,
            };
            out.extend_from_slice(if even {
                &ALIAS_EVEN_BGRA
            } else {
                &ALIAS_ODD_BGRA
            });
        }
    }
    out
}

/// Share of the even column (first value) and even row (second value) in the chroma of 1 px
/// stripes, measured on the NV12 UV plane converted from [`synth_chroma_alias_bgra`]. A filtering
/// converter gives about 0.5; one that picks a single pixel gives about 1.0 or 0.0.
pub fn chroma_alias_weights(uv: &[u8]) -> Option<(f32, f32)> {
    let w = CHROMA_ALIAS_PROBE_W;
    if uv.len() < w * CHROMA_ALIAS_PROBE_H / 2 {
        return None;
    }
    // Mean Cb of a block well inside one band (chroma sample coordinates).
    let mean_cb = |band: usize| {
        let mut sum = 0u32;
        let mut n = 0u32;
        for row in 8..24 {
            for col in band * 32 + 8..band * 32 + 24 {
                sum += u32::from(uv[row * w + 2 * col]);
                n += 1;
            }
        }
        sum as f32 / n as f32
    };
    let (even, odd) = (mean_cb(0), mean_cb(1));
    if (even - odd).abs() < 16.0 {
        return None;
    }
    let weight = |v: f32| (v - odd) / (even - odd);
    Some((weight(mean_cb(2)), weight(mean_cb(3))))
}

/// True when either axis takes a single source pixel instead of filtering.
pub fn chroma_is_aliased((x, y): (f32, f32)) -> bool {
    !(0.15..=0.85).contains(&x) || !(0.15..=0.85).contains(&y)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UV plane a converter would produce from the alias probe when the even column/row of each
    /// 2x2 block has weight `h`/`v`.
    fn alias_probe_uv(h: f32, v: f32) -> Vec<u8> {
        let bgra = synth_chroma_alias_bgra();
        let (w, height) = (CHROMA_ALIAS_PROBE_W, CHROMA_ALIAS_PROBE_H);
        let cb = |x: usize, y: usize| {
            let p = &bgra[(y * w + x) * 4..];
            let (b, g, r) = (f32::from(p[0]), f32::from(p[1]), f32::from(p[2]));
            let luma = 0.2126 * r + 0.7152 * g + 0.0722 * b;
            128.0 + 224.0 / 255.0 * (b - luma) / 1.8556
        };
        let mut uv = vec![128u8; w * height / 2];
        for j in 0..height / 2 {
            for k in 0..w / 2 {
                let row = |y: usize| h * cb(2 * k, y) + (1.0 - h) * cb(2 * k + 1, y);
                uv[j * w + 2 * k] = (v * row(2 * j) + (1.0 - v) * row(2 * j + 1)).round() as u8;
            }
        }
        uv
    }

    #[test]
    fn chroma_alias_probe_tells_point_sampling_from_filtering() {
        for (h, v, aliased) in [
            (0.5, 0.5, false),  // 2x2 box
            (0.75, 0.5, false), // weighted filter
            (1.0, 0.5, true),   // point-sampled column (measured on an RX 480 VideoProcessor)
            (0.0, 0.5, true),
            (0.5, 1.0, true),
        ] {
            let weights = chroma_alias_weights(&alias_probe_uv(h, v)).expect("measurable");
            assert!(
                (weights.0 - h).abs() < 0.03 && (weights.1 - v).abs() < 0.03,
                "h={h} v={v} measured {weights:?}"
            );
            assert_eq!(chroma_is_aliased(weights), aliased, "h={h} v={v}");
        }
        assert_eq!(
            chroma_alias_weights(&vec![128u8; CHROMA_ALIAS_PROBE_W * CHROMA_ALIAS_PROBE_H / 2]),
            None
        );
    }

    #[test]
    fn sdr_white_level_conversion_matches_windows_80nit_units() {
        assert_eq!(sdr_white_scale_from_display_config_raw(0), 1.0);
        assert!((sdr_white_scale_from_display_config_raw(1000) - 1.0).abs() < 1e-6);
        assert!((sdr_white_scale_from_display_config_raw(2500) - 2.5).abs() < 1e-6);
        assert!((sdr_white_scale_from_display_config_raw(3000) - 3.0).abs() < 1e-6);
        assert!((sdr_white_scale_from_display_config_raw(20_000) - 12.5).abs() < 1e-6);
    }

    #[test]
    fn tonemap_preserves_sdr_desktop_accuracy_at_240_nit_white_level() {
        // Windows 11 HDR desktop with SDR brightness slider at 240 nits (W = 3.0):
        // - Mid-gray sRGB #808080 (linear ~0.21586) is stored by DWM as 0.21586 * 3.0 = 0.64758.
        // - Pure white sRGB #FFFFFF (linear 1.0) is stored by DWM as 3.0.
        let w = sdr_white_scale_from_display_config_raw(3000);
        let mid = tonemap_scrgb_rgb_to_srgb8(0.21586 * w, 0.21586 * w, 0.21586 * w, w);
        assert!(
            (mid[0] as i32 - 128).abs() <= 1,
            "mid-gray must stay ~128 without dimming or clipping, got {mid:?}"
        );
        let white = tonemap_scrgb_rgb_to_srgb8(w, w, w, w);
        assert!(
            white[0] >= 252 && white[0] == white[1] && white[1] == white[2],
            "SDR white must stay crisp near-white (~253), got {white:?}"
        );
        // True HDR specular highlight (3x above SDR white) must stay monotonic and never wrap.
        let hdr = tonemap_scrgb_rgb_to_srgb8(3.0 * w, 3.0 * w, 3.0 * w, w);
        assert!(hdr[0] >= white[0] && hdr[0] <= 255);
    }

    #[test]
    fn tonemap_preserves_hue_ratio_on_saturated_hdr_highlights() {
        // Saturated HDR gold (R=4.0, G=2.0, B=0.0 at W=2.0 => x=(2.0, 1.0, 0.0)):
        // MaxRGB shoulder scales all channels uniformly so R > G > B stays golden instead of
        // clipping both R and G to 255 (which would shift orange/gold into yellow/white).
        let px = tonemap_scrgb_rgb_to_srgb8(4.0, 2.0, 0.0, 2.0);
        assert!(px[0] > px[1] + 50, "hue ratio must stay preserved: {px:?}");
        assert_eq!(px[2], 0);
    }

    #[test]
    fn f16_decode_handles_common_scrgb_values() {
        assert_eq!(f16_bits_to_f32(0x0000), 0.0);
        assert!((f16_bits_to_f32(0x3C00) - 1.0).abs() < 1e-6); // 1.0
        assert!((f16_bits_to_f32(0x4200) - 3.0).abs() < 1e-6); // 3.0 (240 nit SDR white)
        assert_eq!(f16_bits_to_f32(0xBC00), 0.0); // -1.0 clamped
        assert_eq!(f16_bits_to_f32(0x7E00), 0.0); // NaN clamped
    }

    fn build_synthetic_h264_sps(cicp: CicpColorimetry) -> Vec<u8> {
        struct BitWriter {
            bytes: Vec<u8>,
            cur: u8,
            bits: u8,
        }
        impl BitWriter {
            fn push_bit(&mut self, b: u32) {
                self.cur = (self.cur << 1) | ((b & 1) as u8);
                self.bits += 1;
                if self.bits == 8 {
                    self.bytes.push(self.cur);
                    self.cur = 0;
                    self.bits = 0;
                }
            }
            fn push_bits(&mut self, val: u32, n: usize) {
                for shift in (0..n).rev() {
                    self.push_bit((val >> shift) & 1);
                }
            }
            fn push_ue(&mut self, val: u32) {
                let code = val + 1;
                let len = 32 - code.leading_zeros() as usize;
                for _ in 0..(len - 1) {
                    self.push_bit(0);
                }
                self.push_bits(code, len);
            }
            fn finish(mut self) -> Vec<u8> {
                self.push_bit(1); // rbsp trailing stop bit
                while self.bits != 0 {
                    self.push_bit(0);
                }
                self.bytes
            }
        }

        let mut w = BitWriter {
            bytes: Vec::new(),
            cur: 0,
            bits: 0,
        };
        w.push_bits(100, 8); // High profile
        w.push_bits(0, 8);
        w.push_bits(40, 8); // L4.0
        w.push_ue(0); // sps_id
        w.push_ue(1); // chroma_format_idc = 4:2:0
        w.push_ue(0); // bit_depth_luma_minus8
        w.push_ue(0); // bit_depth_chroma_minus8
        w.push_bit(0); // qpprime_y_zero_transform_bypass_flag
        w.push_bit(0); // seq_scaling_matrix_present_flag
        w.push_ue(0); // log2_max_frame_num_minus4
        w.push_ue(2); // pic_order_cnt_type = 2
        w.push_ue(1); // max_num_ref_frames
        w.push_bit(0); // gaps_in_frame_num_value_allowed_flag
        w.push_ue(119); // 1920
        w.push_ue(67); // 1088
        w.push_bit(1); // frame_mbs_only_flag
        w.push_bit(1); // direct_8x8_inference_flag
        w.push_bit(0); // frame_cropping_flag
        w.push_bit(1); // vui_parameters_present_flag
        w.push_bit(0); // aspect_ratio_info_present_flag
        w.push_bit(0); // overscan_info_present_flag
        w.push_bit(1); // video_signal_type_present_flag
        w.push_bits(5, 3); // video_format = Unspecified
        w.push_bit(u32::from(cicp.full_range));
        w.push_bit(1); // colour_description_present_flag
        w.push_bits(u32::from(cicp.colour_primaries), 8);
        w.push_bits(u32::from(cicp.transfer_characteristics), 8);
        w.push_bits(u32::from(cicp.matrix_coefficients), 8);
        let rbsp = w.finish();
        let mut nal = vec![0x00, 0x00, 0x00, 0x01, 0x67];
        nal.extend_from_slice(&rbsp);
        nal
    }

    #[test]
    fn parses_bt709_and_display_p3_cicp_from_h264_sps_vui() {
        let bt709 = build_synthetic_h264_sps(CicpColorimetry::BT709_STUDIO);
        assert_eq!(
            parse_h264_sps_vui_cicp(&bt709),
            Some(CicpColorimetry::BT709_STUDIO)
        );
        let p3 = build_synthetic_h264_sps(CicpColorimetry::DISPLAY_P3_BT709_STUDIO);
        assert_eq!(
            parse_h264_sps_vui_cicp(&p3),
            Some(CicpColorimetry::DISPLAY_P3_BT709_STUDIO)
        );
    }
}
