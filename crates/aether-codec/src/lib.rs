use bytes::{Buf, BufMut, Bytes, BytesMut};
use openh264::{
    decoder::Decoder,
    encoder::{BitRate, Complexity, Encoder, EncoderConfig, FrameRate, FrameType, UsageType},
    formats::{YUVSlices, YUVSource},
    nal_units, OpenH264API,
};
use thiserror::Error;

#[cfg(target_os = "windows")]
mod d3d11_csc;
#[cfg(target_os = "windows")]
mod mf_h264;
#[cfg(target_os = "windows")]
mod mf_h264_dec;
pub mod av1_obu;
pub mod color_convert;
pub mod colorimetry;
pub mod dump;
pub mod gpu_surface;
pub mod h264_sps;
pub mod hevc_sps;
pub mod negotiation;
pub mod nv12_layout;
pub mod rate_plan;

pub use color_convert::{
    bgra_to_i420_area_scaled, bgra_to_nv12_area_scaled, bgra_to_nv12_area_scaled_strided,
};
use color_convert::bgra_to_yuv444_bt709;
pub use colorimetry::{
    f16_bits_to_f32, linear_to_srgb_oetf, parse_h264_sps_vui_cicp,
    sdr_white_scale_from_display_config_raw, tonemap_scrgb_rgb_to_srgb8, CicpColorimetry,
    DEFAULT_SDR_WHITE_SCALE,
};
pub use gpu_surface::{
    compute_uv_crop_scale, GpuDecodedSurface, LockedNv12View, StridedNv12Buffer,
};
pub use negotiation::{
    clamp_max_dims_for_tier, decide_weak_net_recovery, CodecNegotiator, CodecTier,
    HostHwHealthTracker, HwDecodeEmptyOutcome, HwDecodeSlotTracker, TierDegradeTransition,
    WeakNetRecoveryAction, CODEC_PROBE_TIMEOUT, HOST_HW_MAX_OPEN_FAILURES,
    HW_DECODE_MAX_EMPTY_STREAK, OPENH264_FALLBACK_MAX_DIMS,
};
#[cfg(target_os = "windows")]
mod amf;
#[cfg(target_os = "windows")]
mod amf_ffi;
#[cfg(target_os = "windows")]
mod nvdec;
#[cfg(target_os = "windows")]
mod nvdec_ffi;
#[cfg(target_os = "windows")]
mod nvenc;
mod nvenc_ffi;
#[cfg(target_os = "windows")]
mod vpl;
#[cfg(target_os = "windows")]
mod vpl_ffi;
#[cfg(target_os = "macos")]
mod videotoolbox;
#[cfg(target_os = "linux")]
mod linux_hw;

#[cfg(target_os = "windows")]
pub use d3d11_csc::D3d11FrameInput;

/// Hardware decoding is used when available unless `AETHER_HW_DECODER` is `0`, `off` or `false`.
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn hardware_decoding_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        !matches!(
            std::env::var("AETHER_HW_DECODER")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

/// Hardware encoding is used when available unless `AETHER_HW_ENCODER` is `0`, `off` or `false`.
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn hardware_encoding_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        !matches!(
            std::env::var("AETHER_HW_ENCODER")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

/// GPU `D3D11VideoProcessor` scaling + `BGRA -> NV12` conversion is used unless `AETHER_GPU_CSC=0`.
#[cfg(target_os = "windows")]
fn gpu_csc_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        !matches!(
            std::env::var("AETHER_GPU_CSC")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

/// Direct `nvEncodeAPI64.dll` hardware encoding is preferred on NVIDIA GPUs unless `AETHER_NVENC=0`.
#[cfg(target_os = "windows")]
fn nvenc_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        !matches!(
            std::env::var("AETHER_NVENC")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

/// Direct `amfrt64.dll` hardware encoding is preferred on AMD GPUs unless `AETHER_AMF=0`.
#[cfg(target_os = "windows")]
fn amf_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        !matches!(
            std::env::var("AETHER_AMF")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

/// Direct Intel oneVPL / MediaSDK (`libmfx64-gen.dll` / `libmfxhw64.dll`) hardware encoding and
/// decoding is preferred on Intel GPUs unless `AETHER_VPL=0`.
#[cfg(target_os = "windows")]
fn vpl_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        !matches!(
            std::env::var("AETHER_VPL")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

/// Optional opt-in (`AETHER_NVENC_RAW_BGRA=1`) to bypass `D3D11VideoProcessor` on 4:2:0 NVENC.
#[cfg(target_os = "windows")]
fn nvenc_raw_bgra_env_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("AETHER_NVENC_RAW_BGRA")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
    })
}

#[cfg(target_os = "windows")]
enum HwEncoder {
    Nvenc(nvenc::NvencEncoder),
    Amf(amf::AmfEncoder),
    Vpl(vpl::VplEncoder),
    Mf(mf_h264::MfH264Encoder),
}

#[cfg(target_os = "windows")]
enum HwDecoder {
    Nvdec(nvdec::NvdecDecoder),
    Amf(amf::AmfDecoder),
    Vpl(vpl::VplDecoder),
    Mf(mf_h264_dec::MfH264Decoder),
}

#[cfg(target_os = "windows")]
const DEC_BIT_NVDEC: u8 = 1 << 0;
#[cfg(target_os = "windows")]
const DEC_BIT_AMF: u8 = 1 << 1;
#[cfg(target_os = "windows")]
const DEC_BIT_VPL: u8 = 1 << 2;
#[cfg(target_os = "windows")]
const DEC_BIT_MF: u8 = 1 << 3;

#[cfg(target_os = "windows")]
impl HwDecoder {
    fn backend_bit(&self) -> u8 {
        match self {
            Self::Nvdec(_) => DEC_BIT_NVDEC,
            Self::Amf(_) => DEC_BIT_AMF,
            Self::Vpl(_) => DEC_BIT_VPL,
            Self::Mf(_) => DEC_BIT_MF,
        }
    }

    /// Opens the best available hardware decoder not present in `excluded_mask`, prioritizing
    /// decoders that share the active Windows D3D11 render adapter (`vendor_id`) for true
    /// same-device VRAM zero-copy (eliminating Optimus dGPU->CPU->iGPU bounces), while preserving
    /// seamless cross-adapter hardware failover if the preferred backend lacks the codec.
    fn open_excluding(codec: VideoCodec, excluded_mask: u8) -> Result<Self, String> {
        const VENDOR_NVIDIA: u32 = 0x10DE;
        const VENDOR_AMD: u32 = 0x1002;
        const VENDOR_INTEL: u32 = 0x8086;

        let order: [u8; 4] = match gpu_surface::get_shared_d3d11_render_device() {
            Some(shared) => match shared.vendor_id {
                VENDOR_NVIDIA => [DEC_BIT_NVDEC, DEC_BIT_MF, DEC_BIT_AMF, DEC_BIT_VPL],
                VENDOR_AMD => [DEC_BIT_AMF, DEC_BIT_MF, DEC_BIT_NVDEC, DEC_BIT_VPL],
                VENDOR_INTEL => [DEC_BIT_MF, DEC_BIT_VPL, DEC_BIT_NVDEC, DEC_BIT_AMF],
                _ => [DEC_BIT_MF, DEC_BIT_NVDEC, DEC_BIT_AMF, DEC_BIT_VPL],
            },
            None => [DEC_BIT_NVDEC, DEC_BIT_AMF, DEC_BIT_VPL, DEC_BIT_MF],
        };

        let mut errs = Vec::new();
        for bit in order {
            if (excluded_mask & bit) != 0 {
                continue;
            }
            match bit {
                DEC_BIT_NVDEC => match nvdec::NvdecDecoder::new(codec) {
                    Ok(d) => return Ok(Self::Nvdec(d)),
                    Err(e) => errs.push(format!("NVDEC: {e}")),
                },
                DEC_BIT_AMF if amf_allowed() => match amf::AmfDecoder::new(codec) {
                    Ok(d) => return Ok(Self::Amf(d)),
                    Err(e) => errs.push(format!("AMF: {e}")),
                },
                DEC_BIT_VPL if vpl_allowed() => match vpl::VplDecoder::new(codec) {
                    Ok(d) => return Ok(Self::Vpl(d)),
                    Err(e) => errs.push(format!("VPL: {e}")),
                },
                DEC_BIT_MF => match mf_h264_dec::MfH264Decoder::new_hardware_only(codec) {
                    Ok(d) => return Ok(Self::Mf(d)),
                    Err(e) => errs.push(format!("MF-DXVA: {e}")),
                },
                _ => {}
            }
        }
        if errs.is_empty() {
            Err("all hardware decoder backends exhausted".to_string())
        } else {
            Err(format_hw_decoder_open_errors(&errs))
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Nvdec(d) => d.name(),
            Self::Amf(d) => d.name(),
            Self::Vpl(d) => d.name(),
            Self::Mf(d) => d.name(),
        }
    }

    fn decode_into(
        &mut self,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        match self {
            Self::Nvdec(d) => d.decode_into(annexb, width, height, bt709, recycle),
            Self::Amf(d) => d.decode_into(annexb, width, height, bt709, recycle),
            Self::Vpl(d) => d.decode_into(annexb, width, height, bt709, recycle),
            Self::Mf(d) => d.decode_into(annexb, width, height, bt709, recycle),
        }
    }
}

/// Opens Direct NVENC with the Quality profile (P4 + spatial AQ + VBR + QP floor); if the driver
/// rejects that configuration, retries once with the Safe profile (P1 + CBR) before the caller
/// falls back to Media Foundation. Environment failures (non-NVIDIA GPU, missing DLL) are not
/// retried because they would fail identically.
#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
fn open_nvenc_with_fallback(
    device: &windows::Win32::Graphics::Direct3D11::ID3D11Device,
    width: u32,
    height: u32,
    bitrate_kbps: u32,
    fps: u32,
    codec: VideoCodec,
    yuv444: bool,
) -> Result<nvenc::NvencEncoder, String> {
    use rate_plan::{is_profile_rejection, NvencProfile};
    match nvenc::NvencEncoder::new_d3d11(
        device,
        width,
        height,
        bitrate_kbps,
        fps,
        codec,
        NvencProfile::Quality,
        yuv444,
    ) {
        Ok(enc) => Ok(enc),
        Err(quality_err) if is_profile_rejection(&quality_err) => {
            tracing::warn!(
                "NVENC quality profile (AQ/VBR) rejected ({quality_err}); retrying safe P1/CBR"
            );
            nvenc::NvencEncoder::new_d3d11(
                device,
                width,
                height,
                bitrate_kbps,
                fps,
                codec,
                NvencProfile::Safe,
                yuv444,
            )
            .map_err(|safe_err| format!("{quality_err}; safe profile: {safe_err}"))
        }
        Err(other) => Err(other),
    }
}

#[cfg(target_os = "windows")]
impl HwEncoder {
    fn is_nvenc(&self) -> bool {
        matches!(self, Self::Nvenc(_))
    }

    fn is_amf(&self) -> bool {
        matches!(self, Self::Amf(_))
    }

    fn is_vpl(&self) -> bool {
        matches!(self, Self::Vpl(_))
    }

    fn is_single_pipe_vpl_igpu(&self) -> bool {
        matches!(self, Self::Vpl(v) if v.is_single_pipe_igpu())
    }

    fn is_polaris(&self) -> bool {
        matches!(self, Self::Amf(a) if a.is_polaris())
    }

    fn is_yuv444(&self) -> bool {
        matches!(self, Self::Nvenc(n) if n.is_yuv444())
    }

    fn uses_d3d11_surfaces(&self) -> bool {
        match self {
            Self::Nvenc(_) | Self::Amf(_) | Self::Vpl(_) => true,
            Self::Mf(m) => m.uses_d3d11_surfaces(),
        }
    }

    fn request_idr(&mut self) {
        match self {
            Self::Nvenc(_) => {}
            Self::Amf(a) => a.request_idr(),
            Self::Vpl(v) => v.request_idr(),
            Self::Mf(m) => m.request_idr(),
        }
    }

    fn request_intra_refresh(&mut self, wave_frames: u16) -> bool {
        match self {
            Self::Nvenc(n) => n.request_intra_refresh(wave_frames),
            Self::Amf(a) => a.request_intra_refresh(wave_frames),
            Self::Vpl(_) | Self::Mf(_) => false,
        }
    }

    fn set_idr_boost(&mut self, factor: u32) {
        match self {
            Self::Nvenc(n) => n.set_idr_boost(factor),
            Self::Amf(a) => a.set_idr_boost(factor),
            Self::Vpl(v) => v.set_idr_boost(factor),
            Self::Mf(m) => m.set_idr_boost(factor),
        }
    }

    fn has_pending_output(&self) -> bool {
        match self {
            Self::Amf(a) => a.has_pending(),
            Self::Nvenc(_) | Self::Vpl(_) | Self::Mf(_) => false,
        }
    }

    fn set_qp_cap_released(&mut self, released: bool) {
        match self {
            Self::Nvenc(n) => n.set_qp_cap_released(released),
            Self::Amf(a) => a.set_qp_cap_released(released),
            Self::Vpl(v) => v.set_qp_cap_released(released),
            Self::Mf(m) => m.set_qp_cap_released(released),
        }
    }

    fn set_sharpness_boost(&mut self, active: bool, qp_cap_released: bool) {
        match self {
            Self::Nvenc(n) => n.set_sharpness_boost(active),
            Self::Amf(a) => a.set_sharpness_boost(active),
            Self::Vpl(v) => v.set_sharpness_boost(active),
            Self::Mf(m) => m.set_sharpness_boost(active, qp_cap_released),
        }
    }

    fn set_micro_dirty(&mut self, active: bool) {
        match self {
            Self::Nvenc(n) => n.set_micro_dirty(active),
            Self::Amf(a) => a.set_micro_dirty(active),
            Self::Vpl(v) => v.set_micro_dirty(active),
            Self::Mf(_) => {}
        }
    }

    fn set_rate(&mut self, bitrate_kbps: u32, fps: u32) {
        match self {
            Self::Nvenc(n) => {
                let _ = n.reconfigure_rate(bitrate_kbps, fps);
            }
            Self::Amf(a) => {
                let _ = a.reconfigure_bitrate(bitrate_kbps, fps);
            }
            Self::Vpl(v) => {
                let _ = v.reconfigure_rate(bitrate_kbps, fps);
            }
            Self::Mf(m) => {
                m.set_fps(fps);
                let _ = m.set_bitrate(bitrate_kbps);
            }
        }
    }

    fn encode_dxgi_surface(
        &mut self,
        nv12_tex: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        match self {
            Self::Nvenc(n) => n.encode_dxgi_surface(nv12_tex, force_keyframe),
            Self::Amf(a) => a.encode_dxgi_surface(nv12_tex, force_keyframe),
            Self::Vpl(v) => v.encode_dxgi_surface(nv12_tex, force_keyframe),
            Self::Mf(m) => m.encode_dxgi_surface(nv12_tex, force_keyframe),
        }
    }

    fn reencode_last_dxgi_surface(
        &mut self,
        nv12_tex: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        match self {
            Self::Nvenc(n) => n.encode_dxgi_surface(nv12_tex, force_keyframe),
            Self::Amf(a) => a.reencode_last_surface(nv12_tex, force_keyframe),
            Self::Vpl(v) => v.encode_dxgi_surface(nv12_tex, force_keyframe),
            Self::Mf(m) => m.encode_dxgi_surface(nv12_tex, force_keyframe),
        }
    }

    fn encode_nv12(
        &mut self,
        nv12: &[u8],
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        match self {
            Self::Nvenc(_) => Err("NVENC Direct requires D3D11 surface input".to_string()),
            Self::Amf(_) => Err("AMD AMF Direct requires D3D11 surface input".to_string()),
            Self::Vpl(_) => Err("Intel oneVPL Direct requires D3D11 surface input".to_string()),
            Self::Mf(m) => m.encode_nv12(nv12, force_keyframe),
        }
    }

    fn poll_pending(&mut self) -> Result<Option<(Vec<u8>, bool)>, String> {
        match self {
            Self::Nvenc(_) | Self::Vpl(_) => Ok(None),
            Self::Amf(a) => a.poll_pending(),
            Self::Mf(m) => m.poll_pending(),
        }
    }
}

const CODEC_TAG_H264_I420: u8 = 0x26;
const CODEC_TAG_HEVC_I420: u8 = 0x27;
const CODEC_TAG_HEVC_YUV444: u8 = 0x28;
const CODEC_TAG_AV1_I420: u8 = 0x29;
const CODEC_TAG_TILE_YUV444: u8 = 0x44;
const CODEC_FLAG_KEYFRAME: u8 = 0x01;
/// Set when 4:2:0 H.264 luma/chroma use BT.709 studio coefficients (`D3D11VideoProcessor`).
const CODEC_FLAG_BT709: u8 = 0x02;
/// Set when the encoder knows how chroma samples are sited relative to the luma grid.
/// `0x04` alone means center-aligned; `0x04 | 0x08` means left-aligned (MPEG-2/H.264 type 0).
/// Neither bit set (old peers / unprobed sources) keeps the renderer's current center sampling.
const CODEC_FLAG_SITING_KNOWN: u8 = 0x04;
const CODEC_FLAG_SITING_LEFT: u8 = 0x08;
pub(crate) const CODEC_HEADER_LEN: usize = 10;
const TILE_DIM: usize = 32;

/// Video codec used by the hardware MFT pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
    Hevc,
    Av1,
}

impl VideoCodec {
    pub fn label(self) -> &'static str {
        match self {
            Self::H264 => "H.264",
            Self::Hevc => "HEVC",
            Self::Av1 => "AV1",
        }
    }
}

/// Viewer-side codec choice: `Auto` uses H.265/HEVC when the local hardware decoder supports it
/// (best compatibility/quality balance), `H264` forces H.264, `Hevc` requests H.265, and `Av1`
/// requests hardware AV1 (auto-stepping down to HEVC -> H.264 -> OpenH264 if unavailable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CodecPreference {
    #[default]
    Auto,
    H264,
    Hevc,
    Av1,
}

impl CodecPreference {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Some(Self::Auto),
            "h264" | "h.264" | "avc" => Some(Self::H264),
            "h265" | "h.265" | "hevc" => Some(Self::Hevc),
            "av1" | "av01" => Some(Self::Av1),
            _ => None,
        }
    }

    /// Launcher combo-box index: `0` Auto, `1` H.264, `2` H.265, `3` AV1.
    pub fn from_index(index: i32) -> Self {
        match index {
            1 => Self::H264,
            2 => Self::Hevc,
            3 => Self::Av1,
            _ => Self::Auto,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::H264 => "h264",
            Self::Hevc => "h265",
            Self::Av1 => "av1",
        }
    }

    /// Resolves whether to request HEVC from the Host, plus a user-facing note when HEVC could not
    /// be used because this machine lacks an HEVC decoder.
    pub fn resolve_hevc(self) -> (bool, Option<&'static str>) {
        match self {
            Self::H264 => (false, None),
            Self::Av1 => {
                if ScreenDecoder::av1_available() || ScreenDecoder::hevc_available() {
                    (true, None)
                } else {
                    (
                        false,
                        Some("No AV1/H.265 decoder on this PC, using H.264"),
                    )
                }
            }
            Self::Auto => {
                if ScreenDecoder::hevc_available() {
                    (true, None)
                } else {
                    (
                        false,
                        Some("No H.265 decoder on this PC, using H.264 (install \"HEVC Video Extensions\" for better quality at low bitrate)"),
                    )
                }
            }
            Self::Hevc => {
                if ScreenDecoder::hevc_available() {
                    (true, None)
                } else {
                    (
                        false,
                        Some("H.265 decoder not available on this PC (install HEVC Video Extensions); using H.264"),
                    )
                }
            }
        }
    }
}

/// Fast header inspection so transport receivers can distinguish self-contained IDR keyframes
/// from inter-predicted P-frames without invoking the video decoder first.
pub fn is_keyframe_packet(packet: &[u8]) -> bool {
    packet.len() >= CODEC_HEADER_LEN && (packet[1] & CODEC_FLAG_KEYFRAME) != 0
}

/// Inspects the 1-byte packet tag to identify `H.264`, `HEVC`, or `AV1` (`None` for YUV444 tiles or invalid).
pub fn packet_video_codec(packet: &[u8]) -> Option<VideoCodec> {
    match *packet.first()? {
        CODEC_TAG_H264_I420 => Some(VideoCodec::H264),
        CODEC_TAG_HEVC_I420 | CODEC_TAG_HEVC_YUV444 => Some(VideoCodec::Hevc),
        CODEC_TAG_AV1_I420 => Some(VideoCodec::Av1),
        _ => None,
    }
}

/// Public helper exposing whether local hardware decoding is permitted (`AETHER_HW_DECODER != 0`).
pub fn is_hardware_decoding_allowed() -> bool {
    #[cfg(target_os = "windows")]
    {
        hardware_decoding_allowed()
    }
    #[cfg(target_os = "macos")]
    {
        hardware_decoding_allowed()
            && (videotoolbox::VtDecoder::hevc_available()
                || videotoolbox::VtDecoder::h264_available())
    }
    #[cfg(target_os = "linux")]
    {
        hardware_decoding_allowed()
            && (linux_hw::GstHwDecoder::hevc_available() || linux_hw::GstHwDecoder::h264_available())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("corrupted frame header or unsupported codec tag")]
    InvalidHeader,
    #[error("OpenH264 codec failure: {0}")]
    H264(#[from] openh264::Error),
    #[error("LZ4 decompression failed: {0}")]
    Lz4(#[from] lz4_flex::block::DecompressError),
    #[error("frame dimensions mismatch: expected non-zero even size, got {0}x{1}")]
    InvalidDimensions(u32, u32),
    #[error("hardware decoder failure: {0}")]
    Hardware(String),
    #[error("decoder needs a keyframe before it can continue")]
    NeedKeyframe,
    #[error("hardware {0:?} decoder failed ({1}); codec tier downgrade required")]
    CodecDegradeRequired(VideoCodec, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChromaMode {
    /// Planar 4:2:0 (`Y` full-res, `U` half-res, `V` half-res)
    I420,
    /// Semi-planar 4:2:0 (`Y` full-res `R8Unorm`, interleaved `UV` half-res `Rg8Unorm`)
    Nv12,
    /// True-color planar 4:4:4 (`Y`, `U`, `V` all full-res, BT.709 full range)
    Yuv444,
}

/// Horizontal chroma sample position relative to the luma grid, as measured (or known) on the
/// encoding side. 4:2:0 only; `Unknown` (old peers, unprobed sources) renders exactly as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChromaSiting {
    #[default]
    Unknown,
    /// Chroma sample k is centered between luma samples 2k and 2k+1 (2x2 box average).
    Center,
    /// Chroma sample k is co-sited with luma sample 2k (MPEG-2/H.264 type 0, `DXGI ..._LEFT_P709`).
    Left,
}

impl ChromaSiting {
    pub fn from_flags(flags: u8) -> Self {
        if flags & CODEC_FLAG_SITING_KNOWN == 0 {
            Self::Unknown
        } else if flags & CODEC_FLAG_SITING_LEFT != 0 {
            Self::Left
        } else {
            Self::Center
        }
    }

    fn to_flags(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Center => CODEC_FLAG_SITING_KNOWN,
            Self::Left => CODEC_FLAG_SITING_KNOWN | CODEC_FLAG_SITING_LEFT,
        }
    }
}
#[derive(Debug, Clone)]
pub struct EncodedVideoFrame {
    pub is_keyframe: bool,
    pub is_yuv444: bool,
    pub width: u32,
    pub height: u32,
    pub payload: Bytes,
}

#[derive(Debug, Clone)]
pub struct DecodedYuvPlanes {
    pub width: u32,
    pub height: u32,
    pub chroma: ChromaMode,
    /// `true` for BT.709 coefficients (`D3D11VideoProcessor` / `Yuv444`), `false` for BT.601 (`OpenH264` CPU path).
    pub bt709: bool,
    /// Horizontal chroma sample siting for 4:2:0 streams. `Unknown` keeps the renderer's
    /// historical center-sited sampling (offset 0), so unprobed/old sources never get worse.
    pub chroma_siting: ChromaSiting,
    pub y_plane: Vec<u8>,
    /// Planar `U` (`I420`/`Yuv444`) or tightly packed `[U, V]` pairs (`Nv12`, `width * height / 2` bytes).
    pub u_plane: Vec<u8>,
    /// Planar `V` (`I420`/`Yuv444`), or empty when `chroma == ChromaMode::Nv12`.
    pub v_plane: Vec<u8>,
    /// Optional native GPU zero-copy NV12 surface (`IOSurface`/`CVPixelBuffer` on macOS,
    /// `ID3D11Texture2D` staging ring on Windows, or 256-byte-aligned strided NV12).
    /// When `Some`, `y_plane`/`u_plane` may be empty to avoid intermediate CPU copies.
    pub gpu_surface: Option<std::sync::Arc<gpu_surface::GpuDecodedSurface>>,
}

impl DecodedYuvPlanes {
    /// Materializes tightly packed `y_plane`/`u_plane` from `gpu_surface` if needed by a CPU path.
    pub fn materialize_cpu_planes(&mut self) -> bool {
        if !self.y_plane.is_empty() {
            return true;
        }
        if let Some(ref surf) = self.gpu_surface {
            if surf.copy_into_tight_nv12(&mut self.y_plane, &mut self.u_plane) {
                self.v_plane.clear();
                self.chroma = ChromaMode::Nv12;
                return true;
            }
        }
        false
    }
}

/// Default H.264 output limit: follows the Host's native resolution up to [`MAX_STREAM_DIMS`].
pub const DEFAULT_MAX_OUTPUT: (u32, u32) = MAX_STREAM_DIMS;
/// Largest H.264 output the encoder produces (fits H.264 level 5.1).
pub const MAX_STREAM_DIMS: (u32, u32) = (4096, 2304);

/// Largest even-sized `(w, h)` with the source aspect ratio that fits inside `max_w x max_h`.
/// Never upscales: a source smaller than the limit is returned at its own (even) size.
pub fn fit_within(src_w: u32, src_h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    let src_w = src_w.max(2);
    let src_h = src_h.max(2);
    let max_w = max_w.clamp(2, MAX_STREAM_DIMS.0);
    let max_h = max_h.clamp(2, MAX_STREAM_DIMS.1);
    let scale = (f64::from(max_w) / f64::from(src_w))
        .min(f64::from(max_h) / f64::from(src_h))
        .min(1.0);
    // The small epsilon keeps exact ratios (e.g. 7680 -> 4096) from rounding down by one pixel.
    // When downscaling (`Auto` window resize or fixed downscale presets), align BOTH width and
    // height to 32-pixel HEVC CTU boundaries (preserving exact 1080p height) so NVENC / AMD VCN /
    // Intel oneVPL never emit partial-CTU bottom Luma padding rows (e.g. `1920x1080` resized into
    // `1920x1009` aligns to `1792x992` `56x31` CTUs rather than `1792x1008` where 16 bottom Luma
    // padding rows overrun a 16-aligned VCN NV12 surface into `UV` rows `0..15`), while keeping
    // native 1:1 passthrough resolutions intact (even-aligned).
    let (w, h) = if scale < 1.0 {
        let raw_w = (f64::from(src_w) * scale + 1e-6).floor() as u32;
        let raw_h = (f64::from(src_h) * scale + 1e-6).floor() as u32;
        let aligned_w = (raw_w & !31).max(64);
        let aligned_h = if matches!(
            raw_h,
            720 | 800
                | 900
                | 1050
                | 1080
                | 1116
                | 1200
                | 1440
                | 1600
                | 1800
                | 1964
                | 2100
                | 2160
                | 2234
                | 2304
        ) {
            raw_h
        } else {
            (raw_h & !31).max(64)
        };
        (aligned_w, aligned_h)
    } else {
        ((src_w & !1).max(2), (src_h & !1).max(2))
    };
    (w, h)
}

/// Viewer-selected stream resolution policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamResolution {
    /// Follow the Host desktop's native resolution (up to [`MAX_STREAM_DIMS`], never upscales).
    #[default]
    Native,
    /// Follow the Viewer window size so the stream is encoded 1:1 to the viewport.
    Auto,
    /// At most 3840x2160 ("4K").
    Fixed2160p,
    /// At most 2560x1440 ("2K").
    Fixed1440p,
    /// At most 1920x1080 ("1K").
    Fixed1080p,
    /// At most 1280x720 ("720p").
    Fixed720p,
}

impl StreamResolution {
    /// Parses `native`/`host`, `auto`/`window`, `2160p`/`4k`, `1440p`/`2k`, `1080p`/`1k`, `720p`/`hd`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "native" | "host" | "original" => Some(Self::Native),
            "auto" | "window" => Some(Self::Auto),
            "2160" | "2160p" | "4k" | "uhd" => Some(Self::Fixed2160p),
            "1440" | "1440p" | "2k" | "qhd" => Some(Self::Fixed1440p),
            "1080" | "1080p" | "1k" | "fhd" => Some(Self::Fixed1080p),
            "720" | "720p" | "hd" => Some(Self::Fixed720p),
            _ => None,
        }
    }

    /// Maps the launcher combo box index (Native, Auto, 4K, 2K, 1080p, 720p) to a policy.
    pub fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Auto,
            2 => Self::Fixed2160p,
            3 => Self::Fixed1440p,
            4 => Self::Fixed1080p,
            5 => Self::Fixed720p,
            _ => Self::Native,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Auto => "auto",
            Self::Fixed2160p => "2160p",
            Self::Fixed1440p => "1440p",
            Self::Fixed1080p => "1080p",
            Self::Fixed720p => "720p",
        }
    }

    /// Concise display label for title-bar HUD and hotkey notices.
    pub fn label(self) -> &'static str {
        match self {
            Self::Native => "Native",
            Self::Auto => "Auto",
            Self::Fixed2160p => "4K",
            Self::Fixed1440p => "2K",
            Self::Fixed1080p => "1080p",
            Self::Fixed720p => "720p",
        }
    }

    /// Cycles to the next resolution preset (`Ctrl+Alt+R` hotkey).
    pub fn next(self) -> Self {
        match self {
            Self::Native => Self::Auto,
            Self::Auto => Self::Fixed2160p,
            Self::Fixed2160p => Self::Fixed1440p,
            Self::Fixed1440p => Self::Fixed1080p,
            Self::Fixed1080p => Self::Fixed720p,
            Self::Fixed720p => Self::Native,
        }
    }

    /// Whether the stream size should be updated when the Viewer window is resized.
    pub fn follows_window(self) -> bool {
        self == Self::Auto
    }

    /// Stream size limit for a Viewer window of `window` physical pixels.
    pub fn max_output(self, window: (u32, u32)) -> (u32, u32) {
        match self {
            Self::Native => MAX_STREAM_DIMS,
            Self::Auto => (
                window.0.clamp(320, MAX_STREAM_DIMS.0),
                window.1.clamp(180, MAX_STREAM_DIMS.1),
            ),
            Self::Fixed2160p => (3840, 2160),
            Self::Fixed1440p => (2560, 1440),
            Self::Fixed1080p => (1920, 1080),
            Self::Fixed720p => (1280, 720),
        }
    }

    /// Works out the stream limit, the resulting stream size for a `host` desktop, and the optimal
    /// starting bitrate (independent of resolution; only weak networks lower bitrate via ABR).
    /// `window` is the Viewer surface size if already known (`Auto` uses 1080p until then).
    pub fn plan(self, host: (u32, u32), window: Option<(u32, u32)>, fps: u8) -> StreamPlan {
        const AUTO_INITIAL_MAX: (u32, u32) = (1920, 1080);
        let max_output = match (self, window) {
            (Self::Native, _) => MAX_STREAM_DIMS,
            (Self::Auto, None) => AUTO_INITIAL_MAX,
            (_, Some(win)) => self.max_output(win),
            (_, None) => self.max_output(AUTO_INITIAL_MAX),
        };
        let output = fit_within(host.0, host.1, max_output.0, max_output.1);
        let _ = fps;
        StreamPlan {
            max_output,
            output,
            bitrate_kbps: OPTIMAL_STREAM_BITRATE_KBPS,
        }
    }
}

/// Optimal resolution-independent VBR target bitrate (kbps) used across all resolution presets
/// (`Native` / `Auto` / `4K` / `2K` / `1080p` / `720p`). Hardware VBR with `MinQP` naturally spends
/// ~0 kbps on static frames and only what pixels need; only weak networks back off via ABR.
pub const OPTIMAL_STREAM_BITRATE_KBPS: u32 = 40_000;

/// Stream settings a Viewer asks the Host for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamPlan {
    /// Limit sent to the Host in `ControlMessage::StreamViewport`.
    pub max_output: (u32, u32),
    /// Size the Host will actually encode (Host desktop fitted inside `max_output`).
    pub output: (u32, u32),
    /// Starting bitrate for `output`, sent in `ControlMessage::ConfigureStream`.
    pub bitrate_kbps: u32,
}

/// Starting H.264 bitrate for screen content at `width x height` and `fps`
/// (about 0.08 bits per pixel per frame: ~10 Mbps for 1080p60, ~18 Mbps for 1440p60, ~40 Mbps for 4K60).
/// The Host's ABR still lowers it when the network cannot keep up.
pub fn recommended_bitrate_kbps(width: u32, height: u32, fps: u8) -> u32 {
    let bits_per_sec = u64::from(width) * u64::from(height) * u64::from(fps.max(1)) * 8 / 100;
    (bits_per_sec / 1000).clamp(1_500, 50_000) as u32
}

/// Real-time low-latency screen encoder:
/// - Default mode (`yuv444 = false`):
///   - On Windows with a VRAM desktop texture: `ID3D11VideoProcessor` scales and converts
///     `BGRA -> NV12` (`BT.709`) in GPU memory and feeds a same-adapter Media Foundation hardware
///     encoder (`NVENC` / `Quick Sync` / `AMF`) directly via `MFCreateDXGISurfaceBuffer`.
///   - On macOS with a ScreenCaptureKit `CVPixelBuffer`: zero-copy GPU-resident NV12 handoff into
///     asynchronous Apple VideoToolbox hardware encoding (`QuickSync`/`T2`/`AMD`/`Media Engine`).
///   - Fallback: CPU area-scaled `BGRA -> I420/NV12` into hardware or Cisco OpenH264.
/// - True-Color mode (`yuv444 = true`): Lossless/near-lossless YUV 4:4:4 macro-tile delta encoder.
#[cfg(target_os = "macos")]
pub struct MacPixelBufferInput {
    pub pixel_buffer: *mut std::ffi::c_void,
    pub width: u32,
    pub height: u32,
    pub bt709: bool,
    pub color_primaries_p3: bool,
}

pub struct ScreenEncoder {
    h264: Option<Encoder>,
    h264_dims: (u32, u32),
    h264_fps: u8,
    h264_bitrate_kbps: u32,
    frames_since_reconfig: u32,
    target_bitrate_kbps: u32,
    target_fps: u8,
    yuv444: bool,
    hw_yuv444_active: bool,
    yuv444_rejection: Option<String>,
    force_next_idr: bool,
    max_output: (u32, u32),
    i420_y: Vec<u8>,
    i420_u: Vec<u8>,
    i420_v: Vec<u8>,
    /// Human-readable name of the H.264 backend in use.
    backend: String,
    /// Viewer-requested codec; `active_codec` reflects what the hardware actually opened.
    av1_requested: bool,
    hevc_requested: bool,
    active_codec: VideoCodec,
    /// Latched when peer negotiation degrades to Tier-2 `OpenH264Software` (Constrained Baseline
    /// CAVLC @ <= 1920x1080) so the Viewer's OpenH264 software decoder never receives CABAC NALs.
    force_openh264: bool,
    #[cfg(target_os = "windows")]
    hw_health: HostHwHealthTracker,
    #[cfg(target_os = "windows")]
    consecutive_empty_hw_submits: u32,
    #[cfg(target_os = "windows")]
    last_hw_output_at: Option<std::time::Instant>,
    /// VBV multiplier for forced IDR frames on the hardware encoder.
    idr_boost: u32,
    /// QP ceiling lifted because the link is congested; applied to Direct NVENC (see
    /// [`ScreenEncoder::set_qp_cap_released`]).
    qp_cap_released: bool,
    /// Temporary stop-motion sharpness boost (MaxQP 19-21) active on settle P-frames.
    sharpness_boost: bool,
    /// True when <1.2% of desktop pixels changed (e.g. cursor blink / clock tick).
    micro_dirty: bool,
    /// Latched when a locally encoded frame is dropped before reaching the network: every non-IDR
    /// frame already in flight inside async hardware queues (AMF / QSV / MFT) is discarded until a
    /// fresh IDR keyframe actually emerges.
    discard_until_idr: bool,
    idr_submitted_since_drop: bool,
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    av1_failed: bool,
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    hevc_failed: bool,
    /// GPU `BGRA -> NV12` scaler and color-space converter (`ID3D11VideoProcessor`).
    #[cfg(target_os = "windows")]
    gpu_csc: Option<d3d11_csc::D3d11VideoConverter>,
    #[cfg(target_os = "windows")]
    gpu_csc_failed: bool,
    /// Hardware encoder (Direct NVENC or Media Foundation MFT), preferred over OpenH264.
    #[cfg(target_os = "windows")]
    hw: Option<HwEncoder>,
    #[cfg(target_os = "macos")]
    vt_hw: Option<videotoolbox::VtEncoder>,
    #[cfg(target_os = "macos")]
    vt_bt709: bool,
    #[cfg(target_os = "macos")]
    vt_p3: bool,
    #[cfg(target_os = "macos")]
    vt_hevc_slow_streak: u8,
    #[cfg(target_os = "macos")]
    last_mac_pb: Option<videotoolbox::RetainedCvPixelBuffer>,
    #[cfg(target_os = "macos")]
    last_mac_pb_at: Option<std::time::Instant>,
    #[cfg(target_os = "macos")]
    last_mac_pb_is_current: bool,
    #[cfg(target_os = "macos")]
    last_mac_live_at: Option<std::time::Instant>,
    #[cfg(target_os = "linux")]
    gst_hw: Option<linux_hw::GstHwEncoder>,
    #[cfg(target_os = "linux")]
    gst_empty_submits: u32,
    /// Raw pointer key and monotonic generation of the `ID3D11Device` `hw` was opened with.
    #[cfg(target_os = "windows")]
    hw_device_key: usize,
    #[cfg(target_os = "windows")]
    hw_device_gen: u64,
    #[cfg(target_os = "windows")]
    last_seen_device_gen: u64,
    #[cfg(target_os = "windows")]
    hw_mft_recoveries: u8,
    #[cfg(target_os = "windows")]
    hw_bt709: bool,
    /// Chroma siting to stamp on hardware-encoded 4:2:0 packets. Set from the VideoProcessor
    /// self-test (A1) when the frame went through `gpu_csc`; deliberately left `Unknown` for
    /// NVENC raw BGRA, CPU-converted NV12, macOS, and Linux paths.
    hw_chroma_siting: ChromaSiting,
    /// Adapter `ID3D11Device` raw key where Direct NVENC failed; falls back to MFT on that adapter.
    #[cfg(target_os = "windows")]
    nvenc_failed_device_key: Option<usize>,
    #[cfg(target_os = "windows")]
    amf_failed_device_key: Option<usize>,
    #[cfg(target_os = "windows")]
    vpl_failed_device_key: Option<usize>,
    /// Cached `(device_ptr_key, is_intel_vendor_id)` so `ensure_gpu_pipeline` never calls COM
    /// `IDXGIDevice::GetAdapter()::GetDesc()` on every encoded frame.
    #[cfg(target_os = "windows")]
    cached_intel_adapter: Option<(usize, bool)>,
    #[cfg(target_os = "windows")]
    last_d3d11_surface: Option<windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>,
    #[cfg(target_os = "windows")]
    nvenc_direct_bgra_failed: bool,
    /// True per-frame GPU encode latency (CSC + HW submit/harvest, strictly excluding one-time
    /// driver open/reopen or Lock Screen pause stalls) for Windows telemetry & FPS governor.
    #[cfg(target_os = "windows")]
    last_hw_encode_us: u32,
    #[cfg(target_os = "windows")]
    pending_hw_submits: std::collections::VecDeque<std::time::Instant>,
    /// Cooldown deadline before retrying hardware encoding after transient failures (never locks
    /// the session permanently onto CPU OpenH264).
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    hw_retry_after: Option<std::time::Instant>,
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    nv12: Vec<u8>,
    // YUV444 tile state
    tile_w: u32,
    tile_h: u32,
    frame_counter: u32,
    ref_y: Vec<u8>,
    ref_u: Vec<u8>,
    ref_v: Vec<u8>,
}

impl ScreenEncoder {
    pub fn new(_width: u32, _height: u32, yuv444: bool) -> Self {
        Self {
            h264: None,
            h264_dims: (0, 0),
            h264_fps: 30,
            h264_bitrate_kbps: 8_000,
            frames_since_reconfig: 0,
            target_bitrate_kbps: 8_000,
            target_fps: 30,
            yuv444,
            hw_yuv444_active: false,
            yuv444_rejection: None,
            force_next_idr: true,
            max_output: DEFAULT_MAX_OUTPUT,
            i420_y: Vec::new(),
            i420_u: Vec::new(),
            i420_v: Vec::new(),
            backend: String::new(),
            av1_requested: false,
            hevc_requested: false,
            active_codec: VideoCodec::H264,
            force_openh264: false,
            #[cfg(target_os = "windows")]
            hw_health: HostHwHealthTracker::default(),
            #[cfg(target_os = "windows")]
            consecutive_empty_hw_submits: 0,
            #[cfg(target_os = "windows")]
            last_hw_output_at: None,
            idr_boost: 6,
            qp_cap_released: false,
            sharpness_boost: false,
            micro_dirty: false,
            discard_until_idr: true,
            idr_submitted_since_drop: false,
            #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
            av1_failed: false,
            #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
            hevc_failed: false,
            #[cfg(target_os = "windows")]
            gpu_csc: None,
            #[cfg(target_os = "windows")]
            gpu_csc_failed: false,
            #[cfg(target_os = "windows")]
            hw: None,
            #[cfg(target_os = "macos")]
            vt_hw: None,
            #[cfg(target_os = "macos")]
            vt_bt709: false,
            #[cfg(target_os = "macos")]
            vt_p3: false,
            #[cfg(target_os = "macos")]
            vt_hevc_slow_streak: 0,
            #[cfg(target_os = "macos")]
            last_mac_pb: None,
            #[cfg(target_os = "macos")]
            last_mac_pb_at: None,
            #[cfg(target_os = "macos")]
            last_mac_pb_is_current: false,
            #[cfg(target_os = "macos")]
            last_mac_live_at: None,
            #[cfg(target_os = "linux")]
            gst_hw: None,
            #[cfg(target_os = "linux")]
            gst_empty_submits: 0,
            #[cfg(target_os = "windows")]
            hw_device_key: 0,
            #[cfg(target_os = "windows")]
            hw_device_gen: 0,
            #[cfg(target_os = "windows")]
            last_seen_device_gen: 0,
            #[cfg(target_os = "windows")]
            hw_mft_recoveries: 0,
            #[cfg(target_os = "windows")]
            hw_bt709: false,
            hw_chroma_siting: ChromaSiting::Unknown,
            #[cfg(target_os = "windows")]
            nvenc_failed_device_key: None,
            #[cfg(target_os = "windows")]
            amf_failed_device_key: None,
            #[cfg(target_os = "windows")]
            vpl_failed_device_key: None,
            #[cfg(target_os = "windows")]
            cached_intel_adapter: None,
            #[cfg(target_os = "windows")]
            last_d3d11_surface: None,
            #[cfg(target_os = "windows")]
            nvenc_direct_bgra_failed: false,
            #[cfg(target_os = "windows")]
            last_hw_encode_us: 0,
            #[cfg(target_os = "windows")]
            pending_hw_submits: std::collections::VecDeque::with_capacity(4),
            #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
            hw_retry_after: None,
            #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
            nv12: Vec::new(),
            tile_w: 0,
            tile_h: 0,
            frame_counter: 0,
            ref_y: Vec::new(),
            ref_u: Vec::new(),
            ref_v: Vec::new(),
        }
    }

    /// Probes whether this Host's primary GPU natively supports hardware HEVC 4:4:4 encoding.
    pub fn probe_primary_hw_yuv444() -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            if !hardware_encoding_allowed() || !nvenc_allowed() {
                return Err("被控端已禁用 NVIDIA 硬件编码，不支持硬件 4:4:4".into());
            }
            nvenc::NvencEncoder::probe_primary_adapter_hevc_yuv444()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Err("被控端系统不支持硬件 4:4:4 编码".into())
        }
    }

    /// Checks whether the active capture `ID3D11Device` supports hardware HEVC 4:4:4 encoding.
    #[cfg(target_os = "windows")]
    pub fn check_device_hw_yuv444(
        device: &windows::Win32::Graphics::Direct3D11::ID3D11Device,
    ) -> Result<(), String> {
        if !hardware_encoding_allowed() || !nvenc_allowed() {
            return Err("被控端已禁用 NVIDIA 硬件编码，不支持硬件 4:4:4".into());
        }
        nvenc::NvencEncoder::supports_hevc_yuv444_on_device(device)
    }

    /// Consumes a hardware 4:4:4 rejection notice emitted when an unsupported GPU rejected `4:4:4`.
    pub fn take_yuv444_rejection(&mut self) -> Option<String> {
        self.yuv444_rejection.take()
    }

    /// Sets the largest H.264 frame size to produce. The desktop is downscaled to fit, keeping its
    /// aspect ratio. A change of output size re-creates the encoder and emits a keyframe.
    pub fn set_max_output(&mut self, max_w: u32, max_h: u32) {
        self.max_output = (max_w.max(2), max_h.max(2));
    }

    pub fn request_keyframe(&mut self) {
        self.force_next_idr = true;
    }

    /// Requests an on-demand hardware gradual Intra-Refresh wave spanning `wave_frames` P-frames.
    /// Returns `true` when the active hardware encoder natively scheduled the wave; returns `false`
    /// (without touching `force_next_idr`) when the backend does not support Intra-Refresh so the
    /// caller can decide whether to fall back to a full IDR.
    pub fn request_intra_refresh(&mut self, wave_frames: u16) -> bool {
        if self.yuv444 && !self.hw_yuv444_active {
            return false;
        }
        #[cfg(target_os = "windows")]
        if let Some(hw) = self.hw.as_mut() {
            return hw.request_intra_refresh(wave_frames);
        }
        let _ = wave_frames;
        false
    }

    /// Notifies the encoder that an already-encoded frame was dropped locally (e.g. send buffer
    /// full or partial-shard abort). Latches strict non-keyframe rejection so no in-flight async
    /// P-frame referencing the dropped frame can ever escape before a fresh IDR keyframe emerges.
    pub fn on_frame_dropped(&mut self) {
        self.force_next_idr = true;
        self.discard_until_idr = true;
        self.idr_submitted_since_drop = false;
        #[cfg(target_os = "windows")]
        if let Some(hw) = self.hw.as_mut() {
            while let Ok(Some((_, is_kf))) = hw.poll_pending() {
                if is_kf {
                    // Even an older buffered IDR predates the latest drop; keep draining.
                }
            }
            hw.request_idr();
        }
    }

    #[allow(dead_code)]
    fn filter_hw_output(
        &mut self,
        bitstream: Vec<u8>,
        is_keyframe: bool,
        enc_w: u32,
        enc_h: u32,
        bt709: bool,
    ) -> Option<EncodedVideoFrame> {
        if is_keyframe {
            self.discard_until_idr = false;
            self.idr_submitted_since_drop = false;
            Some(wrap_h264_packet(
                enc_w,
                enc_h,
                &bitstream,
                true,
                bt709,
                self.active_codec,
                self.hw_yuv444_active,
                self.hw_chroma_siting,
            ))
        } else if self.discard_until_idr {
            if !self.idr_submitted_since_drop {
                self.force_next_idr = true;
            }
            None
        } else {
            Some(wrap_h264_packet(
                enc_w,
                enc_h,
                &bitstream,
                false,
                bt709,
                self.active_codec,
                self.hw_yuv444_active,
                self.hw_chroma_siting,
            ))
        }
    }

    /// Zero-copy wrapper for hardware encoders whose output `Vec<u8>` already reserves
    /// `CODEC_HEADER_LEN` leading bytes: writes the 10-byte codec header in-place and hands
    /// ownership directly to `Bytes::from(prefixed)` (0 extra allocation, 0 memcpy).
    #[cfg_attr(
        not(any(target_os = "windows", target_os = "macos", target_os = "linux")),
        allow(dead_code)
    )]
    fn filter_hw_output_prefixed(
        &mut self,
        prefixed: Vec<u8>,
        is_keyframe: bool,
        enc_w: u32,
        enc_h: u32,
        bt709: bool,
    ) -> Option<EncodedVideoFrame> {
        if is_keyframe {
            self.discard_until_idr = false;
            self.idr_submitted_since_drop = false;
            Some(wrap_h264_packet_prefixed(
                enc_w,
                enc_h,
                prefixed,
                true,
                bt709,
                self.active_codec,
                self.hw_yuv444_active,
                self.hw_chroma_siting,
            ))
        } else if self.discard_until_idr {
            if !self.idr_submitted_since_drop {
                self.force_next_idr = true;
            }
            None
        } else {
            Some(wrap_h264_packet_prefixed(
                enc_w,
                enc_h,
                prefixed,
                false,
                bt709,
                self.active_codec,
                self.hw_yuv444_active,
                self.hw_chroma_siting,
            ))
        }
    }

    pub fn set_fps(&mut self, fps: u8) {
        self.target_fps = fps.clamp(15, 144);
    }

    /// Releases (`true`) or restores (`false`) the NVENC quality floor (max QP). The sender
    /// releases it while its queue is persistently backed up so the encoder can obey a lowered
    /// bitrate instead of overshooting it to protect sharpness. No effect on other encoders.
    pub fn set_qp_cap_released(&mut self, released: bool) {
        if self.qp_cap_released == released {
            return;
        }
        self.qp_cap_released = released;
        #[cfg(target_os = "windows")]
        {
            let (applied_kbps, applied_fps) = (self.h264_bitrate_kbps, u32::from(self.h264_fps));
            if let Some(hw) = self.hw.as_mut() {
                hw.set_qp_cap_released(released);
                // Apply the new ceiling now rather than waiting for the next bitrate change.
                if hw.is_nvenc() {
                    hw.set_rate(applied_kbps, applied_fps);
                }
            }
        }
    }

    /// Temporarily tightens MaxQP to 24-25 for stop-motion settle P-frames so static text
    /// snaps into focus within ~60 ms even on 1.5-4 Mbps links.
    pub fn set_sharpness_boost(&mut self, active: bool) {
        if self.sharpness_boost == active {
            return;
        }
        self.sharpness_boost = active;
        #[cfg(target_os = "windows")]
        {
            let (applied_kbps, applied_fps) = (self.h264_bitrate_kbps, u32::from(self.h264_fps));
            let released = self.qp_cap_released;
            if let Some(hw) = self.hw.as_mut() {
                hw.set_sharpness_boost(active, released);
                if hw.is_nvenc() {
                    hw.set_rate(applied_kbps, applied_fps);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(vt) = self.vt_hw.as_mut() {
                vt.set_sharpness_boost(active && !self.qp_cap_released, self.h264_bitrate_kbps);
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(gst) = self.gst_hw.as_mut() {
                let kbps = if active && !self.qp_cap_released {
                    self.h264_bitrate_kbps.saturating_mul(7) / 5
                } else {
                    self.h264_bitrate_kbps
                };
                let _ = gst.set_bitrate(kbps);
            }
        }
    }

    /// Signals whether the incoming frame has micro-dirty damage (<1.2% changed pixels, e.g.
    /// cursor blink or tray clock tick) so hardware VBR raises `MinQP_P` slightly and avoids
    /// spending background bit-bucket budgets on static frames.
    pub fn set_micro_dirty(&mut self, active: bool) {
        if self.micro_dirty == active {
            return;
        }
        self.micro_dirty = active;
        #[cfg(target_os = "windows")]
        if let Some(hw) = self.hw.as_mut() {
            hw.set_micro_dirty(active);
        }
    }

    /// VBV multiplier for forced IDR frames: high (sharp keyframes) on fast direct paths, low on
    /// relay paths where a large keyframe would queue for hundreds of milliseconds.
    pub fn set_idr_boost(&mut self, factor: u32) {
        let factor = factor.clamp(1, 8);
        if self.idr_boost == factor {
            return;
        }
        self.idr_boost = factor;
        #[cfg(target_os = "windows")]
        if let Some(hw) = self.hw.as_mut() {
            hw.set_idr_boost(factor);
        }
    }

    /// Enables or disables hardware AV1 encoding requested by the Viewer (`ConfigureAv1`).
    pub fn set_av1(&mut self, enabled: bool) {
        if self.av1_requested == enabled {
            return;
        }
        self.av1_requested = enabled;
        self.force_next_idr = true;
        self.discard_until_idr = true;
        self.idr_submitted_since_drop = false;
        #[cfg(target_os = "windows")]
        {
            self.hw = None;
            self.hw_yuv444_active = false;
            self.last_d3d11_surface = None;
            self.consecutive_empty_hw_submits = 0;
            self.last_hw_output_at = None;
            if enabled {
                self.av1_failed = false;
            }
        }
        #[cfg(target_os = "macos")]
        {
            self.vt_hw = None;
            if enabled {
                self.av1_failed = false;
            }
        }
        #[cfg(target_os = "linux")]
        {
            self.gst_hw = None;
            self.gst_empty_submits = 0;
            if enabled {
                self.av1_failed = false;
            }
        }
    }

    /// Selects the codec requested by the Viewer. Reopens the hardware encoder on change.
    pub fn set_codec(&mut self, hevc: bool) {
        if self.hevc_requested == hevc {
            return;
        }
        self.hevc_requested = hevc;
        self.force_next_idr = true;
        self.discard_until_idr = true;
        self.idr_submitted_since_drop = false;
        #[cfg(target_os = "windows")]
        {
            self.hw = None;
            self.hw_yuv444_active = false;
            self.last_d3d11_surface = None;
            self.consecutive_empty_hw_submits = 0;
            self.last_hw_output_at = None;
            if hevc {
                self.hevc_failed = false;
            }
        }
        #[cfg(target_os = "macos")]
        {
            self.vt_hw = None;
            self.vt_hevc_slow_streak = 0;
            if hevc {
                self.hevc_failed = false;
            }
        }
        #[cfg(target_os = "linux")]
        {
            self.gst_hw = None;
            self.gst_empty_submits = 0;
            if hevc {
                self.hevc_failed = false;
            }
        }
    }

    /// Forces (or releases) Tier-2 `OpenH264` Constrained-Baseline software encoding clamped to
    /// `<= 1920x1080` so a Viewer whose H.264 hardware decoder failed never receives High-Profile
    /// CABAC streams that `OpenH264` cannot decode.
    pub fn set_force_openh264(&mut self, force: bool) {
        if self.force_openh264 == force {
            return;
        }
        self.force_openh264 = force;
        if force {
            self.av1_requested = false;
            self.hevc_requested = false;
            self.active_codec = VideoCodec::H264;
        }
        self.force_next_idr = true;
        self.discard_until_idr = true;
        self.idr_submitted_since_drop = false;
        #[cfg(target_os = "windows")]
        if force {
            self.hw = None;
            self.hw_yuv444_active = false;
            self.last_d3d11_surface = None;
            self.consecutive_empty_hw_submits = 0;
        }
        #[cfg(target_os = "macos")]
        if force {
            self.vt_hw = None;
            self.last_mac_pb = None;
            self.last_mac_pb_at = None;
        }
        #[cfg(target_os = "linux")]
        if force {
            self.gst_hw = None;
            self.gst_empty_submits = 0;
        }
    }

    /// True when the active hardware encoder is Intel oneVPL / MediaSDK (`VplEncoder`).
    pub fn is_intel_vpl(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            matches!(self.hw, Some(HwEncoder::Vpl(_)))
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// True on single-pipe integrated Intel GPUs (Windows UHD / Iris Xe / N-series, or Intel
    /// `x86_64` Macs running VideoToolbox QuickSync/T2), false on discrete GPUs & Apple Silicon.
    pub fn is_single_pipe_intel_igpu(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            self.hw
                .as_ref()
                .is_some_and(HwEncoder::is_single_pipe_vpl_igpu)
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            self.vt_hw.is_some()
        }
        #[cfg(not(any(target_os = "windows", all(target_os = "macos", target_arch = "x86_64"))))]
        {
            false
        }
    }

    /// Returns the most recent hardware encoder wall-clock GPU completion latency in microseconds
    /// (excluding one-time driver open/teardown and long Lock Screen / monitor-off stalls).
    pub fn last_hw_gpu_encode_us(&self) -> Option<u32> {
        #[cfg(target_os = "windows")]
        {
            if self.last_hw_encode_us > 0 {
                Some(self.last_hw_encode_us)
            } else {
                None
            }
        }
        #[cfg(target_os = "macos")]
        {
            let us = self
                .vt_hw
                .as_ref()
                .map(videotoolbox::VtEncoder::last_gpu_encode_us)
                .unwrap_or(0);
            if us > 0 { Some(us) } else { None }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            None
        }
    }

    /// Reports the [`CodecTier`] used on the most recent encoded frame (`None` while in YUV444
    /// lossless mode or before frame #1).
    pub fn active_codec_tier(&self) -> Option<CodecTier> {
        if (self.yuv444 && !self.hw_yuv444_active) || self.h264_dims.0 == 0 {
            return None;
        }
        #[cfg(target_os = "windows")]
        {
            if self.force_openh264 || self.hw.is_none() {
                Some(CodecTier::OpenH264Software)
            } else if self.active_codec == VideoCodec::Av1 {
                Some(CodecTier::Av1Hardware)
            } else if self.active_codec == VideoCodec::Hevc {
                Some(CodecTier::HevcHardware)
            } else {
                Some(CodecTier::AvcHardware)
            }
        }
        #[cfg(target_os = "macos")]
        {
            if self.force_openh264 || self.vt_hw.is_none() {
                Some(CodecTier::OpenH264Software)
            } else if self.active_codec == VideoCodec::Av1 {
                Some(CodecTier::Av1Hardware)
            } else if self.active_codec == VideoCodec::Hevc {
                Some(CodecTier::HevcHardware)
            } else {
                Some(CodecTier::AvcHardware)
            }
        }
        #[cfg(target_os = "linux")]
        {
            if self.force_openh264 || self.gst_hw.is_none() {
                Some(CodecTier::OpenH264Software)
            } else if self.active_codec == VideoCodec::Av1 {
                Some(CodecTier::Av1Hardware)
            } else if self.active_codec == VideoCodec::Hevc {
                Some(CodecTier::HevcHardware)
            } else {
                Some(CodecTier::AvcHardware)
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            Some(CodecTier::OpenH264Software)
        }
    }

    /// Reports a permanent Host-side [`CodecTier`] floor ONLY when hardware encoding (or HEVC
    /// specifically) is genuinely unavailable on the active adapter — returning `None` during
    /// transient UAC/lock-screen/resolution-switch/2 s cooldown bridges so `presenter` never
    /// welds the session onto `OpenH264Software` and self-heals back to hardware H.265/H.264.
    pub fn permanent_codec_tier_floor(&self) -> Option<CodecTier> {
        if (self.yuv444 && !self.hw_yuv444_active) || self.h264_dims.0 == 0 {
            return None;
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(floor) = self.hw_health.permanent_tier_floor(
                self.force_openh264,
                hardware_encoding_allowed(),
                self.hevc_requested,
                self.hevc_failed,
            ) {
                return Some(floor);
            }
            if self.av1_requested && self.av1_failed && self.active_codec == VideoCodec::Hevc {
                return Some(CodecTier::HevcHardware);
            }
            None
        }
        #[cfg(target_os = "macos")]
        {
            if self.force_openh264 || !hardware_encoding_allowed() {
                return Some(CodecTier::OpenH264Software);
            }
            if self.vt_hw.is_some() {
                if self.hevc_requested && self.hevc_failed && self.active_codec == VideoCodec::H264
                {
                    return Some(CodecTier::AvcHardware);
                }
                if self.av1_requested && self.av1_failed && self.active_codec == VideoCodec::Hevc {
                    return Some(CodecTier::HevcHardware);
                }
                return None;
            }
            if self.h264.is_some() {
                Some(CodecTier::OpenH264Software)
            } else {
                None
            }
        }
        #[cfg(target_os = "linux")]
        {
            if self.force_openh264 || !hardware_encoding_allowed() {
                return Some(CodecTier::OpenH264Software);
            }
            if self.gst_hw.is_some() {
                if self.hevc_requested && self.hevc_failed && self.active_codec == VideoCodec::H264
                {
                    return Some(CodecTier::AvcHardware);
                }
                if self.av1_requested && self.av1_failed && self.active_codec == VideoCodec::Hevc {
                    return Some(CodecTier::HevcHardware);
                }
                return None;
            }
            if self.h264.is_some() {
                Some(CodecTier::OpenH264Software)
            } else {
                None
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            Some(CodecTier::OpenH264Software)
        }
    }

    pub fn update_abr(&mut self, target_bitrate_kbps: u32, yuv444: bool) {
        if self.yuv444 != yuv444 {
            self.yuv444 = yuv444;
            self.force_next_idr = true;
            self.discard_until_idr = true;
            self.idr_submitted_since_drop = false;
            #[cfg(target_os = "windows")]
            {
                self.hw = None;
                self.hw_yuv444_active = false;
                self.gpu_csc = None;
                self.last_d3d11_surface = None;
                self.last_hw_encode_us = 0;
                self.pending_hw_submits.clear();
            }
        }
        self.target_bitrate_kbps = target_bitrate_kbps.clamp(500, 1_000_000);
    }

    /// Name of the active encoder backend, e.g. `"NVIDIA H.264 Encoder MFT (VRAM zero-copy)"`.
    pub fn backend_name(&self) -> &str {
        &self.backend
    }

    /// Active encoded stream dimensions `(width, height)`, or `(0, 0)` before the first frame.
    pub fn encoded_dims(&self) -> (u32, u32) {
        self.h264_dims
    }

    /// True when the active hardware encoder is an AMD Polaris VCE 3.4 GPU (RX 400/500 series).
    pub fn is_polaris_hw(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            return self.hw.as_ref().is_some_and(HwEncoder::is_polaris);
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// Like [`Self::backend_name`], plus the H.264 profile/level the hardware encoder actually
    /// produced (read from its own SPS) once it has emitted a frame, e.g. `... | High L4.0`.
    ///
    /// Requesting High from a Media Foundation encoder can succeed while the stream is still
    /// Constrained Baseline, so the HUD reports what is really on the wire.
    pub fn backend_label(&mut self) -> &str {
        #[cfg(target_os = "windows")]
        if let Some(HwEncoder::Mf(mf)) = self.hw.as_ref() {
            if let Some(profile) = mf.stream_profile() {
                let suffix = format!(" | {}", profile.label());
                if !self.backend.ends_with(&suffix) {
                    if let Some(cut) = self.backend.find(" | ") {
                        self.backend.truncate(cut);
                    }
                    self.backend.push_str(&suffix);
                }
            }
        }
        &self.backend
    }

    /// Records that the active hardware encoder emitted a valid bitstream packet (whether via
    /// synchronous submit, async `poll_pending_encoded`, or `reencode_last_frame`), resetting all
    /// empty-submit counters so pipelined 4K frames harvested asynchronously never false-stall.
    #[cfg(target_os = "windows")]
    #[inline]
    fn note_hw_output_emitted(&mut self) {
        self.hw_health.on_hw_packet_emitted();
        self.consecutive_empty_hw_submits = 0;
        self.last_hw_output_at = Some(std::time::Instant::now());
    }

    fn significant_bitrate_shift(&self) -> bool {
        if self.h264_bitrate_kbps == self.target_bitrate_kbps {
            return false;
        }
        // Apply large *decreases* (>=15%) immediately on congestion; otherwise require >=10% delta
        // after >=15 frames. Do NOT return `true` merely because `self.force_next_idr` is set —
        // `OpenH264` forces keyframes in-place via `force_intra_frame()`, and destroying/recreating
        // `ISVCEncoder` on every PLI spammed `aether_err.log` and stalled CPU encoding by ~15 ms.
        if self.target_bitrate_kbps.saturating_mul(100) < self.h264_bitrate_kbps.saturating_mul(85)
        {
            return true;
        }
        let bitrate_delta = self.h264_bitrate_kbps.abs_diff(self.target_bitrate_kbps);
        self.frames_since_reconfig >= 15 && bitrate_delta * 10 >= self.h264_bitrate_kbps.max(1)
    }

    /// Ensures the GPU `D3D11VideoProcessor` converter and hardware H.264 encoder are ready for
    /// `input` -> `enc_w x enc_h`. Returns `false` if either component is unavailable.
    #[cfg(target_os = "windows")]
    fn ensure_gpu_pipeline(
        &mut self,
        input: &D3d11FrameInput,
        enc_w: u32,
        enc_h: u32,
    ) -> bool {
        use windows::core::Interface;

        if input.device_generation != 0 && input.device_generation != self.last_seen_device_gen {
            if self.last_seen_device_gen != 0 {
                tracing::info!(
                    "capture D3D11Device rebuilt (gen {} -> {}); resetting GPU video pipeline",
                    self.last_seen_device_gen,
                    input.device_generation
                );
            }
            self.last_seen_device_gen = input.device_generation;
            let is_sw_adapter = unsafe {
                input
                    .device
                    .cast::<windows::Win32::Graphics::Dxgi::IDXGIDevice>()
                    .ok()
                    .and_then(|d| d.GetAdapter().ok())
                    .and_then(|a| a.cast::<windows::Win32::Graphics::Dxgi::IDXGIAdapter1>().ok())
                    .and_then(|a1| a1.GetDesc1().ok())
                    .is_some_and(|desc| {
                        desc.VendorId == 0x1414
                            || (desc.Flags
                                & (windows::Win32::Graphics::Dxgi::DXGI_ADAPTER_FLAG_SOFTWARE.0
                                    as u32))
                                != 0
                    })
            };
            self.hw_health
                .on_device_rebuilt(hardware_encoding_allowed(), is_sw_adapter);
            self.gpu_csc = None;
            self.hw = None;
            self.hw_yuv444_active = false;
            self.last_d3d11_surface = None;
            self.hw_retry_after = None;
            self.gpu_csc_failed = false;
            self.av1_failed = false;
            self.hevc_failed = false;
            self.nvenc_failed_device_key = None;
            self.amf_failed_device_key = None;
            self.vpl_failed_device_key = None;
            self.nvenc_direct_bgra_failed = false;
            self.hw_mft_recoveries = 0;
            self.consecutive_empty_hw_submits = 0;
            self.last_hw_encode_us = 0;
            self.pending_hw_submits.clear();
            self.force_next_idr = true;
            self.discard_until_idr = true;
            self.idr_submitted_since_drop = false;
        }

        if let Some(until) = self.hw_retry_after {
            if std::time::Instant::now() < until {
                return false;
            }
            self.hw_retry_after = None;
            self.gpu_csc_failed = false;
            self.hw_mft_recoveries = 0;
        }

        if self.force_openh264
            || self.hw_health.is_permanently_unavailable()
            || !hardware_encoding_allowed()
            || self.gpu_csc_failed
            || !gpu_csc_allowed()
        {
            return false;
        }

        let dev_key_probe = input.device.as_raw() as usize;
        let is_intel_adapter = match self.cached_intel_adapter {
            Some((k, val)) if k == dev_key_probe => val,
            _ => {
                let val = unsafe {
                    input
                        .device
                        .cast::<windows::Win32::Graphics::Dxgi::IDXGIDevice>()
                        .ok()
                        .and_then(|d| d.GetAdapter().ok())
                        .and_then(|a| a.GetDesc().ok())
                        .is_some_and(|desc| desc.VendorId == 0x8086)
                };
                self.cached_intel_adapter = Some((dev_key_probe, val));
                val
            }
        };
        let want_hw_yuv444 = self.yuv444 && self.hevc_requested && !self.hevc_failed;
        let preserve_exact_dims = want_hw_yuv444
            || (is_intel_adapter
                && vpl_allowed()
                && self.vpl_failed_device_key != Some(dev_key_probe));
        let csc_matches = self.gpu_csc.as_ref().is_some_and(|c| {
            c.matches(
                &input.device,
                input.device_generation,
                input.width,
                input.height,
                enc_w,
                enc_h,
                preserve_exact_dims,
                want_hw_yuv444,
            )
        });
        if !csc_matches {
            self.gpu_csc = None;
            self.last_d3d11_surface = None;
            match d3d11_csc::D3d11VideoConverter::new(
                &input.device,
                &input.context,
                input.device_generation,
                input.width,
                input.height,
                enc_w,
                enc_h,
                preserve_exact_dims,
                want_hw_yuv444,
            ) {
                Ok(csc) => self.gpu_csc = Some(csc),
                Err(err) => {
                    tracing::warn!(
                        "D3D11VideoProcessor unavailable, falling back to CPU NV12 conversion: {err}"
                    );
                    self.gpu_csc_failed = true;
                    return false;
                }
            }
        }

        // Use the exact macroblock-aligned dimensions allocated by D3d11VideoConverter so
        // NV12 surface/buffer sizes always match the hardware encoder's MediaType.
        let (enc_w, enc_h) = self
            .gpu_csc
            .as_ref()
            .map_or((enc_w, enc_h), |c| c.dst_dims());
        let dev_key = input.device.as_raw() as usize;
        let mut used_codec = if self.av1_requested && !self.av1_failed && !self.yuv444 {
            VideoCodec::Av1
        } else if self.hevc_requested && !self.hevc_failed {
            VideoCodec::Hevc
        } else {
            VideoCodec::H264
        };
        let mut want_hw_yuv444 = self.yuv444 && used_codec == VideoCodec::Hevc;
        // Fast <0.5 ms in-place NVENC dynamic resolution switch (`1080p <-> 1536x880 <-> 4K`)
        // without destroying the NVENC hardware session or unloading `nvEncodeAPI64.dll`.
        if self.h264_dims != (enc_w, enc_h)
            && self.hw_device_key == dev_key
            && self.hw_device_gen == input.device_generation
            && self.hw_bt709
            && self.active_codec == used_codec
            && self.hw_yuv444_active == want_hw_yuv444
        {
            let target_br = self.target_bitrate_kbps;
            let target_fps = self.target_fps;
            if let Some(HwEncoder::Nvenc(n)) = self.hw.as_mut() {
                if n.reconfigure_dimensions_and_rate(enc_w, enc_h, target_br, u32::from(target_fps))
                {
                    tracing::info!(
                        "reconfigured hardware {} encoder NVENC Direct in-place to {enc_w}x{enc_h} {}fps",
                        used_codec.label(),
                        target_fps,
                    );
                    self.h264_dims = (enc_w, enc_h);
                    self.h264_fps = target_fps;
                    self.h264_bitrate_kbps = target_br;
                    self.frames_since_reconfig = 0;
                    self.consecutive_empty_hw_submits = 0;
                    self.last_hw_output_at = Some(std::time::Instant::now());
                    self.last_d3d11_surface = None;
                    self.force_next_idr = true;
                    return true;
                }
            }
        }
        if self.hw.is_some()
            && self.h264_dims == (enc_w, enc_h)
            && self.hw_device_key == dev_key
            && self.hw_device_gen == input.device_generation
            && self.hw_bt709
            && self.active_codec == used_codec
            && self.hw.as_ref().is_some_and(HwEncoder::is_yuv444) == want_hw_yuv444
        {
            let fps_changed = self.h264_fps.min(60) != self.target_fps.min(60);
            let is_vpl = matches!(self.hw, Some(HwEncoder::Vpl(_)));
            if self.significant_bitrate_shift() || (fps_changed && !is_vpl) {
                let target_br = self.target_bitrate_kbps;
                let target_fps = self.target_fps;
                if let Some(hw) = self.hw.as_mut() {
                    hw.set_rate(target_br, u32::from(target_fps));
                }
                self.h264_bitrate_kbps = target_br;
                self.h264_fps = target_fps;
                self.frames_since_reconfig = 0;
            } else {
                self.h264_fps = self.target_fps;
                self.frames_since_reconfig = self.frames_since_reconfig.saturating_add(1);
                if self.frames_since_reconfig >= 120 {
                    self.hw_mft_recoveries = 0;
                }
            }
            return true;
        }

        // Release any previous session before opening a new one (some GPUs cap concurrent sessions).
        self.hw = None;
        self.hw_yuv444_active = false;
        self.last_d3d11_surface = None;
        if nvenc_allowed()
            && self.nvenc_failed_device_key != Some(dev_key)
            && used_codec != VideoCodec::Av1
        {
            let mut nv_res = open_nvenc_with_fallback(
                &input.device,
                enc_w,
                enc_h,
                self.target_bitrate_kbps,
                u32::from(self.target_fps),
                used_codec,
                want_hw_yuv444,
            );
            if nv_res.is_err() && want_hw_yuv444 {
                tracing::warn!(
                    "NVENC Direct HEVC 4:4:4 unavailable ({}); reverting cleanly to HW 4:2:0",
                    nv_res.as_ref().err().map(String::as_str).unwrap_or_default()
                );
                self.yuv444 = false;
                want_hw_yuv444 = false;
                self.yuv444_rejection =
                    Some("被控端 NVIDIA 显卡不支持硬件 HEVC 4:4:4 编码".to_string());
                if let Ok(csc) = d3d11_csc::D3d11VideoConverter::new(
                    &input.device,
                    &input.context,
                    input.device_generation,
                    input.width,
                    input.height,
                    enc_w,
                    enc_h,
                    false,
                    false,
                ) {
                    self.gpu_csc = Some(csc);
                }
                nv_res = open_nvenc_with_fallback(
                    &input.device,
                    enc_w,
                    enc_h,
                    self.target_bitrate_kbps,
                    u32::from(self.target_fps),
                    used_codec,
                    want_hw_yuv444,
                );
            }
            if nv_res.is_err() && used_codec == VideoCodec::Hevc {
                if let Ok(enc_h264) = open_nvenc_with_fallback(
                    &input.device,
                    enc_w,
                    enc_h,
                    self.target_bitrate_kbps,
                    u32::from(self.target_fps),
                    VideoCodec::H264,
                    false,
                ) {
                    tracing::warn!(
                        "NVENC Direct HEVC unavailable ({}); falling back to NVENC H.264",
                        nv_res.as_ref().err().map(String::as_str).unwrap_or_default()
                    );
                    self.hevc_failed = true;
                    used_codec = VideoCodec::H264;
                    nv_res = Ok(enc_h264);
                }
            }
            match nv_res {
                Ok(mut enc) => {
                    enc.set_idr_boost(self.idr_boost);
                    enc.set_qp_cap_released(self.qp_cap_released);
                    enc.set_micro_dirty(self.micro_dirty);
                    self.hw_yuv444_active = enc.is_yuv444();
                    self.backend = format!(
                        "NVENC Direct (VRAM zero-copy, {} {} ULL)",
                        used_codec.label(),
                        enc.profile_label()
                    );
                    tracing::info!(
                        "hardware {} encoder NVENC Direct at {enc_w}x{enc_h} {}fps",
                        used_codec.label(),
                        self.target_fps,
                    );
                    self.active_codec = used_codec;
                    self.hw = Some(HwEncoder::Nvenc(enc));
                    self.consecutive_empty_hw_submits = 0;
                    self.last_hw_output_at = Some(std::time::Instant::now());
                    self.hw_device_key = dev_key;
                    self.hw_device_gen = input.device_generation;
                    self.hw_bt709 = true;
                    self.h264 = None;
                    self.h264_dims = (enc_w, enc_h);
                    self.h264_fps = self.target_fps;
                    self.h264_bitrate_kbps = self.target_bitrate_kbps;
                    self.frames_since_reconfig = 0;
                    self.force_next_idr = true;
                    return true;
                }
                Err(err) => {
                    tracing::info!(
                        "NVENC Direct unavailable ({err}); trying AMD AMF / Media Foundation MFT"
                    );
                    self.nvenc_failed_device_key = Some(dev_key);
                }
            }
        }

        if amf_allowed() && self.amf_failed_device_key != Some(dev_key) {
            let mut amf_res = amf::AmfEncoder::new_d3d11(
                &input.device,
                &input.context,
                enc_w,
                enc_h,
                self.target_bitrate_kbps,
                u32::from(self.target_fps),
                used_codec,
            );
            if amf_res.is_err() && used_codec == VideoCodec::Av1 {
                tracing::warn!(
                    "AMD AMF Direct AV1 unavailable ({}); stepping down to HEVC",
                    amf_res.as_ref().err().map(String::as_str).unwrap_or_default()
                );
                self.av1_failed = true;
                used_codec = if self.hevc_requested && !self.hevc_failed {
                    VideoCodec::Hevc
                } else {
                    VideoCodec::H264
                };
                amf_res = amf::AmfEncoder::new_d3d11(
                    &input.device,
                    &input.context,
                    enc_w,
                    enc_h,
                    self.target_bitrate_kbps,
                    u32::from(self.target_fps),
                    used_codec,
                );
            }
            if amf_res.is_err() && used_codec == VideoCodec::Hevc {
                if let Ok(enc_h264) = amf::AmfEncoder::new_d3d11(
                    &input.device,
                    &input.context,
                    enc_w,
                    enc_h,
                    self.target_bitrate_kbps,
                    u32::from(self.target_fps),
                    VideoCodec::H264,
                ) {
                    tracing::warn!(
                        "AMD AMF Direct HEVC unavailable ({}); falling back to AMD AMF H.264",
                        amf_res.as_ref().err().map(String::as_str).unwrap_or_default()
                    );
                    self.hevc_failed = true;
                    used_codec = VideoCodec::H264;
                    amf_res = Ok(enc_h264);
                }
            }
            match amf_res {
                Ok(mut enc) => {
                    enc.set_idr_boost(self.idr_boost);
                    enc.set_qp_cap_released(self.qp_cap_released);
                    enc.set_micro_dirty(self.micro_dirty);
                    self.backend = enc.name().to_string();
                    tracing::info!(
                        "hardware {} encoder {} at {enc_w}x{enc_h} {}fps",
                        used_codec.label(),
                        self.backend,
                        self.target_fps,
                    );
                    self.active_codec = used_codec;
                    self.hw = Some(HwEncoder::Amf(enc));
                    self.consecutive_empty_hw_submits = 0;
                    self.last_hw_output_at = Some(std::time::Instant::now());
                    self.hw_device_key = dev_key;
                    self.hw_device_gen = input.device_generation;
                    self.hw_bt709 = true;
                    self.h264 = None;
                    self.h264_dims = (enc_w, enc_h);
                    self.h264_fps = self.target_fps;
                    self.h264_bitrate_kbps = self.target_bitrate_kbps;
                    self.frames_since_reconfig = 0;
                    self.force_next_idr = true;
                    return true;
                }
                Err(err) => {
                    tracing::info!(
                        "AMD AMF Direct unavailable ({err}); trying Intel oneVPL / Media Foundation MFT"
                    );
                    self.amf_failed_device_key = Some(dev_key);
                }
            }
        }

        if vpl_allowed() && self.vpl_failed_device_key != Some(dev_key) {
            let mut vpl_res = vpl::VplEncoder::new_d3d11(
                &input.device,
                &input.context,
                enc_w,
                enc_h,
                self.target_bitrate_kbps,
                u32::from(self.target_fps),
                used_codec,
            );
            if vpl_res.is_err() && used_codec == VideoCodec::Av1 {
                tracing::warn!(
                    "Intel oneVPL Direct AV1 unavailable ({}); stepping down to HEVC",
                    vpl_res.as_ref().err().map(String::as_str).unwrap_or_default()
                );
                self.av1_failed = true;
                used_codec = if self.hevc_requested && !self.hevc_failed {
                    VideoCodec::Hevc
                } else {
                    VideoCodec::H264
                };
                vpl_res = vpl::VplEncoder::new_d3d11(
                    &input.device,
                    &input.context,
                    enc_w,
                    enc_h,
                    self.target_bitrate_kbps,
                    u32::from(self.target_fps),
                    used_codec,
                );
            }
            if vpl_res.is_err() && used_codec == VideoCodec::Hevc {
                if let Ok(enc_h264) = vpl::VplEncoder::new_d3d11(
                    &input.device,
                    &input.context,
                    enc_w,
                    enc_h,
                    self.target_bitrate_kbps,
                    u32::from(self.target_fps),
                    VideoCodec::H264,
                ) {
                    tracing::warn!(
                        "Intel oneVPL Direct HEVC unavailable ({}); falling back to oneVPL H.264",
                        vpl_res.as_ref().err().map(String::as_str).unwrap_or_default()
                    );
                    self.hevc_failed = true;
                    used_codec = VideoCodec::H264;
                    vpl_res = Ok(enc_h264);
                }
            }
            match vpl_res {
                Ok(mut enc) => {
                    enc.set_idr_boost(self.idr_boost);
                    enc.set_qp_cap_released(self.qp_cap_released);
                    enc.set_micro_dirty(self.micro_dirty);
                    self.backend = enc.name().to_string();
                    tracing::info!(
                        "hardware {} encoder {} at {enc_w}x{enc_h} {}fps",
                        used_codec.label(),
                        self.backend,
                        self.target_fps,
                    );
                    self.active_codec = used_codec;
                    self.hw = Some(HwEncoder::Vpl(enc));
                    self.consecutive_empty_hw_submits = 0;
                    self.last_hw_output_at = Some(std::time::Instant::now());
                    self.hw_device_key = dev_key;
                    self.hw_device_gen = input.device_generation;
                    self.hw_bt709 = true;
                    self.h264 = None;
                    self.h264_dims = (enc_w, enc_h);
                    self.h264_fps = self.target_fps;
                    self.h264_bitrate_kbps = self.target_bitrate_kbps;
                    self.frames_since_reconfig = 0;
                    self.force_next_idr = true;
                    return true;
                }
                Err(err) => {
                    tracing::info!(
                        "Intel oneVPL Direct unavailable ({err}); trying Media Foundation MFT"
                    );
                    self.vpl_failed_device_key = Some(dev_key);
                    // Rebuild CSC with 16-row height alignment if falling back to Intel MFT staging.
                    if let Ok(csc) = d3d11_csc::D3d11VideoConverter::new(
                        &input.device,
                        &input.context,
                        input.device_generation,
                        input.width,
                        input.height,
                        enc_w,
                        enc_h,
                        false,
                        false,
                    ) {
                        self.gpu_csc = Some(csc);
                    }
                }
            }
        }
        let (enc_w, enc_h) = self
            .gpu_csc
            .as_ref()
            .map_or((enc_w, enc_h), |c| c.dst_dims());

        // On Intel iGPU (0x8086) D3D11 zero-copy MFT fallback, `D3d11VideoConverter` already enforces
        // strict 16-row NV12 height alignment (`1080 -> 1088`), so allow hardware HEVC MFT by default
        // (opt out via `AETHER_ALLOW_INTEL_HEVC=0`).
        let allow_intel_hevc = !std::env::var("AETHER_ALLOW_INTEL_HEVC")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "0" | "false" | "FALSE" | "off" | "OFF"));
        if used_codec == VideoCodec::Hevc && !allow_intel_hevc {
            let is_intel = unsafe {
                input
                    .device
                    .cast::<windows::Win32::Graphics::Dxgi::IDXGIDevice>()
                    .ok()
                    .and_then(|d| d.GetAdapter().ok())
                    .and_then(|a| a.GetDesc().ok())
                    .is_some_and(|desc| desc.VendorId == 0x8086)
            };
            if is_intel {
                self.hevc_failed = true;
                used_codec = VideoCodec::H264;
            }
        }

        let mut open_result = mf_h264::MfH264Encoder::new_with_d3d11(
            enc_w,
            enc_h,
            self.target_bitrate_kbps,
            u32::from(self.target_fps),
            Some((&input.device, input.adapter_luid)),
            true,
            used_codec,
        );
        if open_result.is_err() && used_codec == VideoCodec::Av1 {
            if let Err(err) = &open_result {
                tracing::warn!("hardware AV1 MFT encoder unavailable, falling back to HEVC: {err}");
            }
            self.av1_failed = true;
            used_codec = if self.hevc_requested && !self.hevc_failed {
                VideoCodec::Hevc
            } else {
                VideoCodec::H264
            };
            open_result = mf_h264::MfH264Encoder::new_with_d3d11(
                enc_w,
                enc_h,
                self.target_bitrate_kbps,
                u32::from(self.target_fps),
                Some((&input.device, input.adapter_luid)),
                true,
                used_codec,
            );
        }
        if open_result.is_err() && used_codec == VideoCodec::Hevc {
            if let Err(err) = &open_result {
                tracing::warn!("hardware HEVC encoder unavailable, falling back to H.264: {err}");
            }
            self.hevc_failed = true;
            used_codec = VideoCodec::H264;
            open_result = mf_h264::MfH264Encoder::new_with_d3d11(
                enc_w,
                enc_h,
                self.target_bitrate_kbps,
                u32::from(self.target_fps),
                Some((&input.device, input.adapter_luid)),
                true,
                used_codec,
            );
        }
        match open_result {
            Ok(enc) => {
                let mode = if enc.uses_d3d11_surfaces() {
                    "VRAM zero-copy"
                } else {
                    "GPU NV12"
                };
                tracing::info!(
                    "hardware {} encoder {} ({mode}) at {enc_w}x{enc_h} {}fps",
                    used_codec.label(),
                    enc.name(),
                    self.target_fps,
                );
                self.backend = format!(
                    "{} ({mode}, {} {})",
                    enc.name(),
                    used_codec.label(),
                    enc.latency_flags()
                );
                self.active_codec = used_codec;
                let mut enc = enc;
                enc.set_idr_boost(self.idr_boost);
                enc.set_qp_cap_released(self.qp_cap_released);
                self.hw = Some(HwEncoder::Mf(enc));
                self.hw_device_key = dev_key;
                    self.consecutive_empty_hw_submits = 0;
                    self.last_hw_output_at = Some(std::time::Instant::now());
                self.hw_device_gen = input.device_generation;
                self.hw_bt709 = true;
                self.h264 = None;
                self.h264_dims = (enc_w, enc_h);
                self.h264_fps = self.target_fps;
                self.h264_bitrate_kbps = self.target_bitrate_kbps;
                self.frames_since_reconfig = 0;
                self.force_next_idr = true;
                true
            }
            Err(err) => {
                self.hw_health.on_all_hw_backends_failed();
                tracing::warn!("hardware H.264 encoder unavailable, retrying HW in 3s (using OpenH264 meanwhile): {err}");
                self.hw_retry_after = Some(std::time::Instant::now() + std::time::Duration::from_secs(3));
                false
            }
        }
    }

    /// Keeps (or opens) the hardware encoder in CPU NV12 mode for `enc_w x enc_h`.
    #[cfg(target_os = "windows")]
    fn ensure_hardware_cpu(&mut self, enc_w: u32, enc_h: u32) -> bool {
        if self.force_openh264 || !hardware_encoding_allowed() {
            return false;
        }
        if let Some(until) = self.hw_retry_after {
            if std::time::Instant::now() < until {
                return false;
            }
            self.hw_retry_after = None;
        }
        if self.hw.is_some()
            && self.h264_dims == (enc_w, enc_h)
            && self.hw_device_key == 0
            && !self.hw_bt709
        {
            let fps_changed = self.h264_fps != self.target_fps;
            if fps_changed || self.significant_bitrate_shift() {
                let target = self.target_bitrate_kbps;
                let target_fps = self.target_fps;
                if let Some(hw) = self.hw.as_mut() {
                    hw.set_rate(target, u32::from(target_fps));
                }
                self.h264_bitrate_kbps = target;
                self.h264_fps = target_fps;
                self.frames_since_reconfig = 0;
            } else {
                self.frames_since_reconfig = self.frames_since_reconfig.saturating_add(1);
            }
            return true;
        }
        self.hw = None;
        self.last_hw_encode_us = 0;
        self.pending_hw_submits.clear();
        // In CPU NV12 MFT mode (Intel iGPU path), default to battle-tested H.264 QSV MFT
        // to avoid Intel H.265 MFT chroma bugs (opt in via `AETHER_ALLOW_INTEL_HEVC=1`).
        let allow_cpu_hevc = std::env::var("AETHER_ALLOW_INTEL_HEVC")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
        let mut used_codec = if self.hevc_requested && !self.hevc_failed && allow_cpu_hevc {
            VideoCodec::Hevc
        } else {
            VideoCodec::H264
        };
        let mut open_result = mf_h264::MfH264Encoder::new(
            enc_w,
            enc_h,
            self.target_bitrate_kbps,
            u32::from(self.target_fps),
            used_codec,
        );
        if open_result.is_err() && used_codec == VideoCodec::Hevc {
            if let Err(err) = &open_result {
                tracing::warn!("hardware HEVC encoder unavailable, falling back to H.264: {err}");
            }
            self.hevc_failed = true;
            used_codec = VideoCodec::H264;
            open_result = mf_h264::MfH264Encoder::new(
                enc_w,
                enc_h,
                self.target_bitrate_kbps,
                u32::from(self.target_fps),
                used_codec,
            );
        }
        match open_result {
            Ok(enc) => {
                tracing::info!(
                    "hardware {} encoder {} at {enc_w}x{enc_h} {}fps",
                    used_codec.label(),
                    enc.name(),
                    self.target_fps,
                );
                self.backend = format!(
                    "{} (hardware, {} {})",
                    enc.name(),
                    used_codec.label(),
                    enc.latency_flags()
                );
                self.active_codec = used_codec;
                let mut enc = enc;
                enc.set_idr_boost(self.idr_boost);
                enc.set_qp_cap_released(self.qp_cap_released);
                self.hw = Some(HwEncoder::Mf(enc));
                self.hw_device_key = 0;
                self.hw_device_gen = 0;
                self.hw_bt709 = false;
                self.h264 = None;
                self.h264_dims = (enc_w, enc_h);
                self.h264_fps = self.target_fps;
                self.h264_bitrate_kbps = self.target_bitrate_kbps;
                self.frames_since_reconfig = 0;
                self.force_next_idr = true;
                true
            }
            Err(err) => {
                tracing::warn!("hardware H.264 encoder unavailable, retrying HW in 3s (using OpenH264 meanwhile): {err}");
                self.hw_retry_after = Some(std::time::Instant::now() + std::time::Duration::from_secs(3));
                false
            }
        }
    }

    fn ensure_openh264_software(&mut self, enc_w: u32, enc_h: u32) -> Result<(), CodecError> {
        let significant_bitrate_shift = self.significant_bitrate_shift();
        if self.h264.is_some()
            && self.h264_dims == (enc_w, enc_h)
            && self.h264_fps == self.target_fps
            && !significant_bitrate_shift
        {
            self.frames_since_reconfig = self.frames_since_reconfig.saturating_add(1);
            return Ok(());
        }
        let openh264_bps = self.target_bitrate_kbps.min(100_000) * 1_000;
        let cfg = EncoderConfig::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .complexity(Complexity::Low)
            .bitrate(BitRate::from_bps(openh264_bps))
            .max_frame_rate(FrameRate::from_hz(f32::from(self.target_fps)))
            .skip_frames(false);

        let encoder = Encoder::with_api_config(OpenH264API::from_source(), cfg)?;
        self.h264 = Some(encoder);
        self.backend = "OpenH264 (software)".into();
        self.h264_dims = (enc_w, enc_h);
        self.h264_fps = self.target_fps;
        self.h264_bitrate_kbps = self.target_bitrate_kbps;
        self.frames_since_reconfig = 0;
        self.force_next_idr = true;
        Ok(())
    }

    /// Encodes a VRAM-resident D3D11 desktop texture using `ID3D11VideoProcessor` (`BGRA -> NV12`)
    /// and a same-adapter Media Foundation hardware encoder without CPU pixel copies.
    ///
    /// Automatically invokes `fallback_bgra` if `YUV 4:4:4` mode is enabled, hardware encoding is
    /// disabled (`AETHER_HW_ENCODER=0`), or the GPU video pipeline is unavailable.
    #[cfg(target_os = "windows")]
    pub fn encode_d3d11_or_fallback<'a>(
        &mut self,
        input: &D3d11FrameInput,
        fallback_bgra: impl FnOnce() -> Result<&'a [u8], CodecError>,
    ) -> Result<Option<EncodedVideoFrame>, CodecError> {
        let even_w = input.width & !1;
        let even_h = input.height & !1;
        if even_w == 0 || even_h == 0 {
            return Err(CodecError::InvalidDimensions(input.width, input.height));
        }

        if self.yuv444 {
            // Never silently fall back to 33 MB/frame PCIe readback + pure-CPU LZ4 YUV444 tiles
            // on GPUs without hardware HEVC 4:4:4 encode support (e.g. AMD AMF / Intel / H.264).
            let hw_444_check = if self.force_openh264
                || !hardware_encoding_allowed()
                || !nvenc_allowed()
            {
                Err("当前会话已禁用或降级硬件编码，不支持硬件 4:4:4".to_string())
            } else if !self.hevc_requested || self.hevc_failed {
                Err("硬件 4:4:4 原画需要双端 HEVC 硬件加速支持".to_string())
            } else {
                nvenc::NvencEncoder::supports_hevc_yuv444_on_device(&input.device)
            };
            if let Err(reason) = hw_444_check {
                tracing::warn!(
                    "rejecting YUV 4:4:4 on unsupported capture GPU ({reason}); keeping HW 4:2:0"
                );
                self.yuv444 = false;
                self.hw_yuv444_active = false;
                self.yuv444_rejection = Some(reason);
                self.force_next_idr = true;
                self.hw = None;
                self.gpu_csc = None;
            }
        }

        let (enc_w, enc_h) = fit_within(
            input.width,
            input.height,
            self.max_output.0,
            self.max_output.1,
        );

        if self.ensure_gpu_pipeline(input, enc_w, enc_h) {
            let uses_d3d_surfaces = self
                .hw
                .as_ref()
                .is_some_and(|hw| hw.uses_d3d11_surfaces());
            // When hardware NVENC HEVC 4:4:4 is active at 1:1 SDR BGRA/RGBA, pass the capture
            // texture straight into NVENC in zero-copy VRAM (0 ms CSC, full 4:4:4 chroma).
            // When scaled or HDR, `gpu_csc` (`output_bgra = true`) scales/tone-maps to BGRA in VRAM.
            let nvenc_direct_444_ok = if self.hw_yuv444_active
                && self.hw.as_ref().is_some_and(HwEncoder::is_nvenc)
                && input.width == enc_w
                && input.height == enc_h
            {
                let mut src_desc =
                    windows::Win32::Graphics::Direct3D11::D3D11_TEXTURE2D_DESC::default();
                unsafe {
                    input.texture.GetDesc(&mut src_desc);
                }
                matches!(
                    src_desc.Format,
                    windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM
                        | windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM_SRGB
                        | windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_R8G8B8A8_UNORM
                        | windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_R8G8B8A8_UNORM_SRGB
                )
            } else {
                false
            };
            let allow_nvenc_raw_bgra = nvenc_direct_444_ok || nvenc_raw_bgra_env_enabled();
            if allow_nvenc_raw_bgra
                && self.hw.as_ref().is_some_and(HwEncoder::is_nvenc)
                && input.width == enc_w
                && input.height == enc_h
                && !self.nvenc_direct_bgra_failed
            {
                // Raw BGRA is converted inside NVENC; we have not measured that converter's
                // chroma siting, so leave the flags unknown (renderer keeps current behavior).
                self.hw_chroma_siting = ChromaSiting::Unknown;
                // Flush Capture's deferred `CopyResource(&ring_tex, &desktop_tex)` to WDDM before
                // NVENC's separate hardware video engine maps `input.texture` (prevents scanline
                // tearing / uncopied bottom rows).
                unsafe {
                    use windows::core::Interface;
                    if let Ok(mt) = input
                        .device
                        .cast::<windows::Win32::Graphics::Direct3D11::ID3D11Multithread>()
                    {
                        mt.Enter();
                        input.context.Flush();
                        mt.Leave();
                    } else {
                        input.context.Flush();
                    }
                }
                let t_hw = std::time::Instant::now();
                let force_idr = std::mem::take(&mut self.force_next_idr);
                let bgra_res = match self.hw.as_mut() {
                    Some(hw) => hw.encode_dxgi_surface(&input.texture, force_idr),
                    None => Ok(None),
                };
                let hw_us = t_hw.elapsed().as_micros();
                match bgra_res {
                    Ok(Some((bitstream, is_keyframe))) => {
                        self.note_hw_output_emitted();
                        let _ = self.pending_hw_submits.pop_front();
                        if hw_us <= 500_000 {
                            self.last_hw_encode_us = (hw_us as u32).max(1);
                        }
                        self.idr_submitted_since_drop |= force_idr;
                        self.last_d3d11_surface = Some(input.texture.clone());
                        if let Some(pkt) =
                            self.filter_hw_output_prefixed(bitstream, is_keyframe, enc_w, enc_h, true)
                        {
                            return Ok(Some(pkt));
                        }
                        return self.poll_pending_encoded();
                    }
                    Ok(None) => {
                        if self.has_pending_hw_output() {
                            if self.pending_hw_submits.len() >= 4 {
                                self.pending_hw_submits.pop_front();
                            }
                            self.pending_hw_submits.push_back(t_hw);
                        }
                        self.last_d3d11_surface = Some(input.texture.clone());
                        self.force_next_idr |= force_idr;
                        return Ok(None);
                    }
                    Err(err) => {
                        tracing::warn!(
                            "NVENC Direct BGRA input unavailable ({err}); using D3D11VideoProcessor NV12"
                        );
                        self.nvenc_direct_bgra_failed = true;
                        self.force_next_idr |= force_idr;
                    }
                }
            }
            // The NV12 for this frame comes from the VideoProcessor CSC; use its one-time
            // measured chroma siting (Unknown if the probe could not classify the driver).
            self.hw_chroma_siting = self
                .gpu_csc
                .as_ref()
                .map_or(ChromaSiting::Unknown, |csc| csc.chroma_siting());
            let t_csc = std::time::Instant::now();
            let csc_res = match self.gpu_csc.as_mut() {
                Some(csc) => csc.convert(&input.texture, input.sdr_white_scale).and_then(|tex| {
                    if !uses_d3d_surfaces {
                        csc.read_nv12_to_cpu(&tex, &mut self.nv12)?;
                    }
                    Ok(tex)
                }),
                None => Err("GPU CSC missing".into()),
            };
            let csc_us = t_csc.elapsed().as_micros();

            match csc_res {
                Ok(nv12_tex) => {
                    let t_hw = std::time::Instant::now();
                    let force_idr = std::mem::take(&mut self.force_next_idr);
                    let enc_res = match self.hw.as_mut() {
                        Some(hw) if uses_d3d_surfaces => {
                            hw.encode_dxgi_surface(&nv12_tex, force_idr)
                        }
                        Some(hw) => hw.encode_nv12(&self.nv12, force_idr),
                        None => Ok(None),
                    };
                    let hw_us = t_hw.elapsed().as_micros();
                    if self.frames_since_reconfig % 60 == 1 {
                        tracing::info!(
                            "GPU pipeline split ({enc_w}x{enc_h}): csc={:.1}ms hw_submit={:.1}ms",
                            csc_us as f64 / 1000.0,
                            hw_us as f64 / 1000.0
                        );
                    }
                    match enc_res {
                        Ok(Some((bitstream, is_keyframe))) => {
                            self.note_hw_output_emitted();
                            let _ = self.pending_hw_submits.pop_front();
                            let total_gpu_us = csc_us.saturating_add(hw_us);
                            if total_gpu_us <= 500_000 {
                                self.last_hw_encode_us = (total_gpu_us as u32).max(1);
                            }
                            self.idr_submitted_since_drop |= force_idr;
                            self.last_d3d11_surface = Some(nv12_tex.clone());
                            let (out_w, out_h) = self.h264_dims;
                            if let Some(pkt) =
                                self.filter_hw_output_prefixed(bitstream, is_keyframe, out_w, out_h, true)
                            {
                                return Ok(Some(pkt));
                            }
                            return self.poll_pending_encoded();
                        }
                        Ok(None) => {
                            if self.has_pending_hw_output() {
                                if self.pending_hw_submits.len() >= 4 {
                                    self.pending_hw_submits.pop_front();
                                }
                                self.pending_hw_submits.push_back(t_csc);
                            }
                            if let Ok(Some(polled)) = self.poll_pending_encoded() {
                                self.note_hw_output_emitted();
                                self.last_d3d11_surface = Some(nv12_tex.clone());
                                return Ok(Some(polled));
                            }
                            self.consecutive_empty_hw_submits =
                                self.consecutive_empty_hw_submits.saturating_add(1);
                            let silent_dur = self
                                .last_hw_output_at
                                .map_or(std::time::Duration::ZERO, |t| t.elapsed());
                            // Require BOTH >=90 unharvested submits AND >=2.5 s of true wall-clock
                            // hardware output silence (matching RustDesk / Sunshine QoS watchdogs)
                            // so async 4K frames harvested by `poll_pending_encoded()` never kill HEVC!
                            if self.consecutive_empty_hw_submits >= 90
                                && silent_dur >= std::time::Duration::from_millis(2_500)
                            {
                                tracing::warn!(
                                    "hardware {} encoder produced 0 packets across {} submits ({:.2}s); stepping down",
                                    self.active_codec.label(),
                                    self.consecutive_empty_hw_submits,
                                    silent_dur.as_secs_f64()
                                );
                                self.consecutive_empty_hw_submits = 0;
                                self.hw = None;
                                self.last_hw_encode_us = 0;
                                self.pending_hw_submits.clear();
                                self.last_d3d11_surface = None;
                                self.force_next_idr = true;
                                if self.active_codec == VideoCodec::Hevc {
                                    self.hevc_failed = true;
                                    self.active_codec = VideoCodec::H264;
                                    return Ok(None);
                                }
                                self.hw_health.on_all_hw_backends_failed();
                                self.hw_retry_after = Some(
                                    std::time::Instant::now() + std::time::Duration::from_secs(3),
                                );
                            } else {
                                if self.has_pending_hw_output() {
                                    self.idr_submitted_since_drop |= force_idr;
                                } else {
                                    self.force_next_idr |= force_idr;
                                }
                                self.last_d3d11_surface = Some(nv12_tex.clone());
                                return Ok(None);
                            }
                        }
                        Err(err) => {
                            let was_nvenc = self.hw.as_ref().is_some_and(HwEncoder::is_nvenc);
                            let was_amf = self.hw.as_ref().is_some_and(HwEncoder::is_amf);
                            let was_vpl = self.hw.as_ref().is_some_and(HwEncoder::is_vpl);
                            self.hw = None;
                            self.last_hw_encode_us = 0;
                            self.pending_hw_submits.clear();
                            self.last_d3d11_surface = None;
                            self.force_next_idr = true;
                            if was_nvenc && self.hw_mft_recoveries >= 2 {
                                tracing::warn!(
                                    "NVENC Direct encode failed 3x ({err}); falling back to Media Foundation MFT"
                                );
                                self.nvenc_failed_device_key =
                                    Some(windows::core::Interface::as_raw(&input.device) as usize);
                                self.hw_mft_recoveries = 0;
                                return Ok(None);
                            } else if was_amf && self.hw_mft_recoveries >= 2 {
                                tracing::warn!(
                                    "AMD AMF Direct encode failed ({err}); falling back to Media Foundation MFT"
                                );
                                self.amf_failed_device_key =
                                    Some(windows::core::Interface::as_raw(&input.device) as usize);
                                self.hw_mft_recoveries = 0;
                                return Ok(None);
                            } else if was_vpl && self.hw_mft_recoveries >= 2 {
                                tracing::warn!(
                                    "Intel oneVPL Direct encode failed ({err}); falling back to Media Foundation MFT"
                                );
                                self.vpl_failed_device_key =
                                    Some(windows::core::Interface::as_raw(&input.device) as usize);
                                self.gpu_csc = None;
                                self.hw_mft_recoveries = 0;
                                return Ok(None);
                            } else if self.hw_mft_recoveries < 3 {
                                self.hw_mft_recoveries += 1;
                                self.gpu_csc = None;
                                tracing::warn!(
                                    "GPU MFT encode stalled/failed ({err}); resetting hardware session ({}/3)",
                                    self.hw_mft_recoveries
                                );
                                return Ok(None);
                            } else {
                                tracing::warn!(
                                    "GPU H.264 encode failed repeatedly ({err}); cooling down HW for 2s"
                                );
                                self.hw_retry_after = Some(
                                    std::time::Instant::now() + std::time::Duration::from_secs(2),
                                );
                                self.hw_mft_recoveries = 0;
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        "D3D11VideoProcessor convert failed ({err}); resetting GPU CSC (2s cooldown)"
                    );
                    self.gpu_csc = None;
                    self.hw = None;
                    self.last_hw_encode_us = 0;
                    self.pending_hw_submits.clear();
                    self.last_d3d11_surface = None;
                    self.gpu_csc_failed = true;
                    self.hw_retry_after =
                        Some(std::time::Instant::now() + std::time::Duration::from_secs(2));
                    self.force_next_idr = true;
                }
            }
        }

        let bgra = fallback_bgra()?;
        self.encode_bgra(input.width, input.height, bgra)
    }

    pub fn encode_bgra(
        &mut self,
        width: u32,
        height: u32,
        bgra: &[u8],
    ) -> Result<Option<EncodedVideoFrame>, CodecError> {
        let even_w = width & !1;
        let even_h = height & !1;
        if even_w == 0 || even_h == 0 || bgra.len() < (width as usize) * (even_h as usize) * 4 {
            return Err(CodecError::InvalidDimensions(width, height));
        }

        if self.yuv444 {
            return self
                .encode_yuv444_tiles(width as usize, even_w, even_h, bgra)
                .map(Some);
        }

        // This path feeds hardware encoders from CPU-converted NV12 (`bgra_to_nv12_area_scaled`,
        // a 2x2 box average) or from non-Windows encoders. Neither is covered by the Windows
        // VideoProcessor self-test, so leave the siting flags unknown = renderer status quo.
        self.hw_chroma_siting = ChromaSiting::Unknown;

        #[allow(unused_mut)]
        let mut force_idr = std::mem::take(&mut self.force_next_idr);

        #[cfg(target_os = "windows")]
        {
            let (hw_w, hw_h) = fit_within(width, height, self.max_output.0, self.max_output.1);
            if self.ensure_hardware_cpu(hw_w, hw_h) && self.hw.is_some() {
                let t_cpu_hw = std::time::Instant::now();
                let (ew, eh) = (hw_w as usize, hw_h as usize);
                self.nv12.resize(ew * eh + ew * (eh / 2), 0);
                bgra_to_nv12_area_scaled(
                    bgra,
                    width as usize,
                    even_h as usize,
                    ew,
                    eh,
                    &mut self.nv12,
                );
                let result = match self.hw.as_mut() {
                    Some(hw) => hw.encode_nv12(&self.nv12, force_idr),
                    None => Ok(None),
                };
                let cpu_hw_us = t_cpu_hw.elapsed().as_micros();
                match result {
                    Ok(Some((bitstream, is_keyframe))) => {
                        let _ = self.pending_hw_submits.pop_front();
                        if cpu_hw_us <= 500_000 {
                            self.last_hw_encode_us = (cpu_hw_us as u32).max(1);
                        }
                        self.idr_submitted_since_drop |= force_idr;
                        if let Some(pkt) =
                            self.filter_hw_output_prefixed(bitstream, is_keyframe, hw_w, hw_h, false)
                        {
                            return Ok(Some(pkt));
                        }
                        return self.poll_pending_encoded();
                    }
                    Ok(None) => {
                        if self.has_pending_hw_output() {
                            if self.pending_hw_submits.len() >= 4 {
                                self.pending_hw_submits.pop_front();
                            }
                            self.pending_hw_submits.push_back(t_cpu_hw);
                        }
                        self.force_next_idr |= force_idr;
                        return Ok(None);
                    }
                    Err(err) => {
                        tracing::warn!(
                            "hardware H.264 encoder failed ({err}); falling back to OpenH264 1080p"
                        );
                        self.hw = None;
                        self.last_hw_encode_us = 0;
                        self.pending_hw_submits.clear();
                        self.hw_retry_after =
                            Some(std::time::Instant::now() + std::time::Duration::from_secs(2));
                        force_idr = true;
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            let (hw_w, hw_h) = fit_within(width, height, self.max_output.0, self.max_output.1);
            let hw_allowed = !self.force_openh264
                && hardware_encoding_allowed()
                && self
                    .hw_retry_after
                    .is_none_or(|until| std::time::Instant::now() >= until);
            if hw_allowed {
                self.hw_retry_after = None;
                if self.ensure_vt_encoder(hw_w, hw_h, false, false) {
                    force_idr = true;
                }

                if self.vt_hw.is_some() {
                    let (ew, eh) = (hw_w as usize, hw_h as usize);
                    self.nv12.resize(ew * eh + ew * (eh / 2), 0);
                    bgra_to_nv12_area_scaled(
                        bgra,
                        width as usize,
                        even_h as usize,
                        ew,
                        eh,
                        &mut self.nv12,
                    );
                    let enc_res = self
                        .vt_hw
                        .as_mut()
                        .unwrap()
                        .encode_nv12(&self.nv12, force_idr);
                    match enc_res {
                        Ok(Some((bitstream, is_keyframe))) => {
                            self.idr_submitted_since_drop |= force_idr;
                            self.note_vt_output_health(is_keyframe);
                            return Ok(self.filter_hw_output_prefixed(
                                bitstream,
                                is_keyframe,
                                hw_w,
                                hw_h,
                                self.vt_bt709,
                            ));
                        }
                        Ok(None) => {
                            if self.has_pending_hw_output() {
                                self.idr_submitted_since_drop |= force_idr;
                            } else {
                                self.force_next_idr |= force_idr;
                            }
                            return Ok(None);
                        }
                        Err(err) => {
                            self.handle_vt_encode_error("BGRA/NV12 encode", &err);
                            force_idr = true;
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "linux")]
        {
            let (hw_w, hw_h) = fit_within(width, height, self.max_output.0, self.max_output.1);
            let hw_allowed = !self.force_openh264
                && hardware_encoding_allowed()
                && self
                    .hw_retry_after
                    .is_none_or(|until| std::time::Instant::now() >= until);
            if hw_allowed {
                self.hw_retry_after = None;
                let want_codec = if self.av1_requested && !self.av1_failed {
                    VideoCodec::Av1
                } else if self.hevc_requested && !self.hevc_failed {
                    VideoCodec::Hevc
                } else {
                    VideoCodec::H264
                };
                if self.gst_hw.is_none()
                    || self.h264_dims != (hw_w, hw_h)
                    || self.active_codec != want_codec
                {
                    self.gst_hw = None;
                    let mut chosen_codec = want_codec;
                    let mut open_res = linux_hw::GstHwEncoder::open(
                        hw_w,
                        hw_h,
                        self.target_bitrate_kbps,
                        u32::from(self.target_fps),
                        chosen_codec,
                    );
                    if let Err(ref av1_err) = open_res {
                        if chosen_codec == VideoCodec::Av1 {
                            tracing::warn!(
                                "Linux VAAPI/NVENC AV1 unavailable ({av1_err}); stepping down to HEVC/H.264 HW"
                            );
                            self.av1_failed = true;
                            chosen_codec = if self.hevc_requested && !self.hevc_failed {
                                VideoCodec::Hevc
                            } else {
                                VideoCodec::H264
                            };
                            open_res = linux_hw::GstHwEncoder::open(
                                hw_w,
                                hw_h,
                                self.target_bitrate_kbps,
                                u32::from(self.target_fps),
                                chosen_codec,
                            );
                        }
                    }
                    if let Err(ref hevc_err) = open_res {
                        if chosen_codec == VideoCodec::Hevc {
                            tracing::warn!(
                                "Linux VAAPI/NVENC HEVC unavailable ({hevc_err}); stepping down to H.264 HW"
                            );
                            self.hevc_failed = true;
                            chosen_codec = VideoCodec::H264;
                            open_res = linux_hw::GstHwEncoder::open(
                                hw_w,
                                hw_h,
                                self.target_bitrate_kbps,
                                u32::from(self.target_fps),
                                chosen_codec,
                            );
                        }
                    }
                    match open_res {
                        Ok(enc) => {
                            self.backend = enc.name().to_string();
                            self.active_codec = chosen_codec;
                            self.h264_dims = (hw_w, hw_h);
                            self.h264_fps = self.target_fps;
                            self.h264_bitrate_kbps = self.target_bitrate_kbps;
                            self.frames_since_reconfig = 0;
                            self.gst_hw = Some(enc);
                            force_idr = true;
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Linux VAAPI/NVENC hardware encoder unavailable ({err}); using OpenH264"
                            );
                            self.hw_retry_after =
                                Some(std::time::Instant::now() + std::time::Duration::from_secs(10));
                        }
                    }
                } else {
                    if self.significant_bitrate_shift() {
                        if let Some(gst) = self.gst_hw.as_mut() {
                            if gst.set_bitrate(self.target_bitrate_kbps) {
                                self.h264_bitrate_kbps = self.target_bitrate_kbps;
                            }
                        }
                    }
                    self.frames_since_reconfig = self.frames_since_reconfig.saturating_add(1);
                }

                if self.gst_hw.is_some() {
                    let (ew, eh) = (hw_w as usize, hw_h as usize);
                    self.nv12.resize(ew * eh + ew * (eh / 2), 0);
                    bgra_to_nv12_area_scaled(
                        bgra,
                        width as usize,
                        even_h as usize,
                        ew,
                        eh,
                        &mut self.nv12,
                    );
                    let enc_res = self
                        .gst_hw
                        .as_mut()
                        .unwrap()
                        .encode_nv12(&self.nv12, force_idr);
                    match enc_res {
                        Ok(Some((bitstream, is_keyframe))) => {
                            if force_idr && !is_keyframe {
                                // Hardware encoder ignored downstream `GstForceKeyUnit` (or
                                // drained a stale pre-switch P-frame). Reopen the pipeline once
                                // right now so the VERY FIRST frame after monitor switch / loss
                                // recovery is guaranteed to be a genuine `VPS+SPS+PPS+IDR`!
                                tracing::info!(
                                    "Linux GStreamer {} returned non-IDR on keyframe request; reopening pipeline for clean IDR",
                                    self.active_codec.label()
                                );
                                self.gst_hw = None;
                                match linux_hw::GstHwEncoder::open(
                                    hw_w,
                                    hw_h,
                                    self.target_bitrate_kbps,
                                    u32::from(self.target_fps),
                                    self.active_codec,
                                ) {
                                    Ok(mut fresh) => {
                                        self.backend = fresh.name().to_string();
                                        self.frames_since_reconfig = 0;
                                        match fresh.encode_nv12(&self.nv12, true) {
                                            Ok(Some((idr_bs, idr_kf))) => {
                                                self.gst_hw = Some(fresh);
                                                self.gst_empty_submits = 0;
                                                self.idr_submitted_since_drop |= idr_kf;
                                                if !idr_kf {
                                                    self.force_next_idr = true;
                                                }
                                                return Ok(self.filter_hw_output_prefixed(
                                                    idr_bs, idr_kf, hw_w, hw_h, false,
                                                ));
                                            }
                                            Ok(None) => {
                                                self.gst_hw = Some(fresh);
                                                self.force_next_idr = true;
                                                return Ok(None);
                                            }
                                            Err(err) => {
                                                tracing::warn!(
                                                    "Linux GStreamer {} reopen encode failed ({err})",
                                                    self.active_codec.label()
                                                );
                                                self.force_next_idr = true;
                                                return Ok(None);
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            "Linux GStreamer {} reopen failed ({err})",
                                            self.active_codec.label()
                                        );
                                        self.force_next_idr = true;
                                        return Ok(None);
                                    }
                                }
                            }
                            self.gst_empty_submits = 0;
                            self.idr_submitted_since_drop |= force_idr;
                            return Ok(self.filter_hw_output_prefixed(
                                bitstream,
                                is_keyframe,
                                hw_w,
                                hw_h,
                                false,
                            ));
                        }
                        Ok(None) => {
                            self.gst_empty_submits = self.gst_empty_submits.saturating_add(1);
                            if self.gst_empty_submits >= 10 {
                                tracing::warn!(
                                    "Linux GStreamer {} hardware encoder produced 0 frames across {} submits; stepping down",
                                    self.active_codec.label(),
                                    self.gst_empty_submits
                                );
                                self.gst_hw = None;
                                self.gst_empty_submits = 0;
                                if self.active_codec == VideoCodec::Hevc {
                                    // Step down cleanly to H.264 HW on the next frame instead of
                                    // encoding a spurious OpenH264 frame that clamps tier to 1080p!
                                    self.hevc_failed = true;
                                    self.force_next_idr = true;
                                    return Ok(None);
                                }
                                self.hw_retry_after = Some(
                                    std::time::Instant::now()
                                        + std::time::Duration::from_secs(15),
                                );
                                force_idr = true;
                            } else {
                                self.force_next_idr |= force_idr;
                                return Ok(None);
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Linux VAAPI/NVENC {} encode failed ({err}); stepping down",
                                self.active_codec.label()
                            );
                            self.gst_hw = None;
                            self.gst_empty_submits = 0;
                            if self.active_codec == VideoCodec::Hevc {
                                self.hevc_failed = true;
                                self.force_next_idr = true;
                                return Ok(None);
                            }
                            self.hw_retry_after =
                                Some(std::time::Instant::now() + std::time::Duration::from_secs(5));
                            force_idr = true;
                        }
                    }
                }
            }
        }

        // OpenH264 CPU fallback tier: always clamp output dimensions to <= 1920x1080 (preserving
        // aspect ratio without altering the Host's real desktop resolution) so 2K/4K desktops run
        // smoothly at 30-60 FPS and never trip OpenH264's 36,864-macroblock ceiling (`dsInvalidArgument`).
        let sw_max_w = self.max_output.0.min(OPENH264_FALLBACK_MAX_DIMS.0);
        let sw_max_h = self.max_output.1.min(OPENH264_FALLBACK_MAX_DIMS.1);
        let (sw_w, sw_h) = fit_within(width, height, sw_max_w, sw_max_h);
        self.ensure_openh264_software(sw_w, sw_h)?;
        let (ew, eh) = (sw_w as usize, sw_h as usize);
        self.i420_y.resize(ew * eh, 0);
        self.i420_u.resize((ew / 2) * (eh / 2), 0);
        self.i420_v.resize((ew / 2) * (eh / 2), 0);
        bgra_to_i420_area_scaled(
            bgra,
            width as usize,
            even_h as usize,
            ew,
            eh,
            &mut self.i420_y,
            &mut self.i420_u,
            &mut self.i420_v,
        );
        Ok(Some(self.encode_cached_openh264(force_idr)?))
    }

    fn encode_cached_openh264(&mut self, force_idr: bool) -> Result<EncodedVideoFrame, CodecError> {
        let (enc_w, enc_h) = self.h264_dims;
        let (ew, eh) = (enc_w as usize, enc_h as usize);
        let yuv_buf = YUVSlices::new(
            (
                &self.i420_y[..ew * eh],
                &self.i420_u[..(ew / 2) * (eh / 2)],
                &self.i420_v[..(ew / 2) * (eh / 2)],
            ),
            (ew, eh),
            (ew, ew / 2, ew / 2),
        );

        let force_sw =
            std::mem::take(&mut self.force_next_idr) || force_idr || self.discard_until_idr;
        let encoder = self.h264.as_mut().expect("OpenH264 encoder initialized");
        if force_sw {
            encoder.force_intra_frame();
        }
        let bitstream = encoder.encode(&yuv_buf)?;
        let ft = bitstream.frame_type();
        let is_keyframe = matches!(ft, FrameType::IDR | FrameType::I);

        let mut out = Vec::with_capacity(CODEC_HEADER_LEN + 32 * 1024);
        out.push(CODEC_TAG_H264_I420);
        // `bgra_to_*_420` averages each 2x2 RGB block before converting, which is exactly
        // center-sited chroma. This is a known siting even without a GPU probe.
        let mut flags = CODEC_FLAG_SITING_KNOWN;
        if is_keyframe {
            flags |= CODEC_FLAG_KEYFRAME;
        }
        out.push(flags);
        out.extend_from_slice(&enc_w.to_be_bytes());
        out.extend_from_slice(&enc_h.to_be_bytes());
        bitstream.write_vec(&mut out);
        if is_keyframe {
            self.discard_until_idr = false;
            self.idr_submitted_since_drop = false;
        }

        Ok(EncodedVideoFrame {
            is_keyframe,
            is_yuv444: false,
            width: enc_w,
            height: enc_h,
            payload: Bytes::from(out),
        })
    }

    /// Re-encodes the most recent H.264 frame already resident in encoder memory (`D3D11 NV12`,
    /// CPU `NV12`, or `I420`) without holding a full desktop `BGRA` copy on the presenter thread.
    pub fn reencode_last_frame(&mut self) -> Result<Option<EncodedVideoFrame>, CodecError> {
        if self.yuv444 && !self.hw_yuv444_active {
            return Ok(None);
        }
        #[cfg(target_os = "windows")]
        if let Some(hw) = self.hw.as_mut() {
            let uses_d3d = hw.uses_d3d11_surfaces();
            let nv12_tex = if uses_d3d {
                self.last_d3d11_surface
                    .clone()
                    .or_else(|| self.gpu_csc.as_ref().and_then(|c| c.last_output()))
            } else {
                None
            };
            if uses_d3d && nv12_tex.is_none() {
                return Ok(None);
            }
            if !uses_d3d && self.nv12.is_empty() {
                return Ok(None);
            }
            if self.h264_dims.0 < 2 || self.h264_dims.1 < 2 {
                return Ok(None);
            }
            let force_idr = std::mem::take(&mut self.force_next_idr);
            let enc_res = if let Some(ref tex) = nv12_tex {
                hw.reencode_last_dxgi_surface(tex, force_idr)
            } else {
                hw.encode_nv12(&self.nv12, force_idr)
            };
            match enc_res {
                Ok(Some((bitstream, is_keyframe))) => {
                    self.note_hw_output_emitted();
                    self.idr_submitted_since_drop |= force_idr;
                    let (w, h, bt709) = (self.h264_dims.0, self.h264_dims.1, self.hw_bt709);
                    if let Some(pkt) =
                        self.filter_hw_output_prefixed(bitstream, is_keyframe, w, h, bt709)
                    {
                        return Ok(Some(pkt));
                    }
                    return self.poll_pending_encoded();
                }
                Ok(None) => {
                    if self.has_pending_hw_output() {
                        self.idr_submitted_since_drop |= force_idr;
                    } else {
                        self.force_next_idr |= force_idr;
                    }
                    return Ok(None);
                }
                Err(err) => {
                    let was_nvenc = self.hw.as_ref().is_some_and(HwEncoder::is_nvenc);
                    let was_amf = self.hw.as_ref().is_some_and(HwEncoder::is_amf);
                    let failed_dev = self.hw_device_key;
                    self.hw = None;
                    self.last_d3d11_surface = None;
                    self.force_next_idr = true;
                    if was_nvenc && self.hw_mft_recoveries >= 2 {
                        tracing::warn!("NVENC Direct reencode failed 3x ({err}); falling back to MFT");
                        self.nvenc_failed_device_key = (failed_dev != 0).then_some(failed_dev);
                        self.hw_mft_recoveries = 0;
                    } else if was_amf && self.hw_mft_recoveries >= 2 {
                        tracing::warn!("AMD AMF Direct reencode failed ({err}); falling back to MFT");
                        self.amf_failed_device_key = (failed_dev != 0).then_some(failed_dev);
                        self.hw_mft_recoveries = 0;
                    } else if self.hw_mft_recoveries < 3 {
                        self.hw_mft_recoveries += 1;
                        self.gpu_csc = None;
                        tracing::warn!(
                            "hardware reencode stalled/failed ({err}); resetting MFT session ({}/3)",
                            self.hw_mft_recoveries
                        );
                    } else {
                        tracing::warn!("hardware reencode failed repeatedly ({err}); cooling down HW for 2s");
                        self.hw_retry_after =
                            Some(std::time::Instant::now() + std::time::Duration::from_secs(2));
                        self.hw_mft_recoveries = 0;
                    }
                    return Ok(None);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if self.sharpness_boost && !self.last_mac_pb_is_current {
                return Ok(None);
            }
            if self.vt_hw.is_none() && !self.force_openh264 && hardware_encoding_allowed() {
                if let Some(ref pb) = self.last_mac_pb {
                    let (pw, ph) = pb.dims();
                    let pbt = pb.bt709();
                    let _ = self.ensure_vt_encoder(pw, ph, pbt, self.vt_p3);
                }
            }
            if let Some(vt) = self.vt_hw.as_mut() {
                if self.h264_dims.0 >= 2 && self.h264_dims.1 >= 2 {
                    let force_idr = std::mem::take(&mut self.force_next_idr);
                    let (w, h, bt709) = (self.h264_dims.0, self.h264_dims.1, self.vt_bt709);
                    let enc_res = if let Some(ref pb) = self.last_mac_pb {
                        if pb.dims() == (w, h) && pb.bt709() == bt709 {
                            unsafe { vt.encode_cv_pixel_buffer_async(pb.as_ptr(), force_idr) }
                        } else if !self.nv12.is_empty() {
                            vt.encode_nv12(&self.nv12, force_idr)
                        } else {
                            return Ok(None);
                        }
                    } else if !self.nv12.is_empty() {
                        vt.encode_nv12(&self.nv12, force_idr)
                    } else {
                        return Ok(None);
                    };
                    match enc_res {
                        Ok(Some((bitstream, is_kf))) => {
                            self.idr_submitted_since_drop |= force_idr;
                            if let Some(pkt) =
                                self.filter_hw_output_prefixed(bitstream, is_kf, w, h, bt709)
                            {
                                return Ok(Some(pkt));
                            }
                            return self.poll_pending_encoded();
                        }
                        Ok(None) => {
                            if self.has_pending_hw_output() {
                                self.idr_submitted_since_drop |= force_idr;
                            } else {
                                self.force_next_idr |= force_idr;
                            }
                            return Ok(None);
                        }
                        Err(err) => {
                            self.handle_vt_encode_error("reencode", &err);
                            return Ok(None);
                        }
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        if self.gst_hw.is_some()
            && !self.nv12.is_empty()
            && self.h264_dims.0 >= 2
            && self.h264_dims.1 >= 2
        {
            let (w, h) = self.h264_dims;
            let force_idr = std::mem::take(&mut self.force_next_idr);
            let enc_res = self
                .gst_hw
                .as_mut()
                .unwrap()
                .encode_nv12(&self.nv12, force_idr);
            if let Ok(Some((bitstream, is_kf))) = enc_res {
                if force_idr && !is_kf {
                    tracing::info!(
                        "Linux GStreamer {} reencode returned non-IDR on keyframe request; reopening pipeline for clean IDR",
                        self.active_codec.label()
                    );
                    self.gst_hw = None;
                    if let Ok(mut fresh) = linux_hw::GstHwEncoder::open(
                        w,
                        h,
                        self.target_bitrate_kbps,
                        u32::from(self.target_fps),
                        self.active_codec,
                    ) {
                        self.backend = fresh.name().to_string();
                        self.frames_since_reconfig = 0;
                        match fresh.encode_nv12(&self.nv12, true) {
                            Ok(Some((idr_bs, idr_kf))) => {
                                self.gst_hw = Some(fresh);
                                if !idr_kf {
                                    self.force_next_idr = true;
                                }
                                return Ok(self.filter_hw_output_prefixed(idr_bs, idr_kf, w, h, false));
                            }
                            Ok(None) => {
                                self.gst_hw = Some(fresh);
                                self.force_next_idr = true;
                                return Ok(None);
                            }
                            Err(_) => {
                                self.force_next_idr = true;
                                return Ok(None);
                            }
                        }
                    }
                    self.force_next_idr = true;
                    return Ok(None);
                }
                return Ok(self.filter_hw_output_prefixed(bitstream, is_kf, w, h, false));
            } else if force_idr {
                self.force_next_idr = true;
            }
        }
        if self.h264.is_some() && self.h264_dims.0 >= 2 && self.h264_dims.1 >= 2 {
            let (ew, eh) = (self.h264_dims.0 as usize, self.h264_dims.1 as usize);
            if self.i420_y.len() >= ew * eh
                && self.i420_u.len() >= (ew / 2) * (eh / 2)
                && self.i420_v.len() >= (ew / 2) * (eh / 2)
            {
                return self.encode_cached_openh264(false).map(Some);
            }
        }
        Ok(None)
    }

    /// True when an async hardware encoder currently holds an in-flight frame whose bitstream has
    /// not been harvested yet (prevents `force_keyframe` loops from double-submitting 4K IDRs).
    pub fn has_pending_hw_output(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            return (!self.yuv444 || self.hw_yuv444_active)
                && self.hw.as_ref().is_some_and(HwEncoder::has_pending_output);
        }
        #[cfg(target_os = "macos")]
        {
            return !self.yuv444
                && self
                    .vt_hw
                    .as_ref()
                    .is_some_and(videotoolbox::VtEncoder::has_pending_output);
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            false
        }
    }

    /// Drains any pending hardware encoder output (e.g. a 4K keyframe or final P-frame that
    /// completed asynchronously on the GPU).
    pub fn poll_pending_encoded(&mut self) -> Result<Option<EncodedVideoFrame>, CodecError> {
        #[cfg(target_os = "windows")]
        if !self.yuv444 || self.hw_yuv444_active {
            let (w, h, bt709) = (self.h264_dims.0, self.h264_dims.1, self.hw_bt709);
            loop {
                let polled = match self.hw.as_mut() {
                    Some(hw) => hw.poll_pending(),
                    None => return Ok(None),
                };
                match polled {
                    Ok(Some((bitstream, is_keyframe))) => {
                        // Crucial fix: reset `consecutive_empty_hw_submits = 0` whenever async
                        // 4K frames finish on the loop-top poll in `presenter.rs`!
                        self.note_hw_output_emitted();
                        if let Some(submitted_at) = self.pending_hw_submits.pop_front() {
                            let gpu_us = submitted_at.elapsed().as_micros();
                            if gpu_us <= 500_000 {
                                self.last_hw_encode_us = (gpu_us as u32).max(1);
                            }
                        }
                        if let Some(pkt) =
                            self.filter_hw_output_prefixed(bitstream, is_keyframe, w, h, bt709)
                        {
                            return Ok(Some(pkt));
                        }
                        // Discarded a stale pre-IDR P-frame; immediately inspect the next item.
                    }
                    Ok(None) => return Ok(None),
                    Err(err) => {
                        tracing::warn!("pending hardware encoder poll failed: {err}");
                        return Ok(None);
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        if !self.yuv444 {
            let (w, h, bt709) = (self.h264_dims.0, self.h264_dims.1, self.vt_bt709);
            loop {
                let polled = match self.vt_hw.as_mut() {
                    Some(vt) => vt.poll_pending(),
                    None => return Ok(None),
                };
                match polled {
                    Ok(Some((bitstream, is_keyframe))) => {
                        self.note_vt_output_health(is_keyframe);
                        if let Some(pkt) =
                            self.filter_hw_output_prefixed(bitstream, is_keyframe, w, h, bt709)
                        {
                            return Ok(Some(pkt));
                        }
                    }
                    Ok(None) => return Ok(None),
                    Err(err) => {
                        self.handle_vt_encode_error("pending poll", &err);
                        return Ok(None);
                    }
                }
            }
        }
        Ok(None)
    }

    /// Monitors genuine steady-state non-IDR GPU encode time on macOS HEVC; if an older Intel
    /// Mac's HEVC block sustains >=120 ms/frame across 6 consecutive P-frames, steps down cleanly
    /// to VideoToolbox H.264 HW (5-12 ms / 60 FPS) without false-triggering on fast T2/AMD HEVC.
    #[cfg(target_os = "macos")]
    fn note_vt_output_health(&mut self, is_keyframe: bool) {
        if self.active_codec != VideoCodec::Hevc || is_keyframe {
            return;
        }
        let gpu_us = self
            .vt_hw
            .as_ref()
            .map(videotoolbox::VtEncoder::last_gpu_encode_us)
            .unwrap_or(0);
        if gpu_us >= 120_000 {
            self.vt_hevc_slow_streak = self.vt_hevc_slow_streak.saturating_add(1);
            if self.vt_hevc_slow_streak >= 6 {
                tracing::warn!(
                    "macOS VideoToolbox HEVC sustained >=120ms/frame (last={}ms); stepping down to VideoToolbox H.264 HW",
                    gpu_us / 1000
                );
                self.hevc_failed = true;
                self.vt_hw = None;
                self.vt_hevc_slow_streak = 0;
                self.hw_retry_after = None;
                self.force_next_idr = true;
                self.discard_until_idr = true;
            }
        } else if gpu_us > 0 {
            self.vt_hevc_slow_streak = 0;
        }
    }

    #[cfg(target_os = "macos")]
    fn handle_vt_encode_error(&mut self, stage: &str, err: &str) {
        if self.active_codec == VideoCodec::Hevc && !self.hevc_failed {
            tracing::warn!(
                "macOS VideoToolbox HEVC {stage} failed/stalled ({err}); stepping down immediately to VideoToolbox H.264 HW"
            );
            self.hevc_failed = true;
            self.vt_hw = None;
            self.vt_hevc_slow_streak = 0;
            self.hw_retry_after = None;
            self.force_next_idr = true;
            self.discard_until_idr = true;
            return;
        }
        tracing::warn!(
            "macOS VideoToolbox {} {stage} failed ({err}); resetting session",
            self.active_codec.label()
        );
        self.vt_hw = None;
        self.vt_hevc_slow_streak = 0;
        self.last_mac_pb = None;
        self.last_mac_pb_at = None;
        self.hw_retry_after = Some(std::time::Instant::now() + std::time::Duration::from_secs(2));
        self.force_next_idr = true;
        self.discard_until_idr = true;
    }

    #[cfg(target_os = "macos")]
    fn ensure_vt_encoder(&mut self, hw_w: u32, hw_h: u32, bt709: bool, p3_primaries: bool) -> bool {
        if self.av1_requested {
            self.av1_failed = true;
        }
        let want_codec = if self.hevc_requested && !self.hevc_failed {
            VideoCodec::Hevc
        } else {
            VideoCodec::H264
        };
        if self.vt_hw.is_none()
            || self.h264_dims != (hw_w, hw_h)
            || self.active_codec != want_codec
            || self.vt_bt709 != bt709
            || self.vt_p3 != p3_primaries
        {
            self.vt_hw = None;
            let mut chosen_codec = want_codec;
            let mut open_res = videotoolbox::VtEncoder::new_with_colorspace(
                hw_w,
                hw_h,
                self.target_bitrate_kbps,
                u32::from(self.target_fps),
                chosen_codec,
                bt709,
                p3_primaries,
            );
            // On older Intel Macs without HEVC hardware silicon, VideoToolbox may fail or open
            // a CPU software HEVC session. Prefer H.264 hardware acceleration (Intel QuickSync /
            // AMD) over software HEVC while keeping native resolution.
            let should_try_h264 = chosen_codec == VideoCodec::Hevc
                && match &open_res {
                    Err(_) => true,
                    Ok(enc) => !enc.is_hardware_accelerated(),
                };
            if should_try_h264 {
                match videotoolbox::VtEncoder::new_with_colorspace(
                    hw_w,
                    hw_h,
                    self.target_bitrate_kbps,
                    u32::from(self.target_fps),
                    VideoCodec::H264,
                    bt709,
                    p3_primaries,
                ) {
                    Ok(h264_enc)
                        if h264_enc.is_hardware_accelerated() || open_res.is_err() =>
                    {
                        self.hevc_failed = true;
                        chosen_codec = VideoCodec::H264;
                        open_res = Ok(h264_enc);
                    }
                    Ok(_) => {}
                    Err(h264_err) => {
                        if open_res.is_err() {
                            self.hevc_failed = true;
                            chosen_codec = VideoCodec::H264;
                            open_res = Err(h264_err);
                        }
                    }
                }
            }
            match open_res {
                Ok(enc) => {
                    self.backend = enc.name().to_string();
                    self.active_codec = chosen_codec;
                    self.h264_dims = (hw_w, hw_h);
                    self.h264_fps = self.target_fps;
                    self.h264_bitrate_kbps = self.target_bitrate_kbps;
                    self.vt_bt709 = bt709;
                    self.vt_p3 = p3_primaries;
                    self.vt_hevc_slow_streak = 0;
                    self.frames_since_reconfig = 0;
                    self.vt_hw = Some(enc);
                    return true;
                }
                Err(err) => {
                    tracing::warn!(
                        "macOS VideoToolbox hardware encoder unavailable ({err}); using OpenH264"
                    );
                    self.hw_retry_after =
                        Some(std::time::Instant::now() + std::time::Duration::from_secs(10));
                }
            }
        } else if self.significant_bitrate_shift() || self.h264_fps != self.target_fps {
            if let Some(vt) = self.vt_hw.as_mut() {
                vt.set_rate(self.target_bitrate_kbps, u32::from(self.target_fps));
            }
            self.h264_bitrate_kbps = self.target_bitrate_kbps;
            self.h264_fps = self.target_fps;
            self.frames_since_reconfig = 0;
        } else {
            self.frames_since_reconfig = self.frames_since_reconfig.saturating_add(1);
        }
        false
    }

    /// Zero-copy macOS VideoToolbox hardware encode ingesting a GPU-resident `CVPixelBufferRef`
    /// straight from ScreenCaptureKit (`'420v'` NV12 or `'BGRA'`), eliminating all CPU pixel
    /// copies, BGRA->I420->NV12 conversions, and per-frame IOSurface allocations.
    #[cfg(target_os = "macos")]
    pub fn encode_mac_pixel_buffer_or_fallback<'a>(
        &mut self,
        input: &MacPixelBufferInput,
        fallback_bgra: impl FnOnce() -> Result<&'a [u8], CodecError>,
    ) -> Result<Option<EncodedVideoFrame>, CodecError> {
        let even_w = input.width & !1;
        let even_h = input.height & !1;
        if even_w == 0 || even_h == 0 {
            return Err(CodecError::InvalidDimensions(input.width, input.height));
        }
        if self.yuv444 {
            let bgra = fallback_bgra()?;
            return self.encode_bgra(input.width, input.height, bgra);
        }
        let hw_allowed = !self.force_openh264
            && hardware_encoding_allowed()
            && !input.pixel_buffer.is_null()
            && self
                .hw_retry_after
                .is_none_or(|until| std::time::Instant::now() >= until);
        if !hw_allowed {
            let bgra = fallback_bgra()?;
            return self.encode_bgra(input.width, input.height, bgra);
        }

        self.hw_retry_after = None;
        let (hw_w, hw_h) = fit_within(even_w, even_h, self.max_output.0, self.max_output.1);
        let mut force_idr = std::mem::take(&mut self.force_next_idr);
        if self.ensure_vt_encoder(hw_w, hw_h, input.bt709, input.color_primaries_p3) {
            force_idr = true;
        }

        if self.vt_hw.is_some() {
            // Keep ZERO ScreenCaptureKit IOSurfaces pinned! Periodically refresh a reusable
            // detached CVPixelBuffer in-place (on IDR, >= 180 ms, or a slowdown >= 32 ms such as a
            // scroll coming to rest) for static-screen `reencode_last_frame()` refinement. The
            // settle frame only runs when this copy holds the last frame, so longer thresholds
            // leave text at motion quality after scrolling stops.
            let now = std::time::Instant::now();
            let tail_slowdown = self
                .last_mac_live_at
                .is_some_and(|t| now.saturating_duration_since(t) >= std::time::Duration::from_millis(32));
            self.last_mac_live_at = Some(now);
            let refresh_detached = force_idr
                || tail_slowdown
                || self.last_mac_pb.is_none()
                || self
                    .last_mac_pb
                    .as_ref()
                    .is_some_and(|p| p.dims() != (hw_w, hw_h) || p.bt709() != input.bt709)
                || self
                    .last_mac_pb_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= std::time::Duration::from_millis(180));
            if refresh_detached {
                let ok = unsafe {
                    videotoolbox::RetainedCvPixelBuffer::copy_from_or_alloc(
                        &mut self.last_mac_pb,
                        input.pixel_buffer,
                        hw_w,
                        hw_h,
                        input.bt709,
                    )
                };
                self.last_mac_pb_at = Some(now);
                self.last_mac_pb_is_current = ok && self.last_mac_pb.is_some();
            } else {
                self.last_mac_pb_is_current = false;
            }
            let enc_res = unsafe {
                self.vt_hw
                    .as_mut()
                    .unwrap()
                    .encode_cv_pixel_buffer_async(input.pixel_buffer, force_idr)
            };
            match enc_res {
                Ok(Some((bitstream, is_keyframe))) => {
                    self.idr_submitted_since_drop |= force_idr;
                    self.note_vt_output_health(is_keyframe);
                    if let Some(pkt) = self.filter_hw_output_prefixed(
                        bitstream,
                        is_keyframe,
                        hw_w,
                        hw_h,
                        self.vt_bt709,
                    ) {
                        return Ok(Some(pkt));
                    }
                    return self.poll_pending_encoded();
                }
                Ok(None) => {
                    if self.has_pending_hw_output() {
                        self.idr_submitted_since_drop |= force_idr;
                    } else {
                        self.force_next_idr |= force_idr;
                    }
                    return Ok(None);
                }
                Err(err) => {
                    let stepped_down_to_h264 = self.active_codec == VideoCodec::Hevc && !self.hevc_failed;
                    self.handle_vt_encode_error("zero-copy encode", &err);
                    if stepped_down_to_h264 {
                        // Retry immediately on VideoToolbox H.264 HW on the next frame without
                        // dropping to CPU BGRA/OpenH264.
                        return Ok(None);
                    }
                }
            }
        }

        let bgra = fallback_bgra()?;
        self.encode_bgra(input.width, input.height, bgra)
    }

    fn encode_yuv444_tiles(
        &mut self,
        src_stride_px: usize,
        even_w: u32,
        even_h: u32,
        bgra: &[u8],
    ) -> Result<EncodedVideoFrame, CodecError> {
        if self.tile_w != even_w || self.tile_h != even_h {
            let len = (even_w * even_h) as usize;
            self.tile_w = even_w;
            self.tile_h = even_h;
            self.ref_y = vec![0u8; len];
            self.ref_u = vec![128u8; len];
            self.ref_v = vec![128u8; len];
            self.force_next_idr = true;
        }

        let is_keyframe = self.force_next_idr;
        self.force_next_idr = false;

        let (curr_y, curr_u, curr_v) =
            bgra_to_yuv444_bt709(bgra, src_stride_px, even_w as usize, even_h as usize);

        let tiles_x = (even_w as usize).div_ceil(TILE_DIM);
        let tiles_y = (even_h as usize).div_ceil(TILE_DIM);
        let refresh_col = if tiles_x > 0 {
            (self.frame_counter as usize) % tiles_x
        } else {
            0
        };
        self.frame_counter = self.frame_counter.wrapping_add(1);

        let mut raw_stream = BytesMut::with_capacity(64 * 1024);
        let mut changed_tiles = Vec::new();

        for ty in 0..tiles_y {
            for tx in 0..tiles_x {
                let changed = is_keyframe
                    || tx == refresh_col
                    || tile_differs(&curr_y, &self.ref_y, even_w as usize, even_h as usize, tx, ty)
                    || tile_differs(&curr_u, &self.ref_u, even_w as usize, even_h as usize, tx, ty)
                    || tile_differs(&curr_v, &self.ref_v, even_w as usize, even_h as usize, tx, ty);
                if changed {
                    changed_tiles.push((tx as u16, ty as u16));
                }
            }
        }

        raw_stream.put_u32(changed_tiles.len() as u32);
        for &(tx, ty) in &changed_tiles {
            raw_stream.put_u16(tx);
            raw_stream.put_u16(ty);
            copy_tile(&curr_y, &mut self.ref_y, even_w as usize, even_h as usize, tx as usize, ty as usize, &mut raw_stream);
            copy_tile(&curr_u, &mut self.ref_u, even_w as usize, even_h as usize, tx as usize, ty as usize, &mut raw_stream);
            copy_tile(&curr_v, &mut self.ref_v, even_w as usize, even_h as usize, tx as usize, ty as usize, &mut raw_stream);
        }

        let compressed = lz4_flex::compress_prepend_size(&raw_stream);
        let mut packet = BytesMut::with_capacity(CODEC_HEADER_LEN + compressed.len());
        packet.put_u8(CODEC_TAG_TILE_YUV444);
        packet.put_u8(if is_keyframe { CODEC_FLAG_KEYFRAME } else { 0 });
        packet.put_u32(even_w);
        packet.put_u32(even_h);
        packet.extend_from_slice(&compressed);

        Ok(EncodedVideoFrame {
            is_keyframe,
            is_yuv444: true,
            width: even_w,
            height: even_h,
            payload: packet.freeze(),
        })
    }
}

/// Wraps an Annex-B H.264/HEVC access unit in the AetherDesk codec packet header.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn wrap_h264_packet(
    width: u32,
    height: u32,
    bitstream: &[u8],
    is_keyframe: bool,
    bt709: bool,
    codec: VideoCodec,
    is_yuv444: bool,
    chroma_siting: ChromaSiting,
) -> EncodedVideoFrame {
    let mut flags = 0u8;
    if is_keyframe {
        flags |= CODEC_FLAG_KEYFRAME;
    }
    if bt709 {
        flags |= CODEC_FLAG_BT709;
    }
    // 4:4:4 has no subsampled chroma siting; leave both bits clear so renderers keep 0 offset.
    if !is_yuv444 {
        flags |= chroma_siting.to_flags();
    }
    let mut out = Vec::with_capacity(CODEC_HEADER_LEN + bitstream.len());
    out.push(match codec {
        VideoCodec::H264 => CODEC_TAG_H264_I420,
        VideoCodec::Hevc if is_yuv444 => CODEC_TAG_HEVC_YUV444,
        VideoCodec::Hevc => CODEC_TAG_HEVC_I420,
        VideoCodec::Av1 => CODEC_TAG_AV1_I420,
    });
    out.push(flags);
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(bitstream);
    EncodedVideoFrame {
        is_keyframe,
        is_yuv444,
        width,
        height,
        payload: Bytes::from(out),
    }
}

/// Zero-copy packet wrapper for hardware encoders whose `prefixed` buffer already reserves
/// `CODEC_HEADER_LEN` leading bytes: writes the 10-byte codec header in-place without cloning.
#[cfg_attr(
    not(any(target_os = "windows", target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
fn wrap_h264_packet_prefixed(
    width: u32,
    height: u32,
    mut prefixed: Vec<u8>,
    is_keyframe: bool,
    bt709: bool,
    codec: VideoCodec,
    is_yuv444: bool,
    chroma_siting: ChromaSiting,
) -> EncodedVideoFrame {
    if prefixed.len() < CODEC_HEADER_LEN {
        return wrap_h264_packet(
            width,
            height,
            &prefixed,
            is_keyframe,
            bt709,
            codec,
            is_yuv444,
            chroma_siting,
        );
    }
    let mut flags = 0u8;
    if is_keyframe {
        flags |= CODEC_FLAG_KEYFRAME;
    }
    if bt709 {
        flags |= CODEC_FLAG_BT709;
    }
    if !is_yuv444 {
        flags |= chroma_siting.to_flags();
    }
    prefixed[0] = match codec {
        VideoCodec::H264 => CODEC_TAG_H264_I420,
        VideoCodec::Hevc if is_yuv444 => CODEC_TAG_HEVC_YUV444,
        VideoCodec::Hevc => CODEC_TAG_HEVC_I420,
        VideoCodec::Av1 => CODEC_TAG_AV1_I420,
    };
    prefixed[1] = flags;
    prefixed[2..6].copy_from_slice(&width.to_be_bytes());
    prefixed[6..10].copy_from_slice(&height.to_be_bytes());
    EncodedVideoFrame {
        is_keyframe,
        is_yuv444,
        width,
        height,
        payload: Bytes::from(prefixed),
    }
}

/// Screen decoder: H.264 through the Media Foundation decoder (`DXVA NV12` dual-plane output when
/// available, see `AETHER_HW_DECODER`), falling back to OpenH264; plus the YUV 4:4:4 tile codec.
pub struct ScreenDecoder {
    h264: Option<Decoder>,
    force_openh264: bool,
    h264_hw_degrade_reason: Option<String>,
    hevc_degrade_reason: Option<String>,
    av1_degrade_reason: Option<String>,
    #[cfg(target_os = "windows")]
    hw: Option<HwDecoder>,
    #[cfg(target_os = "windows")]
    hw_failed: bool,
    #[cfg(target_os = "windows")]
    hw_hevc: Option<HwDecoder>,
    #[cfg(target_os = "windows")]
    hevc_failed: bool,
    #[cfg(target_os = "windows")]
    hw_av1: Option<HwDecoder>,
    #[cfg(target_os = "windows")]
    av1_failed: bool,
    #[cfg(target_os = "windows")]
    h264_tracker: HwDecodeSlotTracker,
    #[cfg(target_os = "windows")]
    hevc_tracker: HwDecodeSlotTracker,
    #[cfg(target_os = "windows")]
    av1_tracker: HwDecodeSlotTracker,
    #[cfg(target_os = "macos")]
    vt_h264: Option<videotoolbox::VtDecoder>,
    #[cfg(target_os = "macos")]
    vt_hevc: Option<videotoolbox::VtDecoder>,
    #[cfg(target_os = "macos")]
    vt_h264_failed: bool,
    #[cfg(target_os = "macos")]
    vt_hevc_failed: bool,
    #[cfg(target_os = "linux")]
    gst_h264: Option<linux_hw::GstHwDecoder>,
    #[cfg(target_os = "linux")]
    gst_hevc: Option<linux_hw::GstHwDecoder>,
    #[cfg(target_os = "linux")]
    gst_av1: Option<linux_hw::GstHwDecoder>,
    #[cfg(target_os = "linux")]
    gst_h264_failed: bool,
    #[cfg(target_os = "linux")]
    gst_hevc_failed: bool,
    #[cfg(target_os = "linux")]
    gst_av1_failed: bool,
    /// Set after switching decoders mid-stream: P-frames are refused until the next keyframe.
    awaiting_keyframe: bool,
    active_stream: Option<(u8, u32, u32)>,
    backend: String,
    tile_w: u32,
    tile_h: u32,
    canvas_y: Vec<u8>,
    canvas_u: Vec<u8>,
    canvas_v: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum ActiveDecoderSlot {
    None,
    H264Hw,
    H264Sw,
    HevcHw,
    Av1Hw,
    Tile444,
}

#[allow(dead_code)]
fn is_absent_vendor_decoder_err(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("nvcuda.dll")
        || lower.contains("nvcuvid.dll")
        || lower.contains("amfrt64.dll")
        || lower.contains("no amd hardware")
        || lower.contains("no intel")
        || lower.contains("libvpl")
        || lower.contains("libmfx")
        || lower.contains("no nvidia")
}

#[allow(dead_code)]
fn format_hw_decoder_open_errors(errs: &[String]) -> String {
    if errs.is_empty() {
        return "all hardware decoder backends exhausted".to_string();
    }
    let mut primary = Vec::new();
    let mut absent = Vec::new();
    for e in errs {
        if is_absent_vendor_decoder_err(e) {
            absent.push(e.as_str());
        } else {
            primary.push(e.as_str());
        }
    }
    if !primary.is_empty() {
        primary.join("; ")
    } else {
        absent.join("; ")
    }
}

impl Default for ScreenDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ScreenDecoder {
    pub fn new() -> Self {
        Self {
            h264: None,
            force_openh264: false,
            h264_hw_degrade_reason: None,
            hevc_degrade_reason: None,
            av1_degrade_reason: None,
            #[cfg(target_os = "windows")]
            hw: None,
            #[cfg(target_os = "windows")]
            hw_failed: false,
            #[cfg(target_os = "windows")]
            hw_hevc: None,
            #[cfg(target_os = "windows")]
            hevc_failed: false,
            #[cfg(target_os = "windows")]
            hw_av1: None,
            #[cfg(target_os = "windows")]
            av1_failed: false,
            #[cfg(target_os = "windows")]
            h264_tracker: HwDecodeSlotTracker::default(),
            #[cfg(target_os = "windows")]
            hevc_tracker: HwDecodeSlotTracker::default(),
            #[cfg(target_os = "windows")]
            av1_tracker: HwDecodeSlotTracker::default(),
            #[cfg(target_os = "macos")]
            vt_h264: None,
            #[cfg(target_os = "macos")]
            vt_hevc: None,
            #[cfg(target_os = "macos")]
            vt_h264_failed: false,
            #[cfg(target_os = "macos")]
            vt_hevc_failed: false,
            #[cfg(target_os = "linux")]
            gst_h264: None,
            #[cfg(target_os = "linux")]
            gst_hevc: None,
            #[cfg(target_os = "linux")]
            gst_av1: None,
            #[cfg(target_os = "linux")]
            gst_h264_failed: false,
            #[cfg(target_os = "linux")]
            gst_hevc_failed: false,
            #[cfg(target_os = "linux")]
            gst_av1_failed: false,
            awaiting_keyframe: true,
            active_stream: None,
            backend: String::new(),
            tile_w: 0,
            tile_h: 0,
            canvas_y: Vec::new(),
            canvas_u: Vec::new(),
            canvas_v: Vec::new(),
        }
    }

    /// Forces local decoding onto `OpenH264 (software)` when session negotiation enters Tier-2.
    pub fn set_force_openh264(&mut self, force: bool) {
        if self.force_openh264 == force {
            return;
        }
        self.force_openh264 = force;
        if force {
            self.awaiting_keyframe = true;
            #[cfg(target_os = "windows")]
            {
                self.hw = None;
                self.hw_hevc = None;
                self.hw_av1 = None;
                self.hw_failed = true;
                self.hevc_failed = true;
                self.av1_failed = true;
            }
            #[cfg(target_os = "macos")]
            {
                self.vt_h264 = None;
                self.vt_hevc = None;
                self.vt_h264_failed = true;
                self.vt_hevc_failed = true;
            }
            #[cfg(target_os = "linux")]
            {
                self.gst_h264 = None;
                self.gst_hevc = None;
                self.gst_av1 = None;
                self.gst_h264_failed = true;
                self.gst_hevc_failed = true;
                self.gst_av1_failed = true;
            }
        }
    }

    /// Returns `Some(reason)` once if the H.264 hardware decoder failed and fell back locally to
    /// `OpenH264` so the Viewer can request Constrained-Baseline OpenH264 from the Host.
    pub fn take_h264_hw_degrade_reason(&mut self) -> Option<String> {
        self.h264_hw_degrade_reason.take()
    }

    /// True when the decoder rejected or lost reference sync and requires a fresh IDR keyframe
    /// (`false` when an IDR was cleanly accepted into a hardware DPB warm-up queue).
    pub fn is_awaiting_keyframe(&self) -> bool {
        self.awaiting_keyframe
    }

    /// Drops every decoder context other than `keep` so mid-session codec transitions (such as
    /// initial H.264 -> negotiated HEVC or AV1) immediately free the previous hardware device,
    /// AMF/NVDEC/DXVA/VideoToolbox/GStreamer context, and DPB surface pool instead of keeping
    /// multiple GPU decoders resident simultaneously.
    fn drop_inactive_decoders(&mut self, keep: ActiveDecoderSlot) {
        if keep != ActiveDecoderSlot::H264Sw {
            self.h264 = None;
        }
        #[cfg(target_os = "windows")]
        {
            if keep != ActiveDecoderSlot::H264Hw && self.hw.take().is_some() {
                self.h264_tracker.reset_for_reopen();
            }
            if keep != ActiveDecoderSlot::HevcHw && self.hw_hevc.take().is_some() {
                self.hevc_tracker.reset_for_reopen();
            }
            if keep != ActiveDecoderSlot::Av1Hw && self.hw_av1.take().is_some() {
                self.av1_tracker.reset_for_reopen();
            }
        }
        #[cfg(target_os = "macos")]
        {
            if keep != ActiveDecoderSlot::H264Hw {
                self.vt_h264 = None;
            }
            if keep != ActiveDecoderSlot::HevcHw {
                self.vt_hevc = None;
            }
        }
        #[cfg(target_os = "linux")]
        {
            if keep != ActiveDecoderSlot::H264Hw {
                self.gst_h264 = None;
            }
            if keep != ActiveDecoderSlot::HevcHw {
                self.gst_hevc = None;
            }
            if keep != ActiveDecoderSlot::Av1Hw {
                self.gst_av1 = None;
            }
        }
        if keep != ActiveDecoderSlot::Tile444 && !self.canvas_y.is_empty() {
            self.tile_w = 0;
            self.tile_h = 0;
            self.canvas_y = Vec::new();
            self.canvas_u = Vec::new();
            self.canvas_v = Vec::new();
        }
    }

    /// Releases all active hardware/software decoder contexts & tile canvases while the session
    /// is paused (e.g., minimized or background tab idle timeout). Does NOT mark any hardware
    /// decoder as failed and resets non-failed backend exclusion trackers so the next IDR
    /// keyframe reopens the same vendor hardware decoder seamlessly (e.g. AMD AMF / Intel VPL).
    pub fn release_idle_decoders(&mut self) {
        self.drop_inactive_decoders(ActiveDecoderSlot::None);
        #[cfg(target_os = "windows")]
        {
            if !self.hw_failed {
                self.h264_tracker.reset_for_reopen();
            }
            if !self.hevc_failed {
                self.hevc_tracker.reset_for_reopen();
            }
            if !self.av1_failed {
                self.av1_tracker.reset_for_reopen();
            }
        }
        self.awaiting_keyframe = true;
        self.active_stream = None;
    }

    pub fn decode_packet(&mut self, packet: &[u8]) -> Result<Option<DecodedYuvPlanes>, CodecError> {
        self.decode_packet_with_recycle(packet, None)
    }

    pub fn decode_packet_with_recycle(
        &mut self,
        packet: &[u8],
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, CodecError> {
        // Parse siting flags once here so every decoder backend (OpenH264, NVDEC, AMF, VPL, MF,
        // VideoToolbox, GStreamer) gets the same value without threading it through each
        // `decode_into` signature. Old packets (bits clear) yield `Unknown` = offset 0.
        let siting = ChromaSiting::from_flags(packet.get(1).copied().unwrap_or(0));
        let mut out = self.decode_packet_with_recycle_inner(packet, recycle)?;
        if let Some(planes) = out.as_mut() {
            planes.chroma_siting = if planes.chroma == ChromaMode::Yuv444 {
                ChromaSiting::Unknown
            } else {
                siting
            };
        }
        Ok(out)
    }

    fn decode_packet_with_recycle_inner(
        &mut self,
        mut packet: &[u8],
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, CodecError> {
        const MAX_DECODE_DIM: u32 = 8192;
        const MAX_DECODE_PIXELS: u64 = 8192 * 4320;
        const MAX_TILE_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

        if packet.len() < CODEC_HEADER_LEN {
            return Err(CodecError::InvalidHeader);
        }
        let tag = packet.get_u8();
        let flags = packet.get_u8();
        let width = packet.get_u32();
        let height = packet.get_u32();
        if width < 2
            || height < 2
            || width > MAX_DECODE_DIM
            || height > MAX_DECODE_DIM
            || u64::from(width) * u64::from(height) > MAX_DECODE_PIXELS
        {
            return Err(CodecError::InvalidDimensions(width, height));
        }
        let is_keyframe = (flags & CODEC_FLAG_KEYFRAME) != 0;
        let bt709 = (flags & CODEC_FLAG_BT709) != 0;

        match tag {
            CODEC_TAG_H264_I420 => {
                let stream_sig = (tag, width, height);
                if !is_keyframe && (self.awaiting_keyframe || self.active_stream != Some(stream_sig))
                {
                    self.awaiting_keyframe = true;
                    return Err(CodecError::NeedKeyframe);
                }

                #[cfg(target_os = "windows")]
                let mut recycle_slot = {
                    let mut recycle = recycle;
                    if is_keyframe && self.active_stream != Some(stream_sig) {
                        self.h264_tracker.on_stream_reset();
                    }
                    if let Some(result) = self.decode_h264_hardware(
                        packet,
                        width,
                        height,
                        bt709,
                        is_keyframe,
                        &mut recycle,
                    ) {
                        if matches!(&result, Ok(Some(_)))
                            || (is_keyframe
                                && matches!(&result, Ok(None))
                                && !self.awaiting_keyframe)
                        {
                            self.active_stream = Some(stream_sig);
                        }
                        return result;
                    }
                    // Hardware decode bypassed/disabled: preserve `recycle` for OpenH264 reuse!
                    recycle
                };
                #[cfg(target_os = "macos")]
                let mut recycle_slot = {
                    if !self.force_openh264 && hardware_decoding_allowed() && !self.vt_h264_failed {
                        self.drop_inactive_decoders(ActiveDecoderSlot::H264Hw);
                        if self.vt_h264.is_none() {
                            match videotoolbox::VtDecoder::new(VideoCodec::H264) {
                                Ok(d) => {
                                    self.backend = d.name().to_string();
                                    self.vt_h264 = Some(d);
                                }
                                Err(err) => {
                                    tracing::debug!("macOS VideoToolbox H.264 unavailable: {err}");
                                    self.vt_h264_failed = true;
                                }
                            }
                        }
                        if let Some(vt) = self.vt_h264.as_mut() {
                            match vt.decode_into(packet, width, height, bt709, recycle) {
                                Ok(Some(planes)) => {
                                    let name = vt.name();
                                    if self.backend != name {
                                        self.backend = name.to_string();
                                    }
                                    self.awaiting_keyframe = false;
                                    self.active_stream = Some(stream_sig);
                                    return Ok(Some(planes));
                                }
                                Ok(None) => {
                                    let name = vt.name();
                                    if self.backend != name {
                                        self.backend = name.to_string();
                                    }
                                    if is_keyframe {
                                        self.active_stream = Some(stream_sig);
                                    }
                                    return Ok(None);
                                }
                                Err(err) => {
                                    tracing::warn!("macOS VideoToolbox H.264 decode error ({err}); falling back to OpenH264");
                                    self.vt_h264 = None;
                                    self.vt_h264_failed = true;
                                    self.h264_hw_degrade_reason = Some(err);
                                }
                            }
                        }
                        None
                    } else {
                        recycle
                    }
                };
                #[cfg(target_os = "linux")]
                let mut recycle_slot = {
                    if !self.force_openh264 && hardware_decoding_allowed() && !self.gst_h264_failed {
                        self.drop_inactive_decoders(ActiveDecoderSlot::H264Hw);
                        let needs_reopen = self
                            .gst_h264
                            .as_ref()
                            .is_none_or(|d| !d.matches_dims(width, height));
                        if needs_reopen {
                            self.gst_h264 = None;
                            match linux_hw::GstHwDecoder::open(VideoCodec::H264, width, height) {
                                Ok(d) => {
                                    self.backend = d.name().to_string();
                                    self.gst_h264 = Some(d);
                                }
                                Err(err) => {
                                    tracing::debug!("Linux GStreamer H.264 HW decoder unavailable: {err}");
                                    self.gst_h264_failed = true;
                                }
                            }
                        }
                        if let Some(gst) = self.gst_h264.as_mut() {
                            match gst.decode_into(packet, width, height, bt709, recycle) {
                                Ok(Some(planes)) => {
                                    self.awaiting_keyframe = false;
                                    self.active_stream = Some(stream_sig);
                                    return Ok(Some(planes));
                                }
                                Ok(None) => {
                                    if is_keyframe {
                                        self.active_stream = Some(stream_sig);
                                    }
                                    return Ok(None);
                                }
                                Err(err) => {
                                    tracing::warn!("Linux GStreamer H.264 HW decode error ({err}); falling back to OpenH264");
                                    self.gst_h264 = None;
                                    self.gst_h264_failed = true;
                                    self.h264_hw_degrade_reason = Some(err);
                                }
                            }
                        }
                        None
                    } else {
                        recycle
                    }
                };
                #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
                let mut recycle_slot = recycle;

                self.drop_inactive_decoders(ActiveDecoderSlot::H264Sw);
                if self.h264.is_none() {
                    self.h264 = Some(Decoder::new()?);
                    self.backend = "OpenH264 (software)".into();
                }
                let decoder = self.h264.as_mut().expect("OpenH264 decoder initialized");

                let mut last_planes: Option<DecodedYuvPlanes> = None;
                for nal in nal_units(packet) {
                    if let Ok(Some(yuv)) = decoder.decode(nal) {
                        let (dw, dh) = yuv.dimensions();
                        let (sy, su, sv) = yuv.strides();
                        let mut out =
                            last_planes
                                .take()
                                .or_else(|| recycle_slot.take())
                                .unwrap_or_else(|| DecodedYuvPlanes {
                                    width: 0,
                                    height: 0,
                                    chroma: ChromaMode::I420,
                                    bt709,
                                    chroma_siting: ChromaSiting::Unknown,
                                    y_plane: Vec::new(),
                                    u_plane: Vec::new(),
                                    v_plane: Vec::new(),
                                    gpu_surface: None,
                                });
                        out.gpu_surface = None;
                        copy_strided_plane_into(yuv.y(), sy, dw, dh, &mut out.y_plane);
                        copy_strided_plane_into(yuv.u(), su, dw / 2, dh / 2, &mut out.u_plane);
                        copy_strided_plane_into(yuv.v(), sv, dw / 2, dh / 2, &mut out.v_plane);
                        out.width = dw as u32;
                        out.height = dh as u32;
                        out.chroma = ChromaMode::I420;
                        out.bt709 = bt709;
                        last_planes = Some(out);
                    }
                }
                if last_planes.is_some() {
                    self.awaiting_keyframe = false;
                    self.active_stream = Some(stream_sig);
                } else if is_keyframe {
                    self.awaiting_keyframe = true;
                }
                Ok(last_planes)
            }
            CODEC_TAG_HEVC_I420 | CODEC_TAG_HEVC_YUV444 => {
                let stream_sig = (tag, width, height);
                if !is_keyframe && (self.awaiting_keyframe || self.active_stream != Some(stream_sig))
                {
                    self.awaiting_keyframe = true;
                    return Err(CodecError::NeedKeyframe);
                }
                if tag == CODEC_TAG_HEVC_YUV444 && !Self::hevc_444_available() {
                    return Err(CodecError::CodecDegradeRequired(
                        VideoCodec::Hevc,
                        Self::hw_yuv444_unavailable_reason().to_string(),
                    ));
                }
                #[cfg(target_os = "windows")]
                {
                    let mut recycle = recycle;
                    if is_keyframe && self.active_stream != Some(stream_sig) {
                        self.hevc_tracker.on_stream_reset();
                    }
                    if let Some(result) = self.decode_mf_hardware(
                        VideoCodec::Hevc,
                        packet,
                        width,
                        height,
                        bt709,
                        is_keyframe,
                        &mut recycle,
                    ) {
                        if matches!(&result, Ok(Some(_)))
                            || (is_keyframe
                                && matches!(&result, Ok(None))
                                && !self.awaiting_keyframe)
                        {
                            self.active_stream = Some(stream_sig);
                        }
                        return result;
                    }
                }
                #[cfg(target_os = "macos")]
                if !self.force_openh264 && hardware_decoding_allowed() && !self.vt_hevc_failed {
                    self.drop_inactive_decoders(ActiveDecoderSlot::HevcHw);
                    if self.vt_hevc.is_none() {
                        match videotoolbox::VtDecoder::new(VideoCodec::Hevc) {
                            Ok(d) => {
                                tracing::info!("HEVC decoder: {}", d.name());
                                self.backend = d.name().to_string();
                                self.vt_hevc = Some(d);
                            }
                            Err(err) => {
                                self.vt_hevc_failed = true;
                                self.hevc_degrade_reason = Some(err.clone());
                                return Err(CodecError::CodecDegradeRequired(VideoCodec::Hevc, err));
                            }
                        }
                    }
                    if let Some(vt) = self.vt_hevc.as_mut() {
                        match vt.decode_into(packet, width, height, bt709, recycle) {
                            Ok(Some(planes)) => {
                                let name = vt.name();
                                if self.backend != name {
                                    self.backend = name.to_string();
                                }
                                self.awaiting_keyframe = false;
                                self.active_stream = Some(stream_sig);
                                return Ok(Some(planes));
                            }
                            Ok(None) => {
                                let name = vt.name();
                                if self.backend != name {
                                    self.backend = name.to_string();
                                }
                                if is_keyframe {
                                    self.active_stream = Some(stream_sig);
                                }
                                return Ok(None);
                            }
                            Err(err) => {
                                self.vt_hevc = None;
                                self.vt_hevc_failed = true;
                                self.hevc_degrade_reason = Some(err.clone());
                                return Err(CodecError::CodecDegradeRequired(VideoCodec::Hevc, err));
                            }
                        }
                    }
                }
                #[cfg(target_os = "linux")]
                if !self.force_openh264 && hardware_decoding_allowed() && !self.gst_hevc_failed {
                    self.drop_inactive_decoders(ActiveDecoderSlot::HevcHw);
                    let needs_reopen = self
                        .gst_hevc
                        .as_ref()
                        .is_none_or(|d| !d.matches_dims(width, height));
                    if needs_reopen {
                        self.gst_hevc = None;
                        match linux_hw::GstHwDecoder::open(VideoCodec::Hevc, width, height) {
                            Ok(d) => {
                                tracing::info!("HEVC decoder: {}", d.name());
                                self.backend = d.name().to_string();
                                self.gst_hevc = Some(d);
                            }
                            Err(err) => {
                                self.gst_hevc_failed = true;
                                self.hevc_degrade_reason = Some(err.clone());
                                return Err(CodecError::CodecDegradeRequired(VideoCodec::Hevc, err));
                            }
                        }
                    }
                    if let Some(gst) = self.gst_hevc.as_mut() {
                        match gst.decode_into(packet, width, height, bt709, recycle) {
                            Ok(Some(planes)) => {
                                self.awaiting_keyframe = false;
                                self.active_stream = Some(stream_sig);
                                return Ok(Some(planes));
                            }
                            Ok(None) => {
                                if is_keyframe {
                                    self.active_stream = Some(stream_sig);
                                }
                                return Ok(None);
                            }
                            Err(err) => {
                                self.gst_hevc = None;
                                self.gst_hevc_failed = true;
                                self.hevc_degrade_reason = Some(err.clone());
                                return Err(CodecError::CodecDegradeRequired(VideoCodec::Hevc, err));
                            }
                        }
                    }
                }
                let reason = self
                    .hevc_degrade_reason
                    .clone()
                    .unwrap_or_else(|| "no HEVC hardware decoder available".to_string());
                Err(CodecError::CodecDegradeRequired(VideoCodec::Hevc, reason))
            }
            CODEC_TAG_AV1_I420 => {
                let stream_sig = (tag, width, height);
                if !is_keyframe && (self.awaiting_keyframe || self.active_stream != Some(stream_sig))
                {
                    self.awaiting_keyframe = true;
                    return Err(CodecError::NeedKeyframe);
                }
                #[cfg(target_os = "windows")]
                {
                    let mut recycle = recycle;
                    if is_keyframe && self.active_stream != Some(stream_sig) {
                        self.av1_tracker.on_stream_reset();
                    }
                    if let Some(result) = self.decode_mf_hardware(
                        VideoCodec::Av1,
                        packet,
                        width,
                        height,
                        bt709,
                        is_keyframe,
                        &mut recycle,
                    ) {
                        if matches!(&result, Ok(Some(_)))
                            || (is_keyframe
                                && matches!(&result, Ok(None))
                                && !self.awaiting_keyframe)
                        {
                            self.active_stream = Some(stream_sig);
                        }
                        return result;
                    }
                }
                #[cfg(target_os = "linux")]
                if !self.force_openh264 && hardware_decoding_allowed() && !self.gst_av1_failed {
                    self.drop_inactive_decoders(ActiveDecoderSlot::Av1Hw);
                    let needs_reopen = self
                        .gst_av1
                        .as_ref()
                        .is_none_or(|d| !d.matches_dims(width, height));
                    if needs_reopen {
                        self.gst_av1 = None;
                        match linux_hw::GstHwDecoder::open(VideoCodec::Av1, width, height) {
                            Ok(d) => {
                                tracing::info!("AV1 decoder: {}", d.name());
                                self.backend = d.name().to_string();
                                self.gst_av1 = Some(d);
                            }
                            Err(err) => {
                                self.gst_av1_failed = true;
                                self.av1_degrade_reason = Some(err.clone());
                                return Err(CodecError::CodecDegradeRequired(VideoCodec::Av1, err));
                            }
                        }
                    }
                    if let Some(gst) = self.gst_av1.as_mut() {
                        match gst.decode_into(packet, width, height, bt709, recycle) {
                            Ok(Some(planes)) => {
                                self.awaiting_keyframe = false;
                                self.active_stream = Some(stream_sig);
                                return Ok(Some(planes));
                            }
                            Ok(None) => {
                                if is_keyframe {
                                    self.active_stream = Some(stream_sig);
                                }
                                return Ok(None);
                            }
                            Err(err) => {
                                self.gst_av1 = None;
                                self.gst_av1_failed = true;
                                self.av1_degrade_reason = Some(err.clone());
                                return Err(CodecError::CodecDegradeRequired(VideoCodec::Av1, err));
                            }
                        }
                    }
                }
                let reason = self
                    .av1_degrade_reason
                    .clone()
                    .unwrap_or_else(|| "no AV1 hardware decoder available".to_string());
                Err(CodecError::CodecDegradeRequired(VideoCodec::Av1, reason))
            }
            CODEC_TAG_TILE_YUV444 => {
                self.drop_inactive_decoders(ActiveDecoderSlot::Tile444);
                let len = (width as usize)
                    .checked_mul(height as usize)
                    .ok_or(CodecError::InvalidDimensions(width, height))?;
                if width != self.tile_w || height != self.tile_h {
                    if !is_keyframe {
                        self.awaiting_keyframe = true;
                        return Err(CodecError::NeedKeyframe);
                    }
                    self.tile_w = width;
                    self.tile_h = height;
                    self.canvas_y = vec![16u8; len];
                    self.canvas_u = vec![128u8; len];
                    self.canvas_v = vec![128u8; len];
                } else if self.awaiting_keyframe && !is_keyframe {
                    return Err(CodecError::NeedKeyframe);
                }
                self.awaiting_keyframe = false;
                self.active_stream = Some((tag, width, height));
                // Never call `decompress_size_prepended` blindly on untrusted input: a 4-byte
                // prefix of `0xFFFF_FFFF` would attempt a 4 GiB OOM allocation immediately!
                if packet.len() < 4 {
                    return Err(CodecError::InvalidHeader);
                }
                let uncomp_len =
                    u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
                let max_expected = len
                    .saturating_mul(3)
                    .saturating_add(64 * 1024)
                    .min(MAX_TILE_DECOMPRESSED_BYTES);
                if uncomp_len > max_expected {
                    return Err(CodecError::InvalidHeader);
                }
                let decompressed = lz4_flex::block::decompress(&packet[4..], uncomp_len)?;
                let mut cur = decompressed.as_slice();
                if cur.len() < 4 {
                    return Err(CodecError::InvalidHeader);
                }
                let count = cur.get_u32() as usize;
                if count > cur.len() / 4 {
                    return Err(CodecError::InvalidHeader);
                }
                for _ in 0..count {
                    if cur.len() < 4 {
                        return Err(CodecError::InvalidHeader);
                    }
                    let tx = cur.get_u16() as usize;
                    let ty = cur.get_u16() as usize;
                    blit_tile(&mut cur, &mut self.canvas_y, width as usize, height as usize, tx, ty)?;
                    blit_tile(&mut cur, &mut self.canvas_u, width as usize, height as usize, tx, ty)?;
                    blit_tile(&mut cur, &mut self.canvas_v, width as usize, height as usize, tx, ty)?;
                }
                let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
                    width: 0,
                    height: 0,
                    chroma: ChromaMode::Yuv444,
                    bt709: true,
                    chroma_siting: ChromaSiting::Unknown,
                    y_plane: Vec::new(),
                    u_plane: Vec::new(),
                    v_plane: Vec::new(),
                    gpu_surface: None,
                });
                out.gpu_surface = None;
                out.width = width;
                out.height = height;
                out.chroma = ChromaMode::Yuv444;
                out.bt709 = true;
                out.y_plane.clear();
                out.y_plane.extend_from_slice(&self.canvas_y);
                out.u_plane.clear();
                out.u_plane.extend_from_slice(&self.canvas_u);
                out.v_plane.clear();
                out.v_plane.extend_from_slice(&self.canvas_v);
                Ok(Some(out))
            }
            _ => Err(CodecError::InvalidHeader),
        }
    }
}

impl ScreenDecoder {
    /// Name of the H.264 decoder currently in use (empty until the first H.264 packet).
    pub fn backend_name(&self) -> &str {
        &self.backend
    }

    /// Whether hardware AV1 decoding is available on this machine.
    pub fn av1_available() -> bool {
        #[cfg(target_os = "windows")]
        {
            hardware_decoding_allowed()
                && (nvdec::NvdecDecoder::av1_available()
                    || (amf_allowed() && amf::AmfDecoder::av1_available())
                    || (vpl_allowed() && vpl::VplDecoder::av1_available())
                    || mf_h264_dec::MfH264Decoder::av1_available())
        }
        #[cfg(target_os = "macos")]
        {
            // Keep false until VideoToolbox av1C box framing is wired; VtDecoder::av1_available()
            // probes Apple Silicon M3+ hardware readiness for diagnostics.
            let _ = videotoolbox::VtDecoder::av1_available();
            false
        }
        #[cfg(target_os = "linux")]
        {
            hardware_decoding_allowed() && linux_hw::GstHwDecoder::av1_available()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Whether HEVC hardware decoding is available on this machine.
    pub fn hevc_available() -> bool {
        #[cfg(target_os = "windows")]
        {
            nvdec::NvdecDecoder::hevc_available()
                || (amf_allowed() && amf::AmfDecoder::hevc_available())
                || (vpl_allowed() && vpl::VplDecoder::hevc_available())
                || mf_h264_dec::MfH264Decoder::hevc_available()
        }
        #[cfg(target_os = "macos")]
        {
            hardware_decoding_allowed() && videotoolbox::VtDecoder::hevc_available()
        }
        #[cfg(target_os = "linux")]
        {
            hardware_decoding_allowed() && linux_hw::GstHwDecoder::hevc_available()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Whether hardware HEVC 4:4:4 (`YUV444`) decoding is natively supported on this machine.
    pub fn hevc_444_available() -> bool {
        #[cfg(target_os = "windows")]
        {
            hardware_decoding_allowed() && nvdec::NvdecDecoder::hevc_444_available()
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// Human-readable Chinese reason why local hardware 4:4:4 decoding is unavailable.
    pub fn hw_yuv444_unavailable_reason() -> &'static str {
        #[cfg(target_os = "windows")]
        {
            if !hardware_decoding_allowed() {
                "主控端已禁用硬件解码"
            } else if amf_allowed()
                && amf::AmfDecoder::hevc_available()
                && !nvdec::NvdecDecoder::hevc_available()
            {
                "主控端显卡 (AMD AMF) 不支持硬件 4:4:4 硬解"
            } else if vpl_allowed()
                && vpl::VplDecoder::hevc_available()
                && !nvdec::NvdecDecoder::hevc_available()
            {
                "主控端显卡 (Intel) 不支持硬件 4:4:4 硬解"
            } else {
                "主控端显卡不支持硬件 HEVC 4:4:4 硬解"
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            "主控端系统不支持硬件 4:4:4 硬解"
        }
    }

    /// Decodes with the Media Foundation decoder into semi-planar `NV12`. Returns `None` when the
    /// hardware path is unavailable so the caller uses OpenH264.
    #[cfg(target_os = "windows")]
    fn decode_h264_hardware(
        &mut self,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
        is_keyframe: bool,
        recycle: &mut Option<DecodedYuvPlanes>,
    ) -> Option<Result<Option<DecodedYuvPlanes>, CodecError>> {
        self.decode_mf_hardware(
            VideoCodec::H264,
            annexb,
            width,
            height,
            bt709,
            is_keyframe,
            recycle,
        )
    }

    #[cfg(target_os = "windows")]
    fn decode_mf_hardware(
        &mut self,
        codec: VideoCodec,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
        is_keyframe: bool,
        recycle: &mut Option<DecodedYuvPlanes>,
    ) -> Option<Result<Option<DecodedYuvPlanes>, CodecError>> {
        if self.force_openh264 || !hardware_decoding_allowed() {
            return None;
        }
        let keep_slot = match codec {
            VideoCodec::H264 => ActiveDecoderSlot::H264Hw,
            VideoCodec::Hevc => ActiveDecoderSlot::HevcHw,
            VideoCodec::Av1 => ActiveDecoderSlot::Av1Hw,
        };
        let already_failed = match codec {
            VideoCodec::H264 => self.hw_failed,
            VideoCodec::Hevc => self.hevc_failed,
            VideoCodec::Av1 => self.av1_failed,
        };
        if already_failed {
            return None;
        }
        self.drop_inactive_decoders(keep_slot);
        let (slot, failed, tracker) = match codec {
            VideoCodec::H264 => (&mut self.hw, &mut self.hw_failed, &mut self.h264_tracker),
            VideoCodec::Hevc => (
                &mut self.hw_hevc,
                &mut self.hevc_failed,
                &mut self.hevc_tracker,
            ),
            VideoCodec::Av1 => (
                &mut self.hw_av1,
                &mut self.av1_failed,
                &mut self.av1_tracker,
            ),
        };
        if slot.is_none() && !is_keyframe {
            self.awaiting_keyframe = true;
            return Some(Err(CodecError::NeedKeyframe));
        }
        if slot.is_none() {
            match HwDecoder::open_excluding(codec, tracker.tried_backends_mask()) {
                Ok(dec) => {
                    tracing::info!("{} decoder: {}", codec.label(), dec.name());
                    self.backend = dec.name().to_string();
                    tracker.on_stream_reset();
                    tracker.record_backend_opened(dec.backend_bit());
                    *slot = Some(dec);
                }
                Err(err) => {
                    tracing::warn!("Hardware {} decoder unavailable: {err}", codec.label());
                    *failed = true;
                    match codec {
                        VideoCodec::Av1 => {
                            self.av1_degrade_reason = Some(err.clone());
                            return Some(Err(CodecError::CodecDegradeRequired(
                                VideoCodec::Av1,
                                err,
                            )));
                        }
                        VideoCodec::Hevc => {
                            self.hevc_degrade_reason = Some(err.clone());
                            return Some(Err(CodecError::CodecDegradeRequired(
                                VideoCodec::Hevc,
                                err,
                            )));
                        }
                        VideoCodec::H264 => {
                            self.h264_hw_degrade_reason = Some(err);
                            return None;
                        }
                    }
                }
            }
        }

        let result = slot
            .as_mut()?
            .decode_into(annexb, width, height, bt709, recycle.take());
        let (mut failure_err, is_stall) = match result {
            Ok(Some(planes)) => {
                self.awaiting_keyframe = false;
                tracker.on_frame_emitted();
                return Some(Ok(Some(planes)));
            }
            Ok(None) => match tracker.on_empty_output_packet(is_keyframe) {
                HwDecodeEmptyOutcome::WarmupBuffering => {
                    // Normal DPB/lookahead warm-up (e.g. synchronous DXVA MFT holding frame #1
                    // until packet #2 arrives): keep `awaiting_keyframe = false` and never tear
                    // down the live hardware decoder!
                    self.awaiting_keyframe = false;
                    return Some(Ok(None));
                }
                HwDecodeEmptyOutcome::SteadyPacketDropped => {
                    self.awaiting_keyframe = true;
                    return Some(Ok(None));
                }
                HwDecodeEmptyOutcome::SilentStallFault => (
                    format!(
                        "{} stalled across {} packets ({width}x{height}) with 0 output surfaces",
                        slot.as_ref().map_or("HW", HwDecoder::name),
                        HW_DECODE_MAX_EMPTY_STREAK
                    ),
                    true,
                ),
            },
            Err(err) => (err, false),
        };

        self.awaiting_keyframe = true;
        if is_keyframe || is_stall {
            // Cascade across every untried hardware GPU decoder on this PC (`NVDEC -> AMF ->
            // oneVPL -> MF-DXVA`) so Hybrid Optimus / dual-GPU systems seamlessly switch to their
            // iGPU/dGPU 4K HEVC hardware decoder instead of degrading the session to H.264!
            while let Ok(mut next_dec) =
                HwDecoder::open_excluding(codec, tracker.tried_backends_mask())
            {
                let next_bit = next_dec.backend_bit();
                let next_name = next_dec.name().to_string();
                tracker.note_backend_failover(next_bit);
                if next_bit == DEC_BIT_MF {
                    tracker.mark_switched_to_secondary();
                }
                tracing::info!(
                    "Switching {} hardware decoder multi-GPU failover -> {} (after: {failure_err})",
                    codec.label(),
                    next_name
                );
                if is_keyframe {
                    match next_dec.decode_into(annexb, width, height, bt709, None) {
                        Ok(Some(planes)) => {
                            self.backend = next_name;
                            *slot = Some(next_dec);
                            self.awaiting_keyframe = false;
                            tracker.on_frame_emitted();
                            return Some(Ok(Some(planes)));
                        }
                        Ok(None) => {
                            self.backend = next_name;
                            *slot = Some(next_dec);
                            let _ = tracker.on_empty_output();
                            self.awaiting_keyframe = false;
                            return Some(Ok(None));
                        }
                        Err(next_err) => {
                            failure_err = format!("{failure_err}; {next_name} failover: {next_err}");
                        }
                    }
                } else {
                    self.backend = next_name;
                    *slot = Some(next_dec);
                    return Some(Err(CodecError::NeedKeyframe));
                }
            }
        }

        if tracker.on_hard_fault(is_keyframe || is_stall) {
            tracing::error!(
                "Hardware {} decoder failed repeatedly ({failure_err}); retiring hardware tier",
                codec.label()
            );
            *slot = None;
            *failed = true;
            match codec {
                VideoCodec::Av1 => {
                    self.av1_degrade_reason = Some(failure_err.clone());
                    return Some(Err(CodecError::CodecDegradeRequired(
                        VideoCodec::Av1,
                        failure_err,
                    )));
                }
                VideoCodec::Hevc => {
                    self.hevc_degrade_reason = Some(failure_err.clone());
                    return Some(Err(CodecError::CodecDegradeRequired(
                        VideoCodec::Hevc,
                        failure_err,
                    )));
                }
                VideoCodec::H264 => {
                    self.h264_hw_degrade_reason = Some(failure_err);
                    return None;
                }
            }
        }

        if is_keyframe || is_stall {
            // No untried secondary GPU decoder remained on this machine (e.g. single-GPU AMD AMF,
            // Intel oneVPL, or NVIDIA NVDEC PC without paid MS Store HEVC MFT): destroy the wedged
            // hardware decoder instance now so the incoming recovery IDR opens a clean D3D11 +
            // hardware decoder context from scratch (`瞬态自愈保硬编`)!
            *slot = None;
            tracker.prepare_clean_primary_reopen();
        }
        tracing::warn!(
            "Hardware {} decode fault ({failure_err}); resetting decoder slot and requesting recovery IDR",
            codec.label()
        );
        Some(Err(CodecError::NeedKeyframe))
    }
}

fn copy_strided_plane_into(
    src: &[u8],
    stride: usize,
    width: usize,
    height: usize,
    dst: &mut Vec<u8>,
) {
    let needed = width * height;
    dst.resize(needed, 0);
    if stride == width && src.len() >= needed {
        dst.copy_from_slice(&src[..needed]);
        return;
    }
    for row in 0..height {
        let start = row * stride;
        let end = (start + width).min(src.len());
        let row_dst = &mut dst[row * width..(row + 1) * width];
        if start < end {
            let copy_len = end - start;
            row_dst[..copy_len].copy_from_slice(&src[start..end]);
            if copy_len < width {
                row_dst[copy_len..].fill(0);
            }
        } else {
            row_dst.fill(0);
        }
    }
}

fn tile_differs(curr: &[u8], prev: &[u8], width: usize, height: usize, tx: usize, ty: usize) -> bool {
    let x0 = tx * TILE_DIM;
    let y0 = ty * TILE_DIM;
    let x1 = (x0 + TILE_DIM).min(width);
    let y1 = (y0 + TILE_DIM).min(height);
    for r in y0..y1 {
        if curr[r * width + x0..r * width + x1] != prev[r * width + x0..r * width + x1] {
            return true;
        }
    }
    false
}

fn copy_tile(
    curr: &[u8],
    reference: &mut [u8],
    width: usize,
    height: usize,
    tx: usize,
    ty: usize,
    dst: &mut BytesMut,
) {
    let x0 = tx * TILE_DIM;
    let y0 = ty * TILE_DIM;
    let x1 = (x0 + TILE_DIM).min(width);
    let y1 = (y0 + TILE_DIM).min(height);
    for r in y0..y1 {
        let s = r * width + x0;
        let e = r * width + x1;
        dst.extend_from_slice(&curr[s..e]);
        reference[s..e].copy_from_slice(&curr[s..e]);
    }
}

fn blit_tile(
    src: &mut &[u8],
    canvas: &mut [u8],
    width: usize,
    height: usize,
    tx: usize,
    ty: usize,
) -> Result<(), CodecError> {
    let x0 = tx.checked_mul(TILE_DIM).ok_or(CodecError::InvalidHeader)?;
    let y0 = ty.checked_mul(TILE_DIM).ok_or(CodecError::InvalidHeader)?;
    let x1 = x0.saturating_add(TILE_DIM).min(width);
    let y1 = y0.saturating_add(TILE_DIM).min(height);
    if x0 >= x1 || y0 >= y1 {
        return Err(CodecError::InvalidHeader);
    }
    let copy_len = x1 - x0;
    for r in y0..y1 {
        if src.len() < copy_len {
            return Err(CodecError::InvalidHeader);
        }
        let s = r
            .checked_mul(width)
            .and_then(|base| base.checked_add(x0))
            .ok_or(CodecError::InvalidHeader)?;
        let e = s.checked_add(copy_len).ok_or(CodecError::InvalidHeader)?;
        let Some(dst) = canvas.get_mut(s..e) else {
            return Err(CodecError::InvalidHeader);
        };
        dst.copy_from_slice(&src[..copy_len]);
        src.advance(copy_len);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openh264_screen_compression_ratio_and_decode() {
        let w = 1280u32;
        let h = 720u32;
        let mut bgra = vec![240u8; (w * h * 4) as usize];
        for y in 100..500 {
            for x in 200..900 {
                let idx = ((y * w + x) * 4) as usize;
                bgra[idx] = ((x * 3) & 0xFF) as u8;
                bgra[idx + 1] = ((y * 5) & 0xFF) as u8;
                bgra[idx + 2] = 48;
            }
        }

        let mut enc = ScreenEncoder::new(w, h, false);
        enc.set_force_openh264(true);
        let mut dec = ScreenDecoder::new();
        dec.set_force_openh264(true);

        let idr = enc.encode_bgra(w, h, &bgra).unwrap().expect("encoded frame");
        assert!(idr.is_keyframe);
        assert!(idr.payload.len() < 80_000, "IDR size was {}", idr.payload.len());

        let decoded = dec.decode_packet(&idr.payload).unwrap().expect("decoded frame");
        assert_eq!(decoded.width, w);
        assert_eq!(decoded.height, h);
        assert!(matches!(decoded.chroma, ChromaMode::I420 | ChromaMode::Nv12));
        assert!(!decoded.bt709);

        let pframe = enc.encode_bgra(w, h, &bgra).unwrap().expect("encoded frame");
        assert!(!pframe.is_keyframe);
        assert!(pframe.payload.len() < 4_096, "P-frame size was {}", pframe.payload.len());
    }

    #[test]
    fn counterexample_3b_huge_dims_and_4gib_lz4_bomb_rejected_without_oom() {
        let mut dec = ScreenDecoder::new();

        // 1. 65536x65536 Tile YUV444 header must be rejected before allocating 12 GiB canvas.
        let mut huge_hdr = BytesMut::new();
        huge_hdr.put_u8(CODEC_TAG_TILE_YUV444);
        huge_hdr.put_u8(CODEC_FLAG_KEYFRAME);
        huge_hdr.put_u32(65_536);
        huge_hdr.put_u32(65_536);
        huge_hdr.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            dec.decode_packet(&huge_hdr),
            Err(CodecError::InvalidDimensions(65_536, 65_536))
        ));

        // 2. Valid 64x64 frame with forged 4 GiB LZ4 uncompressed-size prefix must fail cleanly.
        let mut lz4_bomb = BytesMut::new();
        lz4_bomb.put_u8(CODEC_TAG_TILE_YUV444);
        lz4_bomb.put_u8(CODEC_FLAG_KEYFRAME);
        lz4_bomb.put_u32(64);
        lz4_bomb.put_u32(64);
        lz4_bomb.put_u32_le(u32::MAX); // 4 GiB size prefix
        lz4_bomb.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            dec.decode_packet(&lz4_bomb),
            Err(CodecError::InvalidHeader)
        ));

        // 3. Valid compressed tile payload with out-of-bounds tile coordinates `(tx=500, ty=500)`.
        let mut bad_tile = BytesMut::new();
        bad_tile.put_u32(1); // count = 1
        bad_tile.put_u16(500);
        bad_tile.put_u16(500);
        let compressed = lz4_flex::compress_prepend_size(&bad_tile);
        let mut oob_pkt = BytesMut::new();
        oob_pkt.put_u8(CODEC_TAG_TILE_YUV444);
        oob_pkt.put_u8(CODEC_FLAG_KEYFRAME);
        oob_pkt.put_u32(64);
        oob_pkt.put_u32(64);
        oob_pkt.extend_from_slice(&compressed);
        assert!(matches!(
            dec.decode_packet(&oob_pkt),
            Err(CodecError::InvalidHeader)
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_videotoolbox_encode_and_decode_roundtrip() {
        let w = 1280u32;
        let h = 720u32;
        let mut bgra = vec![240u8; (w * h * 4) as usize];
        for y in 100..500 {
            for x in 200..900 {
                let idx = ((y * w + x) * 4) as usize;
                bgra[idx] = ((x * 3) & 0xFF) as u8;
                bgra[idx + 1] = ((y * 5) & 0xFF) as u8;
                bgra[idx + 2] = 48;
            }
        }
        let mut enc = ScreenEncoder::new(w, h, false);
        let mut dec = ScreenDecoder::new();
        let idr = enc.encode_bgra(w, h, &bgra).unwrap().expect("vt idr");
        assert!(idr.is_keyframe);
        assert!(
            enc.backend_name().contains("VideoToolbox"),
            "expected VideoToolbox encoder, got {}",
            enc.backend_name()
        );
        let decoded = dec.decode_packet(&idr.payload).unwrap().expect("vt decode idr");
        assert_eq!(decoded.width, w);
        assert_eq!(decoded.height, h);
        assert!(
            dec.backend_name().contains("VideoToolbox"),
            "expected VideoToolbox decoder, got {}",
            dec.backend_name()
        );
        let pframe = enc.encode_bgra(w, h, &bgra).unwrap().expect("vt pframe");
        assert!(!pframe.is_keyframe);
        let decoded_p = dec.decode_packet(&pframe.payload).unwrap().expect("vt decode pframe");
        assert_eq!(decoded_p.width, w);
        assert_eq!(decoded_p.height, h);
    }

    #[test]
    fn test_bt709_flag_propagates_to_decoded_planes() {
        let (w, h) = (320u32, 180u32);
        let bgra = vec![180u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);
        let mut pkt = enc
            .encode_bgra(w, h, &bgra)
            .unwrap()
            .expect("encoded")
            .payload
            .to_vec();
        pkt[1] |= CODEC_FLAG_BT709;
        assert!(is_keyframe_packet(&pkt));

        let decoded = ScreenDecoder::new()
            .decode_packet(&pkt)
            .unwrap()
            .expect("decoded");
        assert!(decoded.bt709);
    }

    #[test]
    fn test_chroma_siting_flag_bits_do_not_overlap_existing_flags() {
        assert_eq!(CODEC_FLAG_KEYFRAME & (CODEC_FLAG_SITING_KNOWN | CODEC_FLAG_SITING_LEFT), 0);
        assert_eq!(CODEC_FLAG_BT709 & (CODEC_FLAG_SITING_KNOWN | CODEC_FLAG_SITING_LEFT), 0);
        assert_eq!(CODEC_FLAG_SITING_KNOWN, 0x04);
        assert_eq!(CODEC_FLAG_SITING_LEFT, 0x08);

        assert_eq!(ChromaSiting::from_flags(0), ChromaSiting::Unknown);
        assert_eq!(
            ChromaSiting::from_flags(CODEC_FLAG_SITING_KNOWN),
            ChromaSiting::Center
        );
        assert_eq!(
            ChromaSiting::from_flags(CODEC_FLAG_SITING_KNOWN | CODEC_FLAG_SITING_LEFT),
            ChromaSiting::Left
        );
        // LEFT without KNOWN is not a valid encoding; treat as unknown (status quo), not LEFT.
        assert_eq!(
            ChromaSiting::from_flags(CODEC_FLAG_SITING_LEFT),
            ChromaSiting::Unknown
        );
        assert_eq!(ChromaSiting::Center.to_flags(), CODEC_FLAG_SITING_KNOWN);
        assert_eq!(
            ChromaSiting::Left.to_flags(),
            CODEC_FLAG_SITING_KNOWN | CODEC_FLAG_SITING_LEFT
        );
    }

    #[test]
    fn test_chroma_siting_propagates_to_decoded_planes() {
        let (w, h) = (320u32, 180u32);
        let bgra = vec![180u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);
        enc.set_force_openh264(true);
        let base = enc
            .encode_bgra(w, h, &bgra)
            .unwrap()
            .expect("encoded")
            .payload
            .to_vec();
        // CPU OpenH264 is a 2x2 average -> known center.
        assert_eq!(base[1] & (CODEC_FLAG_SITING_KNOWN | CODEC_FLAG_SITING_LEFT), CODEC_FLAG_SITING_KNOWN);

        let decoded = ScreenDecoder::new()
            .decode_packet(&base)
            .unwrap()
            .expect("decoded");
        assert_eq!(decoded.chroma_siting, ChromaSiting::Center);

        // Old peer / unprobed source: both bits clear -> Unknown (renderer offset 0).
        let mut old = base.clone();
        old[1] &= !(CODEC_FLAG_SITING_KNOWN | CODEC_FLAG_SITING_LEFT);
        let decoded_old = ScreenDecoder::new()
            .decode_packet(&old)
            .unwrap()
            .expect("decoded");
        assert_eq!(decoded_old.chroma_siting, ChromaSiting::Unknown);

        // VideoProcessor measured LEFT -> flags carry it through to the decoder output.
        let mut left = base;
        left[1] |= CODEC_FLAG_SITING_LEFT;
        let decoded_left = ScreenDecoder::new()
            .decode_packet(&left)
            .unwrap()
            .expect("decoded");
        assert_eq!(decoded_left.chroma_siting, ChromaSiting::Left);
    }

    #[test]
    fn test_yuv444_packets_never_carry_siting_flags() {
        let raw_nal = [0u8, 0, 0, 1, 0x26, 0x01];
        let frame = wrap_h264_packet(
            64,
            64,
            &raw_nal,
            true,
            true,
            VideoCodec::Hevc,
            true,
            ChromaSiting::Left,
        );
        assert_eq!(frame.payload[0], CODEC_TAG_HEVC_YUV444);
        assert_eq!(frame.payload[1] & (CODEC_FLAG_SITING_KNOWN | CODEC_FLAG_SITING_LEFT), 0);
    }

    #[test]
    fn test_fit_within_keeps_aspect_and_never_upscales() {
        assert_eq!(fit_within(3840, 2160, 1920, 1080), (1920, 1080));
        assert_eq!(fit_within(1366, 768, 1920, 1080), (1366, 768));
        assert_eq!(fit_within(2560, 1600, 1920, 1080), (1728, 1080));
        assert_eq!(fit_within(1365, 767, 3840, 2160), (1364, 766));
        assert_eq!(fit_within(1920, 1080, 1574, 884), (1568, 864));
        assert_eq!(fit_within(1920, 1080, 1920, 1009), (1792, 992));
        assert_eq!(fit_within(7680, 4320, 9999, 9999), (4096, 2304));
        // 3:2 2880x1920 in Auto window must align both width and height to 32px HEVC CTUs
        let (w32, h32) = fit_within(2880, 1920, 2648, 1776);
        assert_eq!(w32 % 32, 0, "width {w32} must be 32-aligned");
        assert_eq!(h32 % 32, 0, "height {h32} must be 32-aligned");
        assert_eq!((w32, h32), (2624, 1760));
    }

    #[test]
    fn test_fit_within_preserves_apple_retina_resolutions() {
        // Full Apple Retina display family passes through 1:1 under Native (`MAX_STREAM_DIMS`).
        for &(rw, rh) in &[
            (2560u32, 1600u32), // 13.3" MacBook Pro / Air Retina
            (2880, 1800),       // 13"/15" MacBook Pro scaled Retina 2x
            (3024, 1964),       // 14" MacBook Pro Liquid Retina XDR
            (3360, 2100),       // 13"/15" MacBook Pro "More Space" 2x
            (3456, 2234),       // 16" MacBook Pro Liquid Retina XDR
            (3840, 2160),       // 4K UHD Retina
        ] {
            assert_eq!(
                fit_within(rw, rh, MAX_STREAM_DIMS.0, MAX_STREAM_DIMS.1),
                (rw, rh),
                "Native Retina {rw}x{rh} must pass through untouched"
            );
            let native_plan = StreamResolution::Native.plan((rw, rh), Some((1920, 1080)), 60);
            assert_eq!(native_plan.output, (rw, rh));
        }
        // 5K Studio Display / 6K Pro Display XDR scale proportionally to 4096x2304 without distortion.
        assert_eq!(
            fit_within(5120, 2880, MAX_STREAM_DIMS.0, MAX_STREAM_DIMS.1),
            (4096, 2304)
        );
        // 16:10 Retina downscaled to 1920x1200 keeps exact 1920x1200 (never 1920x1184).
        assert_eq!(fit_within(2560, 1600, 1920, 1200), (1920, 1200));
        assert_eq!(fit_within(2880, 1800, 1920, 1200), (1920, 1200));
    }

    #[test]
    fn test_stream_resolution_presets_and_bitrate() {
        assert_eq!(StreamResolution::default(), StreamResolution::Native);
        assert_eq!(StreamResolution::parse(""), Some(StreamResolution::Native));
        assert_eq!(StreamResolution::parse("native"), Some(StreamResolution::Native));
        assert_eq!(StreamResolution::parse("4K"), Some(StreamResolution::Fixed2160p));
        assert_eq!(StreamResolution::parse("2k"), Some(StreamResolution::Fixed1440p));
        assert_eq!(StreamResolution::parse("1080p"), Some(StreamResolution::Fixed1080p));
        assert_eq!(StreamResolution::parse("720p"), Some(StreamResolution::Fixed720p));
        assert_eq!(StreamResolution::parse("auto"), Some(StreamResolution::Auto));
        assert_eq!(StreamResolution::parse("8k"), None);
        assert_eq!(StreamResolution::from_index(0), StreamResolution::Native);
        assert_eq!(StreamResolution::from_index(1), StreamResolution::Auto);
        assert_eq!(StreamResolution::from_index(2), StreamResolution::Fixed2160p);
        assert_eq!(StreamResolution::from_index(5), StreamResolution::Fixed720p);
        assert_eq!(StreamResolution::Native.next(), StreamResolution::Auto);
        assert_eq!(StreamResolution::Fixed720p.next(), StreamResolution::Native);
        assert_eq!(StreamResolution::Native.max_output((1600, 900)), MAX_STREAM_DIMS);
        assert_eq!(StreamResolution::Auto.max_output((1600, 900)), (1600, 900));
        assert_eq!(StreamResolution::Fixed1440p.max_output((1600, 900)), (2560, 1440));
        assert_eq!(recommended_bitrate_kbps(1920, 1080, 60), 9_953);
        assert_eq!(recommended_bitrate_kbps(3840, 2160, 60), 39_813);
        assert_eq!(recommended_bitrate_kbps(640, 360, 30), 1_500);

        let native = StreamResolution::Native.plan((3840, 2160), Some((1280, 720)), 60);
        assert_eq!(native.output, (3840, 2160));
        assert_eq!(native.bitrate_kbps, OPTIMAL_STREAM_BITRATE_KBPS);
        let auto = StreamResolution::Auto.plan((3840, 2160), Some((1632, 918)), 60);
        assert_eq!(auto.output, (1632, 896));
        assert_eq!(auto.bitrate_kbps, OPTIMAL_STREAM_BITRATE_KBPS);
        let before_window = StreamResolution::Auto.plan((3840, 2160), None, 60);
        assert_eq!(before_window.output, (1920, 1080));
        assert_eq!(before_window.bitrate_kbps, OPTIMAL_STREAM_BITRATE_KBPS);
        let small_host = StreamResolution::Fixed2160p.plan((1366, 768), None, 60);
        assert_eq!(small_host.output, (1366, 768));
        assert_eq!(small_host.bitrate_kbps, OPTIMAL_STREAM_BITRATE_KBPS);
        for res in [
            StreamResolution::Fixed2160p,
            StreamResolution::Fixed1440p,
            StreamResolution::Fixed1080p,
            StreamResolution::Fixed720p,
        ] {
            let p = res.plan((3840, 2160), None, 60);
            assert_eq!(p.bitrate_kbps, OPTIMAL_STREAM_BITRATE_KBPS);
        }
    }

    #[test]
    fn test_area_scaled_i420_conversion() {
        let white = vec![255u8; 8 * 4 * 4];
        let (mut y, mut u, mut v) = (vec![0u8; 32], vec![0u8; 8], vec![0u8; 8]);
        bgra_to_i420_area_scaled(&white, 8, 4, 8, 4, &mut y, &mut u, &mut v);
        assert!(y.iter().all(|&p| p == 235), "{y:?}");
        assert!(u.iter().chain(&v).all(|&p| p == 128));

        let mut cols = vec![0u8; 4 * 4 * 4];
        for (i, px) in cols.chunks_exact_mut(4).enumerate() {
            let val = if i % 2 == 0 { 255 } else { 0 };
            px.copy_from_slice(&[val, val, val, 255]);
        }
        let (mut y2, mut u2, mut v2) = (vec![0u8; 4], vec![0u8; 1], vec![0u8; 1]);
        bgra_to_i420_area_scaled(&cols, 4, 4, 2, 2, &mut y2, &mut u2, &mut v2);
        assert!(y2.iter().all(|&p| (124..=128).contains(&p)), "{y2:?}");
    }

    #[test]
    fn test_encoder_downscales_to_requested_output() {
        let (w, h) = (2560u32, 1440u32);
        let bgra = vec![200u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);
        enc.set_max_output(1280, 720);
        let frame = enc.encode_bgra(w, h, &bgra).unwrap().expect("encoded frame");
        assert_eq!((frame.width, frame.height), (1280, 720));
        let decoded = ScreenDecoder::new()
            .decode_packet(&frame.payload)
            .unwrap()
            .expect("decoded frame");
        assert_eq!((decoded.width, decoded.height), (1280, 720));
    }

    #[test]
    fn test_yuv444_tile_delta_roundtrip() {
        let w = 256u32;
        let h = 128u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for (i, px) in bgra.chunks_exact_mut(4).enumerate() {
            px[0] = (i % 255) as u8;
            px[1] = ((i * 3) % 255) as u8;
            px[2] = ((i * 7) % 255) as u8;
            px[3] = 255;
        }

        let mut enc = ScreenEncoder::new(w, h, true);
        let mut dec = ScreenDecoder::new();

        let f1 = enc.encode_bgra(w, h, &bgra).unwrap().expect("encoded frame");
        assert!(f1.is_keyframe);
        assert!(f1.is_yuv444);
        let d1 = dec.decode_packet(&f1.payload).unwrap().expect("decoded YUV444 keyframe");
        assert_eq!(d1.width, w);
        assert_eq!(d1.height, h);
        assert_eq!(d1.chroma, ChromaMode::Yuv444);
        assert!(d1.bt709);

        let f2 = enc.encode_bgra(w, h, &bgra).unwrap().expect("encoded frame");
        assert!(!f2.is_keyframe);
        assert!(f2.payload.len() < f1.payload.len() / 2);
        let d2 = dec.decode_packet(&f2.payload).unwrap().expect("decoded YUV444 delta");
        assert_eq!(d1.y_plane, d2.y_plane);
        assert_eq!(d1.u_plane, d2.u_plane);
        assert_eq!(d1.v_plane, d2.v_plane);
    }

    #[test]
    fn test_encoder_accepts_high_fps_and_1000mbps_without_overflow() {
        let (w, h) = (320u32, 180u32);
        let bgra = vec![128u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);
        enc.set_fps(120);
        enc.update_abr(1_000_000, false);
        let frame = enc.encode_bgra(w, h, &bgra).unwrap().expect("encoded frame");
        assert!(frame.is_keyframe);
    }

    #[test]
    fn test_poll_pending_encoded_returns_none_when_idle() {
        let mut enc = ScreenEncoder::new(640, 360, false);
        assert!(enc.poll_pending_encoded().unwrap().is_none());
    }

    #[test]
    fn test_reencode_last_frame_and_decode_recycle() {
        let (w, h) = (320u32, 180u32);
        let bgra = vec![96u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);
        let mut dec = ScreenDecoder::new();

        let idr = enc.encode_bgra(w, h, &bgra).unwrap().expect("IDR frame");
        let d1 = dec.decode_packet(&idr.payload).unwrap().expect("decoded IDR");
        let cap_y = d1.y_plane.capacity();

        let tail = enc
            .reencode_last_frame()
            .unwrap()
            .expect("reencoded tail P-frame");
        assert!(!tail.is_keyframe);
        let d2 = dec
            .decode_packet_with_recycle(&tail.payload, Some(d1))
            .unwrap()
            .expect("decoded tail frame");
        assert_eq!((d2.width, d2.height), (w, h));
        assert!(d2.y_plane.capacity() >= cap_y);

        // Ensure PLI keyframe flag produces an IDR cleanly even on cached re-encode
        enc.request_keyframe();
        let pli = enc
            .reencode_last_frame()
            .unwrap()
            .expect("reencoded PLI IDR");
        assert!(pli.is_keyframe);
    }

    #[test]
    fn test_on_frame_dropped_discards_stale_non_idr_until_keyframe() {
        let (w, h) = (320u32, 180u32);
        let bgra = vec![140u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);

        let first = enc.encode_bgra(w, h, &bgra).unwrap().expect("initial IDR");
        assert!(first.is_keyframe);
        assert!(!enc.discard_until_idr);

        // Simulate local send drop: any stale async P-frame still in hardware queue must be dropped.
        enc.on_frame_dropped();
        assert!(enc.discard_until_idr);
        assert!(
            enc.filter_hw_output(vec![0, 0, 0, 1, 0x41, 0x9A], false, w, h, true)
                .is_none(),
            "stale in-flight P-frame must never escape after on_frame_dropped()"
        );
        assert!(enc.discard_until_idr);

        let recovery = enc.encode_bgra(w, h, &bgra).unwrap().expect("recovery IDR");
        assert!(recovery.is_keyframe);
        assert!(!enc.discard_until_idr);
    }

    #[test]
    fn test_wrap_h264_packet_prefixed_is_zero_copy_and_wire_identical() {
        let raw_nal = [0u8, 0, 0, 1, 0x65, 0x88, 0x84, 0x21];
        let legacy = wrap_h264_packet(1920, 1080, &raw_nal, true, true, VideoCodec::Hevc, false, ChromaSiting::Unknown);

        let mut prefixed = Vec::with_capacity(CODEC_HEADER_LEN + raw_nal.len());
        prefixed.resize(CODEC_HEADER_LEN, 0);
        prefixed.extend_from_slice(&raw_nal);
        let orig_ptr = prefixed.as_ptr();

        let fast =
            wrap_h264_packet_prefixed(1920, 1080, prefixed, true, true, VideoCodec::Hevc, false, ChromaSiting::Unknown);
        assert_eq!(fast.payload.as_ref(), legacy.payload.as_ref());
        assert_eq!(
            fast.payload.as_ptr(),
            orig_ptr,
            "wrap_h264_packet_prefixed must reuse allocation without copying"
        );
    }

    #[test]
    fn test_decoder_rejects_pre_idr_and_mismatched_resolution_pframes() {
        let (w1, h1) = (320u32, 180u32);
        let bgra1 = vec![110u8; (w1 * h1 * 4) as usize];
        let mut enc1 = ScreenEncoder::new(w1, h1, false);
        let idr1 = enc1.encode_bgra(w1, h1, &bgra1).unwrap().unwrap();
        let p1 = enc1.encode_bgra(w1, h1, &bgra1).unwrap().unwrap();
        assert!(!p1.is_keyframe);

        // Fresh decoder must reject a P-frame arriving before any IDR keyframe.
        let mut dec = ScreenDecoder::new();
        assert!(matches!(
            dec.decode_packet(&p1.payload),
            Err(CodecError::NeedKeyframe)
        ));

        // Once IDR1 decodes, P1 at matching resolution decodes cleanly.
        assert!(dec.decode_packet(&idr1.payload).unwrap().is_some());

        // Now simulate a resize to 640x360 whose IDR was lost: a 640x360 P-frame must be rejected!
        let (w2, h2) = (640u32, 360u32);
        let bgra2 = vec![180u8; (w2 * h2 * 4) as usize];
        let mut enc2 = ScreenEncoder::new(w2, h2, false);
        let idr2 = enc2.encode_bgra(w2, h2, &bgra2).unwrap().unwrap();
        let p2 = enc2.encode_bgra(w2, h2, &bgra2).unwrap().unwrap();
        assert!(!p2.is_keyframe);

        assert!(matches!(
            dec.decode_packet(&p2.payload),
            Err(CodecError::NeedKeyframe)
        ));
        let recovered = dec.decode_packet(&idr2.payload).unwrap().expect("recovered 640x360 IDR");
        assert_eq!((recovered.width, recovered.height), (w2, h2));
    }

    #[test]
    fn test_openh264_fallback_clamps_4k_and_max_dims_to_1080p_and_decodes_cleanly() {
        // Counterexample proof: feeding 4096x2304 (36,864 MBs) directly to OpenH264 without our
        // 1080p software-tier clamp previously failed or crawled at <12 FPS; now it clamps to
        // 1920x1080 (preserving 16:9 aspect ratio) and roundtrips cleanly.
        let (w, h) = (4096u32, 2304u32);
        let bgra = vec![164u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);
        enc.set_force_openh264(true);

        let pkt = enc
            .encode_bgra(w, h, &bgra)
            .expect("OpenH264 4K->1080p encode must never fail")
            .expect("IDR frame emitted");
        assert!(pkt.is_keyframe);
        assert_eq!((pkt.width, pkt.height), (1920, 1080));
        assert_eq!(enc.active_codec_tier(), Some(CodecTier::OpenH264Software));
        assert_eq!(packet_video_codec(&pkt.payload), Some(VideoCodec::H264));

        let mut dec = ScreenDecoder::new();
        dec.set_force_openh264(true);
        let planes = dec
            .decode_packet(&pkt.payload)
            .expect("OpenH264 decode must succeed")
            .expect("decoded 1080p planes");
        assert_eq!((planes.width, planes.height), (1920, 1080));
    }

    #[test]
    fn test_openh264_keyframe_request_does_not_trigger_encoder_recreation_storm() {
        let (w, h) = (1280u32, 720u32);
        let bgra = vec![120u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);
        enc.set_force_openh264(true);
        enc.update_abr(10_000, false);

        let f1 = enc.encode_bgra(w, h, &bgra).unwrap().unwrap();
        assert!(f1.is_keyframe);
        let ptr_before = enc.h264.as_ref().unwrap() as *const Encoder as usize;

        // Simulate a PLI keyframe request paired with a minor (<10%) ABR nudge: OpenH264 must emit
        // an intra keyframe in-place WITHOUT tearing down and recreating the encoder instance!
        enc.update_abr(10_400, false);
        enc.request_keyframe();
        assert!(!enc.significant_bitrate_shift());
        let f2 = enc.encode_bgra(w, h, &bgra).unwrap().unwrap();
        assert!(f2.is_keyframe);
        let ptr_after = enc.h264.as_ref().unwrap() as *const Encoder as usize;
        assert_eq!(ptr_before, ptr_after);
    }

    #[test]
    fn test_screen_decoder_release_idle_decoders_drops_state_and_reopens_cleanly() {
        let (w, h) = (640u32, 360u32);
        let bgra = vec![140u8; (w * h * 4) as usize];
        let mut enc = ScreenEncoder::new(w, h, false);
        enc.set_force_openh264(true);
        let f1 = enc.encode_bgra(w, h, &bgra).unwrap().unwrap();
        assert!(f1.is_keyframe);

        let mut dec = ScreenDecoder::new();
        dec.set_force_openh264(true);
        assert!(dec.decode_packet(&f1.payload).unwrap().is_some());
        assert!(dec.h264.is_some());

        // Populate tile canvas to verify `release_idle_decoders` frees both decoders and tile RAM.
        dec.canvas_y = vec![16u8; 4096];
        dec.canvas_u = vec![128u8; 4096];
        dec.canvas_v = vec![128u8; 4096];
        dec.release_idle_decoders();
        assert!(dec.h264.is_none());
        assert!(dec.canvas_y.is_empty());
        assert!(dec.is_awaiting_keyframe());

        // Reopens cleanly on the next IDR keyframe after resume.
        let p = dec.decode_packet(&f1.payload).unwrap().expect("reopened IDR");
        assert_eq!((p.width, p.height), (w, h));
    }

    #[test]
    fn test_hw_tracker_reset_for_reopen_clears_vendor_exclusion_and_error_filter() {
        // Regression proof for v0.2.157: after releasing an idle AMD AMF HEVC decoder,
        // `tried_backends_mask` MUST be cleared to 0 so AMF is NOT excluded on resume!
        let mut tracker = HwDecodeSlotTracker::default();
        let amf_bit: u8 = 1 << 1;
        tracker.record_backend_opened(amf_bit);
        assert_eq!(tracker.tried_backends_mask(), amf_bit);
        tracker.reset_for_reopen();
        assert_eq!(tracker.tried_backends_mask(), 0);

        // Absent vendor DLLs (e.g. nvcuda.dll on an AMD/Intel PC) must not mask real backend errors.
        let errs = vec![
            "NVDEC: LoadLibraryW(nvcuda.dll) failed: 找不到指定模块".to_string(),
            "MF-DXVA: HEVC hardware MFT unavailable".to_string(),
        ];
        assert_eq!(
            format_hw_decoder_open_errors(&errs),
            "MF-DXVA: HEVC hardware MFT unavailable"
        );
    }

    #[test]
    fn test_openh264_decode_preserves_recycled_plane_allocations() {
        // Regression proof: forcing OpenH264 decode (especially on Windows where `decode_h264_hardware`
        // previously consumed and dropped `recycle` on early `None` return) MUST reuse the caller's
        // existing `y_plane` heap allocation across consecutive frames with zero reallocation.
        let (w, h) = (320u32, 180u32);
        let bgra1 = vec![0x44u8; (w * h * 4) as usize];
        let mut bgra2 = bgra1.clone();
        for px in bgra2.chunks_exact_mut(4).take(4096) {
            px[0] = 0xAA;
            px[1] = 0x55;
            px[2] = 0xCC;
        }
        let mut enc = ScreenEncoder::new(w, h, false);
        enc.set_force_openh264(true);
        let f1 = enc.encode_bgra(w, h, &bgra1).unwrap().unwrap();
        let f2 = enc.encode_bgra(w, h, &bgra2).unwrap().unwrap();

        let mut dec = ScreenDecoder::new();
        dec.set_force_openh264(true);
        let p1 = dec
            .decode_packet_with_recycle(&f1.payload, None)
            .unwrap()
            .expect("first OpenH264 frame");
        let y_ptr_1 = p1.y_plane.as_ptr();
        let y_cap_1 = p1.y_plane.capacity();

        let p2 = dec
            .decode_packet_with_recycle(&f2.payload, Some(p1))
            .unwrap()
            .expect("second OpenH264 frame reusing recycled buffer");
        assert_eq!(
            p2.y_plane.as_ptr(),
            y_ptr_1,
            "OpenH264 decode failed to reuse recycled y_plane buffer (dropped recycle)"
        );
        assert_eq!(p2.y_plane.capacity(), y_cap_1);
    }
}
