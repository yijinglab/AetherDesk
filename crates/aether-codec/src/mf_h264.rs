//! Hardware H.264 encoding through a Media Foundation encoder MFT
//! (NVIDIA NVENC, Intel Quick Sync, AMD AMF, ...).
//!
//! Supports two input paths:
//! 1. **VRAM Zero-Copy (`encode_dxgi_surface`)**: binds the MFT to the capture adapter's
//!    `ID3D11Device` via `MFT_ENUM_ADAPTER_LUID` + `IMFDXGIDeviceManager`, and wraps GPU `NV12`
//!    `ID3D11Texture2D` surfaces directly with `MFCreateDXGISurfaceBuffer`.
//! 2. **CPU NV12 fallback (`encode_nv12`)**: feeds system-memory `NV12` buffers when no D3D11
//!    device is supplied or when a hybrid-GPU system encodes on a separate adapter.

use crate::rate_plan::{
    choose_mf_quality_vs_speed, choose_mf_rate_control, mf_peak_bitrate_bps, MfRateControl,
};
use crate::VideoCodec;
use std::{
    collections::VecDeque,
    mem::{size_of, ManuallyDrop},
    sync::OnceLock,
    time::{Duration, Instant},
};
use windows::{
    core::{Interface, GUID, PWSTR, VARIANT},
    Win32::{
        Foundation::LUID,
        Graphics::{
            Direct3D11::{ID3D11Device, ID3D11Texture2D},
            Dxgi::IDXGIDevice,
        },
        Media::MediaFoundation::{
            eAVEncCommonRateControlMode_CBR, eAVEncCommonRateControlMode_LowDelayVBR,
            eAVEncCommonRateControlMode_PeakConstrainedVBR, eAVEncH264VProfile_Base,
            eAVEncH264VProfile_High, eAVEncH264VProfile_Main, eAVEncH265VProfile_Main_420_8,
            ICodecAPI, IMF2DBuffer, IMFActivate, IMFAttributes, IMFDXGIDeviceManager,
            IMFMediaBuffer, IMFMediaEventGenerator, IMFMediaType, IMFSample, IMFTransform,
            MFCreateAttributes, MFCreateDXGIDeviceManager, MFCreateDXGISurfaceBuffer,
            MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFNominalRange_16_235,
            MFStartup, MFTEnum2, MFTEnumEx, MFVideoFormat_H264, MFVideoFormat_HEVC,
            MFVideoPrimaries_BT709, MFVideoTransFunc_709, MFVideoTransferMatrix_BT601,
            MFVideoTransferMatrix_BT709, CODECAPI_AVEncCommonBufferSize,
            CODECAPI_AVEncCommonMaxBitRate, CODECAPI_AVEncCommonMeanBitRate,
            CODECAPI_AVEncCommonQualityVsSpeed, CODECAPI_AVEncCommonRateControlMode,
            CODECAPI_AVEncH264CABACEnable, CODECAPI_AVEncMPVDefaultBPictureCount,
            CODECAPI_AVEncMPVGOPSize, CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVEncVideoMaxNumRefFrame,
            CODECAPI_AVEncVideoMaxQP, CODECAPI_AVLowLatencyMode, METransformHaveOutput,
            METransformNeedInput, MFMediaType_Video, MFSampleExtension_CleanPoint,
            MFVideoFormat_NV12, MFVideoInterlace_Progressive, MFSTARTUP_LITE,
            MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_ADAPTER_LUID, MFT_ENUM_FLAG_ASYNCMFT,
            MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER, MFT_FRIENDLY_NAME_Attribute,
            MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_OF_STREAM,
            MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
            MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER,
            MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
            MFT_REGISTER_TYPE_INFO, MF_EVENT_FLAG_NO_WAIT, MF_E_NOTACCEPTING,
            MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT,
            MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY,
            MF_MT_AVG_BITRATE, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE,
            MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE, MF_MT_MPEG_SEQUENCE_HEADER,
            MF_MT_SUBTYPE, MF_MT_TRANSFER_FUNCTION, MF_MT_VIDEO_NOMINAL_RANGE,
            MF_MT_VIDEO_PRIMARIES, MF_MT_YUV_MATRIX, MF_SA_D3D11_AWARE,
            MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION,
        },
        System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_MULTITHREADED},
    },
};

/// How long to wait for the MFT to ask for the next input frame before probing ProcessInput.
const NEED_INPUT_TIMEOUT: Duration = Duration::from_millis(25);
/// How long to wait for the encoded output of a frame just submitted (25ms gives Intel QSV
/// 2880x1920 IDR frames headroom to complete without backlogging the next frame).
const OUTPUT_TIMEOUT: Duration = Duration::from_millis(25);

fn compute_vbv_bytes(width: u32, height: u32, bitrate_bps: u32, fps: u32) -> u32 {
    let rc_fps = u64::from(fps.clamp(15, 60));
    let pixel_floor =
        (u64::from(width) * u64::from(height) / 5).clamp(256 * 1024, 2 * 1024 * 1024);
    ((u64::from(bitrate_bps) / 8 / rc_fps) * 2).clamp(pixel_floor, 8 * 1024 * 1024) as u32
}

fn is_intel_d3d11_device(device: &ID3D11Device) -> bool {
    unsafe {
        device
            .cast::<IDXGIDevice>()
            .ok()
            .and_then(|d| d.GetAdapter().ok())
            .and_then(|a| a.GetDesc().ok())
            .is_some_and(|desc| desc.VendorId == 0x8086)
    }
}

fn hr_err(context: &str, err: windows::core::Error) -> String {
    format!("{context}: {err}")
}

pub(crate) fn ensure_media_foundation() -> Result<(), String> {
    static STARTED: OnceLock<Result<(), String>> = OnceLock::new();
    STARTED
        .get_or_init(|| unsafe {
            MFStartup(MF_VERSION, MFSTARTUP_LITE).map_err(|e| hr_err("MFStartup", e))
        })
        .clone()
}

fn pack_u32_pair(hi: u32, lo: u32) -> u64 {
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Iterates `(nal_type, start_offset_including_start_code)` over an Annex-B byte stream.
fn annexb_nal_starts(data: &[u8], codec: VideoCodec) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        let (is_start, code_len) = if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            (true, 3)
        } else if i + 4 <= data.len()
            && data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data[i + 3] == 1
        {
            (true, 4)
        } else {
            (false, 0)
        };
        if is_start {
            if let Some(&header) = data.get(i + code_len) {
                let nal_type = match codec {
                    VideoCodec::H264 => header & 0x1F,
                    VideoCodec::Hevc => (header >> 1) & 0x3F,
                    VideoCodec::Av1 => 0,
                };
                out.push((nal_type, i));
            }
            i += code_len;
        } else {
            i += 1;
        }
    }
    out
}

/// Copies the parameter-set NAL units (H.264 SPS/PPS, HEVC VPS/SPS/PPS), with their start codes,
/// out of an Annex-B stream.
fn extract_parameter_sets(data: &[u8], codec: VideoCodec) -> Vec<u8> {
    let starts = annexb_nal_starts(data, codec);
    let mut out = Vec::new();
    for (idx, &(nal_type, start)) in starts.iter().enumerate() {
        let is_parameter_set = match codec {
            VideoCodec::H264 => nal_type == 7 || nal_type == 8,
            VideoCodec::Hevc => matches!(nal_type, 32 | 33 | 34),
            VideoCodec::Av1 => false,
        };
        if is_parameter_set {
            let end = starts.get(idx + 1).map_or(data.len(), |&(_, s)| s);
            out.extend_from_slice(&data[start..end]);
        }
    }
    out
}

pub struct MfH264Encoder {
    activate: IMFActivate,
    transform: IMFTransform,
    events: IMFMediaEventGenerator,
    codec_api: Option<ICodecAPI>,
    _d3d_device: Option<ID3D11Device>,
    _d3d_manager: Option<IMFDXGIDeviceManager>,
    d3d11_surfaces: bool,
    width: u32,
    height: u32,
    name: String,
    fps: u32,
    provides_samples: bool,
    output_buffer_size: u32,
    need_input: u32,
    pending_force_idr: bool,
    consecutive_stalls: u32,
    no_input_since: Option<Instant>,
    last_stall_at: Option<Instant>,
    frame_index: i64,
    epoch: Instant,
    last_pts_100ns: i64,
    cpu_input_ring: [Option<(IMFSample, IMFMediaBuffer, u32)>; 6],
    cpu_ring_cursor: usize,
    ready: VecDeque<(Vec<u8>, bool)>,
    parameter_sets: Vec<u8>,
    /// Profile and level the encoder actually signalled in its SPS (H.264 only). Requesting High
    /// via `MF_MT_MPEG2_PROFILE` can succeed while the hardware still emits Constrained Baseline.
    stream_profile: Option<crate::h264_sps::H264Profile>,
    /// Rate-control mode the driver accepted (see [`choose_mf_rate_control`]).
    rate_control: MfRateControl,
    /// B-frame count / low-latency mode as read back from the driver after configuration.
    b_frames: Option<u32>,
    low_latency: Option<bool>,
    codec: VideoCodec,
}

impl MfH264Encoder {
    /// Opens the first hardware H.264 encoder MFT in CPU NV12 buffer mode.
    pub fn new(
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
    ) -> Result<Self, String> {
        Self::new_with_d3d11(width, height, bitrate_kbps, fps, None, false, codec)
    }

    /// Opens a hardware H.264 encoder MFT, preferring an encoder on `d3d11`'s adapter (`LUID`)
    /// bound to an `IMFDXGIDeviceManager` for zero-copy `ID3D11Texture2D` input. Automatically
    /// falls back to system-memory NV12 mode if no same-adapter D3D11 MFT opens.
    pub fn new_with_d3d11(
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        d3d11: Option<(&ID3D11Device, LUID)>,
        bt709: bool,
        codec: VideoCodec,
    ) -> Result<Self, String> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            ensure_media_foundation()?;

            let mut errors = Vec::new();

            // 1. Same-adapter hardware MFT path.
            // On Intel iGPU (UMA), `MFCreateDXGISurfaceBuffer` with Intel QSV MFT triggers
            // Media Compression / Y-tile RowPitch misalignment (purple/green scanline corruption
            // and 300ms+ stalls). Match OpenUU's proven path: bind the exact same-LUID Intel QSV
            // hardware MFT with GPU CSC -> tightly-packed UMA NV12 (`MFCreateMemoryBuffer`,
            // `pitch == width`) unless `AETHER_INTEL_MFT_D3D11=1` is explicitly set.
            let allow_intel_d3d11 = std::env::var("AETHER_INTEL_MFT_D3D11")
                .ok()
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
            if let Some((device, luid)) = d3d11 {
                let use_d3d_surfaces = !is_intel_d3d11_device(device) || allow_intel_d3d11;
                let d3d_binding = if use_d3d_surfaces {
                    match Self::create_device_manager(device) {
                        Ok(mgr) => Some((device.clone(), mgr)),
                        Err(err) => {
                            errors.push(err);
                            None
                        }
                    }
                } else {
                    None
                };
                let activates = Self::enumerate_activates(Some(luid), codec)?;
                for activate in activates {
                    match Self::open(
                        activate.clone(),
                        width,
                        height,
                        bitrate_kbps,
                        fps,
                        d3d_binding.clone(),
                        bt709,
                        codec,
                    ) {
                        Ok(enc) => return Ok(enc),
                        Err(err) => {
                            let _ = activate.ShutdownObject();
                            errors.push(err);
                        }
                    }
                }
            }

            // 2. Fallback: any hardware encoder MFT in system-memory NV12 mode.
            let activates = Self::enumerate_activates(None, codec)?;
            if activates.is_empty() {
                return Err(if errors.is_empty() {
                    format!("no hardware {} encoder found", codec.label())
                } else {
                    format!(
                        "no usable hardware {} encoder: {}",
                        codec.label(),
                        errors.join("; ")
                    )
                });
            }
            for activate in activates {
                match Self::open(
                    activate.clone(),
                    width,
                    height,
                    bitrate_kbps,
                    fps,
                    None,
                    bt709,
                    codec,
                ) {
                    Ok(enc) => return Ok(enc),
                    Err(err) => {
                        let _ = activate.ShutdownObject();
                        errors.push(err);
                    }
                }
            }

            Err(format!("no usable hardware {} encoder: {}", codec.label(), errors.join("; ")))
        }
    }

    unsafe fn create_device_manager(device: &ID3D11Device) -> Result<IMFDXGIDeviceManager, String> {
        let mut token = 0u32;
        let mut manager: Option<IMFDXGIDeviceManager> = None;
        MFCreateDXGIDeviceManager(&mut token, &mut manager)
            .map_err(|e| hr_err("MFCreateDXGIDeviceManager", e))?;
        let manager = manager.ok_or("DXGI device manager is None")?;
        manager
            .ResetDevice(device, token)
            .map_err(|e| hr_err("IMFDXGIDeviceManager::ResetDevice", e))?;
        Ok(manager)
    }

    unsafe fn enumerate_activates(
        adapter_luid: Option<LUID>,
        codec: VideoCodec,
    ) -> Result<Vec<IMFActivate>, String> {
        let input = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_NV12,
        };
        const MF_VIDEO_FORMAT_AV1: GUID = GUID::from_u128(0x31305641_0000_0010_8000_00aa00389b71);
        let output = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: match codec {
                VideoCodec::H264 => MFVideoFormat_H264,
                VideoCodec::Hevc => MFVideoFormat_HEVC,
                VideoCodec::Av1 => MF_VIDEO_FORMAT_AV1,
            },
        };
        // Include MFT_ENUM_FLAG_ASYNCMFT so Intel QSV hardware MFTs are always discovered.
        let flags = MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER;
        let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
        let mut count = 0u32;

        if let Some(luid) = adapter_luid {
            let mut attrs_opt: Option<IMFAttributes> = None;
            MFCreateAttributes(&mut attrs_opt, 1)
                .map_err(|e| hr_err("MFCreateAttributes", e))?;
            let attrs = attrs_opt.ok_or("IMFAttributes is None")?;
            let luid_bytes =
                std::slice::from_raw_parts(&luid as *const LUID as *const u8, size_of::<LUID>());
            attrs
                .SetBlob(&MFT_ENUM_ADAPTER_LUID, luid_bytes)
                .map_err(|e| hr_err("SetBlob(MFT_ENUM_ADAPTER_LUID)", e))?;
            if MFTEnum2(
                MFT_CATEGORY_VIDEO_ENCODER,
                flags,
                Some(&input as *const _),
                Some(&output as *const _),
                Some(&attrs),
                &mut list,
                &mut count,
            )
            .is_err()
            {
                return Ok(Vec::new());
            }
        } else {
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                flags,
                Some(&input as *const _),
                Some(&output as *const _),
                &mut list,
                &mut count,
            )
            .map_err(|e| hr_err("MFTEnumEx", e))?;
        }

        if list.is_null() || count == 0 {
            if !list.is_null() {
                CoTaskMemFree(Some(list as *const _));
            }
            return Ok(Vec::new());
        }

        let slots = std::slice::from_raw_parts_mut(list, count as usize);
        let mut out = Vec::with_capacity(count as usize);
        for slot in slots.iter_mut() {
            if let Some(act) = slot.take() {
                // Reject Microsoft's built-in CPU software MFT (`H264 Encoder MFT`) so we
                // never silently fall back to 60ms software encoding on Intel QSV hosts.
                let fname = Self::friendly_name(&act, codec);
                let lower = fname.to_ascii_lowercase();
                let is_ms_sw = fname.eq_ignore_ascii_case("H264 Encoder MFT")
                    || lower.contains("microsoft");
                if !is_ms_sw {
                    out.push(act);
                } else {
                    let _ = act.ShutdownObject();
                }
            }
        }
        CoTaskMemFree(Some(list as *const _));
        Ok(out)
    }

    unsafe fn open(
        activate: IMFActivate,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        d3d11: Option<(ID3D11Device, IMFDXGIDeviceManager)>,
        bt709: bool,
        codec: VideoCodec,
    ) -> Result<Self, String> {
        let name = Self::friendly_name(&activate, codec);
        let transform: IMFTransform = activate
            .ActivateObject()
            .map_err(|e| hr_err("ActivateObject", e))?;
        let attrs = transform
            .GetAttributes()
            .map_err(|e| hr_err("GetAttributes", e))?;
        if attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) == 0 {
            return Err(format!("{name}: synchronous MFT is not supported"));
        }
        attrs
            .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
            .map_err(|e| hr_err("MF_TRANSFORM_ASYNC_UNLOCK", e))?;
        let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);

        let (d3d_device, d3d_manager, d3d11_surfaces) = if let Some((dev, mgr)) = d3d11 {
            if attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) == 0 {
                return Err(format!("{name}: MFT is not D3D11-aware"));
            }
            transform
                .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.as_raw() as usize)
                .map_err(|e| hr_err(&format!("{name}: SET_D3D_MANAGER"), e))?;
            (Some(dev), Some(mgr), true)
        } else {
            (None, None, false)
        };

        let max_hw_kbps = 100_000;
        let bitrate_bps = (u64::from(bitrate_kbps.clamp(1_000, max_hw_kbps)) * 1_000)
            .min(u64::from(u32::MAX)) as u32;
        let max_bitrate_bps = mf_peak_bitrate_bps(bitrate_bps, codec == VideoCodec::Hevc);
        let vbv_bytes = compute_vbv_bytes(width, height, bitrate_bps, fps);
        let codec_api: Option<ICodecAPI> = transform.cast().ok();
        let requested_rc = choose_mf_rate_control(
            &name,
            std::env::var("AETHER_MF_RATE_CONTROL").ok().as_deref(),
        );
        let quality_vs_speed = choose_mf_quality_vs_speed(
            &name,
            std::env::var("AETHER_MF_QUALITY_VS_SPEED").ok().as_deref(),
        );
        if let Some(api) = &codec_api {
            Self::apply_low_latency_codec_api(
                api,
                codec,
                bitrate_bps,
                max_bitrate_bps,
                vbv_bytes,
                requested_rc,
                quality_vs_speed,
                false,
            );
        }

        let matrix = if bt709 {
            MFVideoTransferMatrix_BT709.0 as u32
        } else {
            MFVideoTransferMatrix_BT601.0 as u32
        };

        // Encoders require the output type before the input type. Prefer High -> Main -> Base profile
        // for H.264 (CABAC + 8x8 transform keeps crisp text) and Main for HEVC, with 0 B-frames.
        const MF_VIDEO_FORMAT_AV1: GUID = GUID::from_u128(0x31305641_0000_0010_8000_00aa00389b71);
        let out_format = match codec {
            VideoCodec::H264 => MFVideoFormat_H264,
            VideoCodec::Hevc => MFVideoFormat_HEVC,
            VideoCodec::Av1 => MF_VIDEO_FORMAT_AV1,
        };
        let out_type = Self::video_type(&out_format, width, height, fps)?;
        out_type
            .SetUINT32(&MF_MT_AVG_BITRATE, bitrate_bps)
            .map_err(|e| hr_err("MF_MT_AVG_BITRATE", e))?;
        let _ = out_type.SetUINT32(&MF_MT_YUV_MATRIX, matrix);
        let _ = out_type.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32);
        let _ = out_type.SetUINT32(&MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709.0 as u32);
        let _ = out_type.SetUINT32(
            &MF_MT_VIDEO_NOMINAL_RANGE,
            MFNominalRange_16_235.0 as u32,
        );
        let mut set_ok = false;
        match codec {
            VideoCodec::H264 => {
                // Request Level 5.2 (52) via MF_MT_MPEG2_LEVEL so High Profile MFTs are never
                // capped at 62.5 Mbps (Level 4.1/4.2); fall back without explicit level if rejected.
                const MF_MT_MPEG2_LEVEL_ATTR: GUID =
                    GUID::from_u128(0x96f66574_11c5_4015_8666_bff516436da7);
                for profile in [
                    eAVEncH264VProfile_High,
                    eAVEncH264VProfile_Main,
                    eAVEncH264VProfile_Base,
                ] {
                    out_type
                        .SetUINT32(&MF_MT_MPEG2_PROFILE, profile.0 as u32)
                        .map_err(|e| hr_err("MF_MT_MPEG2_PROFILE", e))?;
                    let _ = out_type.SetUINT32(&MF_MT_MPEG2_LEVEL_ATTR, 52);
                    if transform.SetOutputType(0, &out_type, 0).is_ok() {
                        set_ok = true;
                        break;
                    }
                    let _ = out_type.DeleteItem(&MF_MT_MPEG2_LEVEL_ATTR);
                    if transform.SetOutputType(0, &out_type, 0).is_ok() {
                        set_ok = true;
                        break;
                    }
                }
            }
            VideoCodec::Hevc => {
                let _ = out_type
                    .SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH265VProfile_Main_420_8.0 as u32);
                if transform.SetOutputType(0, &out_type, 0).is_ok() {
                    set_ok = true;
                } else {
                    // Some AMD (VCE/VCN) and Intel QSV HEVC MFTs reject an explicit
                    // MF_MT_MPEG2_PROFILE attribute before SetOutputType; strip and retry.
                    let _ = out_type.DeleteItem(&MF_MT_MPEG2_PROFILE);
                    set_ok = transform.SetOutputType(0, &out_type, 0).is_ok();
                }
            }
            VideoCodec::Av1 => {
                set_ok = transform.SetOutputType(0, &out_type, 0).is_ok();
            }
        }
        if !set_ok {
            transform
                .SetOutputType(0, &out_type, 0)
                .map_err(|e| hr_err(&format!("{name}: SetOutputType"), e))?;
        }

        // Negotiate NV12 via GetInputAvailableType first (OpenUU pattern), stripping color matrix
        // on retry and never hardcoding MF_MT_DEFAULT_STRIDE on D3D11 surfaces.
        let mut in_set = false;
        for idx in 0..32u32 {
            let Ok(avail) = transform.GetInputAvailableType(0, idx) else {
                break;
            };
            if avail.GetGUID(&MF_MT_SUBTYPE).ok() == Some(MFVideoFormat_NV12) {
                let _ = avail.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height));
                let _ = avail.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps.max(1), 1));
                let _ = avail.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32);
                if !d3d11_surfaces {
                    let _ = avail.SetUINT32(&MF_MT_DEFAULT_STRIDE, width);
                }
                let _ = avail.SetUINT32(&MF_MT_YUV_MATRIX, matrix);
                let _ = avail.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32);
                let _ = avail.SetUINT32(&MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709.0 as u32);
                let _ = avail.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
                if transform.SetInputType(0, &avail, 0).is_ok() {
                    in_set = true;
                    break;
                }
                let _ = avail.DeleteItem(&MF_MT_YUV_MATRIX);
                let _ = avail.DeleteItem(&MF_MT_VIDEO_PRIMARIES);
                let _ = avail.DeleteItem(&MF_MT_TRANSFER_FUNCTION);
                let _ = avail.DeleteItem(&MF_MT_VIDEO_NOMINAL_RANGE);
                if transform.SetInputType(0, &avail, 0).is_ok() {
                    in_set = true;
                    break;
                }
            }
        }
        if !in_set {
            let in_type = Self::video_type(&MFVideoFormat_NV12, width, height, fps)?;
            if !d3d11_surfaces {
                let _ = in_type.SetUINT32(&MF_MT_DEFAULT_STRIDE, width);
            }
            let _ = in_type.SetUINT32(&MF_MT_YUV_MATRIX, matrix);
            let _ = in_type.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32);
            let _ = in_type.SetUINT32(&MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709.0 as u32);
            let _ = in_type.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32);
            transform
                .SetInputType(0, &in_type, 0)
                .map_err(|e| hr_err(&format!("{name}: SetInputType"), e))?;
        }

        // Many hardware MFT drivers (notably NVIDIA) reset ICodecAPI attributes during SetInputType,
        // so re-apply low-latency properties and read back driver-confirmed values afterward.
        let mut applied_rc = requested_rc;
        if let Some(api) = &codec_api {
            applied_rc = Self::apply_low_latency_codec_api(
                api,
                codec,
                bitrate_bps,
                max_bitrate_bps,
                vbv_bytes,
                requested_rc,
                quality_vs_speed,
                false,
            );
        }
        let b_frames = codec_api.as_ref().and_then(|api| {
            api.GetValue(&CODECAPI_AVEncMPVDefaultBPictureCount)
                .ok()
                .and_then(|v| u32::try_from(&v).ok())
        });
        let low_latency = codec_api.as_ref().and_then(|api| {
            api.GetValue(&CODECAPI_AVLowLatencyMode)
                .ok()
                .and_then(|v| bool::try_from(&v).ok())
        });

        let info = transform
            .GetOutputStreamInfo(0)
            .map_err(|e| hr_err("GetOutputStreamInfo", e))?;
        let provides_flags = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0
            | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32;
        let provides_samples = (info.dwFlags & provides_flags) != 0;
        let output_buffer_size = info.cbSize.max(width * height * 3 / 2);

        let events: IMFMediaEventGenerator = transform
            .cast()
            .map_err(|e| hr_err("IMFMediaEventGenerator", e))?;
        transform
            .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
            .map_err(|e| hr_err("BEGIN_STREAMING", e))?;
        transform
            .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
            .map_err(|e| hr_err("START_OF_STREAM", e))?;

        let mut enc = Self {
            activate,
            transform,
            events,
            codec_api,
            _d3d_device: d3d_device,
            _d3d_manager: d3d_manager,
            d3d11_surfaces,
            width,
            height,
            name,
            fps: fps.max(1),
            provides_samples,
            output_buffer_size,
            need_input: 0,
            pending_force_idr: true,
            consecutive_stalls: 0,
            no_input_since: None,
            last_stall_at: None,
            frame_index: 0,
            epoch: Instant::now(),
            last_pts_100ns: 0,
            cpu_input_ring: Default::default(),
            cpu_ring_cursor: 0,
            ready: VecDeque::new(),
            parameter_sets: Vec::new(),
            stream_profile: None,
            rate_control: applied_rc,
            b_frames,
            low_latency,
            codec,
        };
        enc.load_sequence_header();
        Ok(enc)
    }

    unsafe fn apply_low_latency_codec_api(
        api: &ICodecAPI,
        codec: VideoCodec,
        bitrate_bps: u32,
        max_bitrate_bps: u32,
        vbv_bytes: u32,
        rate_control: MfRateControl,
        quality_vs_speed: u32,
        qp_cap_released: bool,
    ) -> MfRateControl {
        let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &VARIANT::from(true));
        // Try the requested mode first, then fall back through the others; report what was accepted.
        let order = match rate_control {
            MfRateControl::PeakConstrainedVbr => [
                MfRateControl::PeakConstrainedVbr,
                MfRateControl::LowDelayVbr,
                MfRateControl::Cbr,
            ],
            MfRateControl::LowDelayVbr => [
                MfRateControl::LowDelayVbr,
                MfRateControl::PeakConstrainedVbr,
                MfRateControl::Cbr,
            ],
            MfRateControl::Cbr => [
                MfRateControl::Cbr,
                MfRateControl::LowDelayVbr,
                MfRateControl::PeakConstrainedVbr,
            ],
        };
        let mut applied = MfRateControl::Cbr;
        for mode in order {
            let value = match mode {
                MfRateControl::LowDelayVbr => eAVEncCommonRateControlMode_LowDelayVBR.0,
                MfRateControl::PeakConstrainedVbr => {
                    eAVEncCommonRateControlMode_PeakConstrainedVBR.0
                }
                MfRateControl::Cbr => eAVEncCommonRateControlMode_CBR.0,
            };
            if api
                .SetValue(
                    &CODECAPI_AVEncCommonRateControlMode,
                    &VARIANT::from(value as u32),
                )
                .is_ok()
            {
                applied = mode;
                break;
            }
        }
        let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &VARIANT::from(bitrate_bps));
        let _ = api.SetValue(&CODECAPI_AVEncCommonMaxBitRate, &VARIANT::from(max_bitrate_bps));
        let _ = api.SetValue(&CODECAPI_AVEncCommonBufferSize, &VARIANT::from(vbv_bytes));
        let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &VARIANT::from(0u32));
        let _ = api.SetValue(&CODECAPI_AVEncVideoMaxNumRefFrame, &VARIANT::from(1u32));
        // Unlike AMD AMF's `*GOPSize`/`IDRPeriod` (where `0` is officially documented as
        // "infinite GOP / IDR off", see amf.rs), Microsoft's own docs mark
        // `CODECAPI_AVEncMPVGOPSize = 0` as "encoder dependent": different vendors' MF encoder
        // MFTs (Intel/AMD/NVIDIA/Qualcomm, whichever this generic MF-DXVA fallback happens to
        // bind to) are free to interpret it differently, so it cannot be relied on the same way.
        // Chromium's own MediaFoundationVideoEncodeAccelerator uses a 3000-frame default GOP for
        // the same reason (avoiding periodic-GOP/event-driven-keyframe interference without
        // depending on an underspecified value); mirrored here (doubled for HEVC, preserving the
        // codec-specific ratio this file already had) so periodic IDR becomes rare enough to stop
        // competing with the existing event-driven `CODECAPI_AVEncVideoForceKeyFrame` path
        // (`pending_force_idr`, set from `force_keyframe`) instead of firing every 5-20s.
        let gop_frames = if codec == VideoCodec::Hevc { 6_000u32 } else { 3_000u32 };
        let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &VARIANT::from(gop_frames));
        if codec == VideoCodec::H264 {
            let _ = api.SetValue(&CODECAPI_AVEncH264CABACEnable, &VARIANT::from(true));
        }
        let max_qp = if qp_cap_released { 36u32 } else { 28u32 };
        let _ = api.SetValue(&CODECAPI_AVEncVideoMaxQP, &VARIANT::from(max_qp));
        // Balanced quality/speed (40/100) avoids Intel QSV TU7 / extreme fast-mode macroblocking
        // on 2K/4K scrolling text while keeping hardware encode time well within the 60fps budget.
        let _ = api.SetValue(
            &CODECAPI_AVEncCommonQualityVsSpeed,
            &VARIANT::from(quality_vs_speed),
        );
        applied
    }

    unsafe fn video_type(
        subtype: &GUID,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<IMFMediaType, String> {
        let t = MFCreateMediaType().map_err(|e| hr_err("MFCreateMediaType", e))?;
        t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
            .map_err(|e| hr_err("MF_MT_MAJOR_TYPE", e))?;
        t.SetGUID(&MF_MT_SUBTYPE, subtype)
            .map_err(|e| hr_err("MF_MT_SUBTYPE", e))?;
        t.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height))
            .map_err(|e| hr_err("MF_MT_FRAME_SIZE", e))?;
        t.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps.max(1), 1))
            .map_err(|e| hr_err("MF_MT_FRAME_RATE", e))?;
        t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            .map_err(|e| hr_err("MF_MT_INTERLACE_MODE", e))?;
        Ok(t)
    }

    unsafe fn friendly_name(activate: &IMFActivate, codec: VideoCodec) -> String {
        let mut raw = PWSTR::null();
        let mut len = 0u32;
        if activate
            .GetAllocatedString(&MFT_FRIENDLY_NAME_Attribute, &mut raw, &mut len)
            .is_ok()
            && !raw.is_null()
        {
            let name = raw.to_string().unwrap_or_default();
            CoTaskMemFree(Some(raw.0 as *const _));
            if !name.is_empty() {
                return name;
            }
        }
        format!("Hardware {} encoder", codec.label())
    }

    /// Some encoders publish SPS/PPS only in the output media type, not in the byte stream.
    unsafe fn load_sequence_header(&mut self) {
        let Ok(current) = self.transform.GetOutputCurrentType(0) else {
            return;
        };
        let Ok(size) = current.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) else {
            return;
        };
        if size == 0 {
            return;
        }
        let mut blob = vec![0u8; size as usize];
        if current
            .GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut blob, None)
            .is_ok()
        {
            let sets = extract_parameter_sets(&blob, self.codec);
            if !sets.is_empty() {
                self.record_stream_profile(&sets);
                self.parameter_sets = sets;
            }
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether this encoder is bound to the capture adapter's D3D11 device and accepts
    /// VRAM `ID3D11Texture2D` surfaces directly via [`Self::encode_dxgi_surface`].
    pub fn uses_d3d11_surfaces(&self) -> bool {
        self.d3d11_surfaces
    }

    pub fn request_idr(&mut self) {
        self.pending_force_idr = true;
    }

    /// Updates the target FPS metadata without destroying or reopening the MFT.
    pub fn set_fps(&mut self, fps: u32) {
        self.fps = fps.max(1);
    }

    /// Changes the target bitrate without re-creating the encoder (where the driver supports it).
    pub fn set_bitrate(&mut self, bitrate_kbps: u32) -> bool {
        let max_hw_kbps = 100_000;
        let bitrate_bps = (u64::from(bitrate_kbps.clamp(1_000, max_hw_kbps)) * 1_000)
            .min(u64::from(u32::MAX)) as u32;
        let Some(api) = &self.codec_api else {
            return false;
        };
        // Only update MeanBitRate mid-stream; mutating MaxBitRate/BufferSize stalls Intel QSV MFT.
        unsafe {
            api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &VARIANT::from(bitrate_bps))
                .is_ok()
        }
    }

    /// Retained for API parity with [`crate::nvenc::NvencEncoder`]; MFT keeps fixed VBV limits
    /// because runtime VBV changes flush the NVIDIA MFT pipeline.
    pub fn set_idr_boost(&mut self, _factor: u32) {}

    /// Releases (`true`) or restores (`false`) the MaxQP ceiling (`28` <-> `36`).
    pub fn set_qp_cap_released(&mut self, released: bool) {
        if let Some(api) = &self.codec_api {
            let max_qp = if released { 36u32 } else { 28u32 };
            unsafe {
                let _ = api.SetValue(&CODECAPI_AVEncVideoMaxQP, &VARIANT::from(max_qp));
            }
        }
    }

    /// Temporarily tightens MaxQP to 21 for stop-motion settle P-frames.
    pub fn set_sharpness_boost(&mut self, active: bool, qp_cap_released: bool) {
        if let Some(api) = &self.codec_api {
            let max_qp = if active {
                21u32
            } else if qp_cap_released {
                36u32
            } else {
                28u32
            };
            unsafe {
                let _ = api.SetValue(&CODECAPI_AVEncVideoMaxQP, &VARIANT::from(max_qp));
            }
        }
    }

    /// Remembers the profile/level the encoder really produced and logs it once. A hardware MFT can
    /// accept a High output type and still emit Constrained Baseline; that is invisible unless the
    /// SPS is read back, and it is the difference between crisp and smeared text at a given bitrate.
    fn record_stream_profile(&mut self, parameter_sets: &[u8]) {
        if self.codec != VideoCodec::H264 {
            return;
        }
        let Some(profile) = crate::h264_sps::h264_sps_profile(parameter_sets) else {
            return;
        };
        if self.stream_profile == Some(profile) {
            return;
        }
        self.stream_profile = Some(profile);
        if profile.has_cabac() {
            tracing::info!("{}: H.264 stream profile {}", self.name, profile.label());
        } else {
            tracing::warn!(
                "{}: encoder emits {} (no CABAC / 8x8 transform) although High was requested; \
                 text will cost 20-30% more bits at the same sharpness",
                self.name,
                profile.label()
            );
        }
    }

    /// Profile and level read from the encoder's own SPS, once it has produced one.
    pub fn stream_profile(&self) -> Option<crate::h264_sps::H264Profile> {
        self.stream_profile
    }

    /// Driver-confirmed latency settings, e.g. `B=0 LL=on` (`?` when the driver cannot report).
    pub fn latency_flags(&self) -> String {
        let b = self
            .b_frames
            .map_or_else(|| "?".to_string(), |n| n.to_string());
        let ll = match self.low_latency {
            Some(true) => "on",
            Some(false) => "OFF",
            None => "?",
        };
        format!("B={b} LL={ll} RC={}", self.rate_control.label())
    }

    /// Encodes one VRAM-resident `NV12` `ID3D11Texture2D` without copying pixels through CPU RAM.
    pub fn encode_dxgi_surface(
        &mut self,
        nv12_tex: &ID3D11Texture2D,
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        unsafe {
            let buffer = MFCreateDXGISurfaceBuffer(&ID3D11Texture2D::IID, nv12_tex, 0, false)
                .map_err(|e| hr_err("MFCreateDXGISurfaceBuffer", e))?;
            let fallback_len = self.width * self.height * 3 / 2;
            let len = buffer
                .cast::<IMF2DBuffer>()
                .ok()
                .and_then(|b2d| b2d.GetContiguousLength().ok())
                .unwrap_or(fallback_len);
            let _ = buffer.SetCurrentLength(len);
            let sample = MFCreateSample().map_err(|e| hr_err("MFCreateSample", e))?;
            sample
                .AddBuffer(&buffer)
                .map_err(|e| hr_err("AddBuffer", e))?;
            self.submit_sample(sample, force_keyframe)
        }
    }

    /// Encodes one tightly packed CPU NV12 frame (`width * height * 3 / 2` bytes) using a 6-slot
    /// pre-allocated `IMFMediaBuffer` ring to eliminate per-frame 7 MB `VirtualAlloc` page faults.
    pub fn encode_nv12(
        &mut self,
        nv12: &[u8],
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        self.pending_force_idr |= force_keyframe;
        unsafe {
            let len = u32::try_from(nv12.len()).map_err(|_| "frame too large".to_string())?;
            let need = len.max(1);
            let slot_idx = self.cpu_ring_cursor % self.cpu_input_ring.len();
            let need_alloc = match &self.cpu_input_ring[slot_idx] {
                Some((_, _, cap)) => *cap < need,
                None => true,
            };
            if need_alloc {
                let buffer =
                    MFCreateMemoryBuffer(need).map_err(|e| hr_err("MFCreateMemoryBuffer", e))?;
                let sample = MFCreateSample().map_err(|e| hr_err("MFCreateSample", e))?;
                sample
                    .AddBuffer(&buffer)
                    .map_err(|e| hr_err("AddBuffer", e))?;
                self.cpu_input_ring[slot_idx] = Some((sample, buffer, need));
            }
            let (sample, buffer, _) = self.cpu_input_ring[slot_idx]
                .as_ref()
                .expect("CPU NV12 input ring slot initialized")
                .clone();

            // Wait for an explicit METransformNeedInput token BEFORE overwriting the ring slot
            // or calling ProcessInput (Microsoft Async MFT spec: calling ProcessInput when
            // need_input == 0 returns E_UNEXPECTED 0x8000FFFF).
            if !self.wait_for_need_input()? {
                return Ok(self.take_ready());
            }

            let mut ptr: *mut u8 = std::ptr::null_mut();
            buffer
                .Lock(&mut ptr, None, None)
                .map_err(|e| hr_err("input Lock", e))?;
            std::ptr::copy_nonoverlapping(nv12.as_ptr(), ptr, nv12.len());
            let _ = buffer.Unlock();
            buffer
                .SetCurrentLength(len)
                .map_err(|e| hr_err("SetCurrentLength", e))?;
            self.cpu_ring_cursor = self.cpu_ring_cursor.wrapping_add(1);
            self.submit_ready_sample(sample)
        }
    }

    /// Pumps MFT events up to `NEED_INPUT_TIMEOUT` until `self.need_input > 0`.
    /// Returns `Ok(false)` on transient backpressure instead of violating the Async MFT contract.
    unsafe fn wait_for_need_input(&mut self) -> Result<bool, String> {
        if self.pump_events(|enc| enc.need_input > 0, NEED_INPUT_TIMEOUT)? {
            return Ok(true);
        }
        let _ = self.pump_events(|enc| !enc.ready.is_empty(), Duration::ZERO);
        if !self.ready.is_empty() {
            self.consecutive_stalls = 0;
            self.no_input_since = None;
            self.last_stall_at = None;
            return Ok(false);
        }
        let now = Instant::now();
        if self
            .last_stall_at
            .is_some_and(|prev| now.saturating_duration_since(prev) > Duration::from_millis(500))
        {
            self.consecutive_stalls = 0;
            self.no_input_since = None;
        }
        self.last_stall_at = Some(now);
        self.consecutive_stalls = self.consecutive_stalls.saturating_add(1);
        let since = *self.no_input_since.get_or_insert(now);
        if self.consecutive_stalls >= 45 && since.elapsed() >= Duration::from_millis(3_000) {
            return Err(format!(
                "{}: hardware encoder stalled waiting for METransformNeedInput ({} stalls / >3000ms)",
                self.name, self.consecutive_stalls
            ));
        }
        Ok(false)
    }

    unsafe fn submit_sample(
        &mut self,
        sample: IMFSample,
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        self.pending_force_idr |= force_keyframe;
        if !self.wait_for_need_input()? {
            return Ok(self.take_ready());
        }
        self.submit_ready_sample(sample)
    }

    unsafe fn submit_ready_sample(
        &mut self,
        sample: IMFSample,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        let tag_idr = self.pending_force_idr;
        if tag_idr {
            if let Some(api) = &self.codec_api {
                let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &VARIANT::from(1u32));
            }
        }

        let duration = 10_000_000i64 / i64::from(self.fps.max(15));
        let raw_pts = (self.epoch.elapsed().as_nanos() / 100) as i64;
        let pts_100ns = raw_pts.max(self.last_pts_100ns.saturating_add(1));
        self.last_pts_100ns = pts_100ns;
        let _ = sample.SetSampleTime(pts_100ns);
        let _ = sample.SetSampleDuration(duration);

        match self.transform.ProcessInput(0, &sample, 0) {
            Ok(()) => {
                self.need_input = self.need_input.saturating_sub(1);
                if tag_idr {
                    self.pending_force_idr = false;
                }
                self.consecutive_stalls = 0;
                self.no_input_since = None;
                self.last_stall_at = None;
            }
            Err(e) if e.code() == MF_E_NOTACCEPTING => {
                self.need_input = 0;
                let _ = self.pump_events(|enc| !enc.ready.is_empty(), OUTPUT_TIMEOUT);
                return Ok(self.take_ready());
            }
            Err(e) => return Err(hr_err("ProcessInput", e)),
        }
        self.frame_index += 1;

        self.pump_events(|enc| !enc.ready.is_empty(), OUTPUT_TIMEOUT)?;
        Ok(self.take_ready())
    }

    /// Drains any queued hardware encoder output ready after a previous `OUTPUT_TIMEOUT`.
    pub fn poll_pending(&mut self) -> Result<Option<(Vec<u8>, bool)>, String> {
        unsafe {
            self.pump_events(|enc| !enc.ready.is_empty(), Duration::ZERO)?;
            Ok(self.take_ready())
        }
    }

    fn take_ready(&mut self) -> Option<(Vec<u8>, bool)> {
        // Return at most one encoded access unit per call; gluing multiple MFT samples into one
        // packet hides broken P-frames ahead of an IDR and breaks 1-packet-per-frame decoders.
        self.ready.pop_front()
    }

    /// Handles queued MFT events until `done` is true or `timeout` passes. Returns whether `done`.
    unsafe fn pump_events(&mut self, done: fn(&Self) -> bool, timeout: Duration) -> Result<bool, String> {
        let start = Instant::now();
        let deadline = start + timeout;
        loop {
            // Drain all immediately available MFT events before checking `done(self)` so queued
            // `METransformHaveOutput` samples are never stranded behind `METransformNeedInput`
            // (which would exhaust Intel QSV's internal output sample pool and stall `NeedInput`).
            loop {
                match self.events.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                    Ok(event) => {
                        let kind = event.GetType().map_err(|e| hr_err("event GetType", e))?;
                        if kind == METransformNeedInput.0 as u32 {
                            self.need_input += 1;
                        } else if kind == METransformHaveOutput.0 as u32 {
                            self.collect_output()?;
                        }
                    }
                    Err(err) if err.code() == MF_E_NO_EVENTS_AVAILABLE => break,
                    Err(err) => return Err(hr_err("GetEvent", err)),
                }
            }

            if done(self) {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            // Spin-yield during the first 3ms so GPU NVENC/QSV/AMF completion never stalls
            // on OS timer sleep latency; fall back to 1ms sleep only if hardware takes longer.
            if start.elapsed() < Duration::from_millis(3) {
                std::hint::spin_loop();
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    unsafe fn collect_output(&mut self) -> Result<(), String> {
        let own_sample = if self.provides_samples {
            None
        } else {
            let sample = MFCreateSample().map_err(|e| hr_err("MFCreateSample", e))?;
            let buffer = MFCreateMemoryBuffer(self.output_buffer_size)
                .map_err(|e| hr_err("MFCreateMemoryBuffer", e))?;
            sample
                .AddBuffer(&buffer)
                .map_err(|e| hr_err("AddBuffer", e))?;
            Some(sample)
        };

        let mut out = [MFT_OUTPUT_DATA_BUFFER {
            dwStreamID: 0,
            pSample: ManuallyDrop::new(own_sample),
            dwStatus: 0,
            pEvents: ManuallyDrop::new(None),
        }];
        let mut status = 0u32;
        let result = self.transform.ProcessOutput(0, &mut out, &mut status);
        let sample = ManuallyDrop::take(&mut out[0].pSample);
        drop(ManuallyDrop::take(&mut out[0].pEvents));

        match result {
            Ok(()) => {
                if let Some(sample) = sample {
                    self.store_output(&sample)?;
                }
                Ok(())
            }
            Err(err) if err.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                let new_type = self
                    .transform
                    .GetOutputAvailableType(0, 0)
                    .map_err(|e| hr_err("GetOutputAvailableType", e))?;
                self.transform
                    .SetOutputType(0, &new_type, 0)
                    .map_err(|e| hr_err("SetOutputType after stream change", e))?;
                if let Ok(info) = self.transform.GetOutputStreamInfo(0) {
                    let provides_flags = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0
                        | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0)
                        as u32;
                    self.provides_samples = (info.dwFlags & provides_flags) != 0;
                    self.output_buffer_size = info.cbSize.max(self.width * self.height * 3 / 2);
                }
                self.load_sequence_header();
                // Microsoft Async MFT contract: NEVER call ProcessOutput a second time without
                // consuming a new METransformHaveOutput event from IMFMediaEventGenerator::GetEvent
                // (doing so causes Intel QSV MFT to fail with E_UNEXPECTED 0x8000FFFF). Return Ok(())
                // so `pump_events` immediately drains the queued METransformHaveOutput event.
                Ok(())
            }
            Err(err) if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(()),
            Err(err) => Err(hr_err("ProcessOutput", err)),
        }
    }

    unsafe fn store_output(&mut self, sample: &IMFSample) -> Result<(), String> {
        let buffer = sample
            .ConvertToContiguousBuffer()
            .map_err(|e| hr_err("ConvertToContiguousBuffer", e))?;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len = 0u32;
        buffer
            .Lock(&mut ptr, None, Some(&mut len as *mut u32))
            .map_err(|e| hr_err("output Lock", e))?;
        let bs_len = len as usize;
        let mut bytes = Vec::with_capacity(crate::CODEC_HEADER_LEN + bs_len);
        if bs_len > 0 {
            bytes.resize(crate::CODEC_HEADER_LEN, 0);
            bytes.extend_from_slice(std::slice::from_raw_parts(ptr, bs_len));
        }
        let _ = buffer.Unlock();
        if bytes.len() <= crate::CODEC_HEADER_LEN {
            return Ok(());
        }

        let raw_bs = &bytes[crate::CODEC_HEADER_LEN..];
        let (has_idr, has_param_sets) = if self.codec == VideoCodec::Av1 {
            (
                crate::av1_obu::is_av1_keyframe(raw_bs),
                crate::av1_obu::has_av1_sequence_header(raw_bs),
            )
        } else {
            let nals = annexb_nal_starts(raw_bs, self.codec);
            let idr = nals.iter().any(|&(t, _)| match self.codec {
                VideoCodec::H264 => t == 5,
                VideoCodec::Hevc => matches!(t, 19 | 20 | 21),
                VideoCodec::Av1 => false,
            });
            let ps = nals.iter().any(|&(t, _)| match self.codec {
                VideoCodec::H264 => t == 7,
                VideoCodec::Hevc => t == 33,
                VideoCodec::Av1 => false,
            });
            (idr, ps)
        };
        let clean_point = sample.GetUINT32(&MFSampleExtension_CleanPoint).unwrap_or(0) != 0;
        let keyframe = has_idr || clean_point;

        if has_param_sets {
            let sets = extract_parameter_sets(raw_bs, self.codec);
            if !sets.is_empty() {
                self.record_stream_profile(&sets);
                self.parameter_sets = sets;
            }
        } else if keyframe && !self.parameter_sets.is_empty() {
            let mut with_sets =
                Vec::with_capacity(crate::CODEC_HEADER_LEN + self.parameter_sets.len() + raw_bs.len());
            with_sets.resize(crate::CODEC_HEADER_LEN, 0);
            with_sets.extend_from_slice(&self.parameter_sets);
            with_sets.extend_from_slice(raw_bs);
            bytes = with_sets;
        }
        self.consecutive_stalls = 0;
        self.no_input_since = None;
        self.last_stall_at = None;
        self.ready.push_back((bytes, keyframe));
        Ok(())
    }
}

impl Drop for MfH264Encoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            let _ = self.activate.ShutdownObject();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parameter_set_extraction() {
        let stream = [
            0, 0, 0, 1, 0x67, 1, 2, // SPS
            0, 0, 1, 0x68, 3, // PPS
            0, 0, 0, 1, 0x65, 9, 9, // IDR
        ];
        let nals: Vec<u8> = annexb_nal_starts(&stream, VideoCodec::H264)
            .iter()
            .map(|&(t, _)| t)
            .collect();
        assert_eq!(nals, vec![7, 8, 5]);
        assert_eq!(
            extract_parameter_sets(&stream, VideoCodec::H264),
            vec![0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3]
        );
    }
}
