//! Zero-copy Direct NVENC hardware encoder (`nvEncodeAPI64.dll` over `ID3D11Device`).
//!
//! Dynamically loads NVIDIA's driver-bundled `nvEncodeAPI64.dll` at runtime (no proprietary SDK
//! headers or DLLs are linked or redistributed), verifies the capture D3D11 adapter belongs to
//! NVIDIA (`VendorId == 0x10DE`), and encodes GPU `NV12` `ID3D11Texture2D` surfaces directly via
//! `NV_ENC_PRESET_P4_GUID` (Quality profile; `P1` + CBR as the Safe fallback) +
//! `NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY` with zero lookahead and zero
//! frame reordering (`~1.0–1.5 ms` at 1080p vs `~100 ms` on Media Foundation async MFTs).

use crate::{
    nvenc_ffi::{
        NvEncConfig, NvEncConfigH264VuiParameters, NvEncCreateBitstreamBuffer,
        NvEncInitializeParams, NvEncLockBitstream, NvEncMapInputResource,
        NvEncOpenEncodeSessionExParams, NvEncPicParams, NvEncPresetConfig,
        NvEncQp, NvEncRcParams,
        NvEncReconfigureParams, NvEncRegisterResource, NvEncodeApiFunctionList, NvGuid,
        NvencStatus, PfnNvEncodeAPICreateInstance, PfnNvEncodeAPIGetMaxSupportedVersion,
        NVENCAPI_MAJOR_VERSION, NVENCAPI_MINOR_VERSION, NVENCAPI_VERSION,
        NVENC_INFINITE_GOPLENGTH, NV_ENCODE_API_FUNCTION_LIST_VER, NV_ENC_BUFFER_FORMAT_ABGR,
        NV_ENC_BUFFER_FORMAT_ARGB, NV_ENC_BUFFER_FORMAT_NV12, NV_ENC_BUFFER_FORMAT_UNDEFINED,
        NV_ENC_CODEC_H264_GUID, NV_ENC_CODEC_HEVC_GUID, NV_ENC_CONFIG_VER,
        NV_ENC_CREATE_BITSTREAM_BUFFER_VER, NV_ENC_DEVICE_TYPE_DIRECTX, NV_ENC_ERR_NEED_MORE_INPUT,
        NV_ENC_H264_ADAPTIVE_TRANSFORM_ENABLE, NV_ENC_H264_ENTROPY_CODING_MODE_CABAC,
        NV_ENC_H264_PROFILE_HIGH_GUID, NV_ENC_HEVC_PROFILE_FREXT_GUID,
        NV_ENC_HEVC_PROFILE_MAIN_GUID, NV_ENC_INITIALIZE_PARAMS_VER, NV_ENC_INPUT_IMAGE,
        NV_ENC_INPUT_RESOURCE_TYPE_DIRECTX, NV_ENC_LOCK_BITSTREAM_VER,
        NV_ENC_MAP_INPUT_RESOURCE_VER, NV_ENC_MULTI_PASS_DISABLED,
        NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER, NV_ENC_PARAMS_FRAME_FIELD_MODE_FRAME,
        NV_ENC_PARAMS_RC_CBR, NV_ENC_PARAMS_RC_VBR, NV_ENC_PIC_FLAG_FORCEIDR,
        NV_ENC_PIC_FLAG_OUTPUT_SPSPPS, NV_ENC_PIC_PARAMS_VER, NV_ENC_PIC_STRUCT_FRAME,
        NV_ENC_PIC_TYPE_I, NV_ENC_PIC_TYPE_IDR, NV_ENC_PIC_TYPE_P, NV_ENC_PRESET_CONFIG_VER,
        NV_ENC_PRESET_P1_GUID, NV_ENC_PRESET_P2_GUID, NV_ENC_PRESET_P4_GUID, NV_ENC_RC_PARAMS_VER,
        NV_ENC_RECONFIGURE_PARAMS_VER, NV_ENC_REGISTER_RESOURCE_VER, NV_ENC_SUCCESS,
        NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY,
    },
    rate_plan::{rc_bitfields, NvencProfile, RatePlan},
    VideoCodec,
};
use core::ffi::{c_void, CStr};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use windows::{
    core::{s, w, Interface},
    Win32::{
        Foundation::{FreeLibrary, BOOL, HMODULE},
        Graphics::{
            Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0},
            Direct3D11::{
                D3D11CreateDevice, ID3D11Device, ID3D11Multithread, ID3D11Texture2D,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_FLAG,
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
            },
            Dxgi::{
                Common::{
                    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_B8G8R8A8_UNORM_SRGB, DXGI_FORMAT_NV12,
                    DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_FORMAT_R8G8B8A8_UNORM_SRGB,
                },
                CreateDXGIFactory1, IDXGIAdapter, IDXGIDevice, IDXGIFactory1,
                DXGI_ADAPTER_FLAG_SOFTWARE,
            },
        },
        System::LibraryLoader::{GetProcAddress, LoadLibraryW},
    },
};

const NVIDIA_PCI_VENDOR_ID: u32 = 0x10DE;
const AMD_PCI_VENDOR_ID: u32 = 0x1002;
const INTEL_PCI_VENDOR_ID: u32 = 0x8086;

struct D3d11LockGuard<'a>(Option<&'a ID3D11Multithread>);

impl<'a> D3d11LockGuard<'a> {
    fn acquire(mt: Option<&'a ID3D11Multithread>) -> Self {
        if let Some(lock) = mt {
            unsafe {
                lock.Enter();
            }
        }
        Self(mt)
    }
}

impl Drop for D3d11LockGuard<'_> {
    fn drop(&mut self) {
        if let Some(lock) = self.0 {
            unsafe {
                lock.Leave();
            }
        }
    }
}

struct MappedInputGuard<'a> {
    session: &'a NvencSession,
    mapped: *mut c_void,
}

impl Drop for MappedInputGuard<'_> {
    fn drop(&mut self) {
        if !self.mapped.is_null() {
            if let Some(unmap) = self.session.fns.nv_enc_unmap_input_resource {
                unsafe {
                    let _ = unmap(self.session.encoder, self.mapped);
                }
            }
        }
    }
}

struct BitstreamLockGuard<'a> {
    session: &'a NvencSession,
    bitstream: *mut c_void,
}

impl Drop for BitstreamLockGuard<'_> {
    fn drop(&mut self) {
        if !self.bitstream.is_null() {
            if let Some(unlock) = self.session.fns.nv_enc_unlock_bitstream {
                unsafe {
                    let _ = unlock(self.session.encoder, self.bitstream);
                }
            }
        }
    }
}

struct NvencSession {
    dll: HMODULE,
    fns: NvEncodeApiFunctionList,
    encoder: *mut c_void,
    bitstream_buf: *mut c_void,
    registered: HashMap<usize, (ID3D11Texture2D, *mut c_void)>,
    multithread: Option<ID3D11Multithread>,
    _device: ID3D11Device,
}

impl NvencSession {
    fn nvenc_err(&self, ctx: &str, status: NvencStatus) -> String {
        let detail = if !self.encoder.is_null() {
            if let Some(get_err) = self.fns.nv_enc_get_last_error_string {
                let ptr = unsafe { get_err(self.encoder) };
                if !ptr.is_null() {
                    let msg = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
                    if !msg.is_empty() {
                        return format!("{ctx}: status {status} ({msg})");
                    }
                }
            }
            String::new()
        } else {
            String::new()
        };
        let _ = detail;
        format!("{ctx}: status {status}")
    }
}

impl Drop for NvencSession {
    fn drop(&mut self) {
        let _lock = D3d11LockGuard::acquire(self.multithread.as_ref());
        if !self.encoder.is_null() {
            if let Some(unreg) = self.fns.nv_enc_unregister_resource {
                for (_, (tex, handle)) in self.registered.drain() {
                    if !handle.is_null() {
                        unsafe {
                            let _ = unreg(self.encoder, handle);
                        }
                    }
                    drop(tex);
                }
            } else {
                self.registered.clear();
            }

            if !self.bitstream_buf.is_null() {
                if let Some(destroy_bs) = self.fns.nv_enc_destroy_bitstream_buffer {
                    unsafe {
                        let _ = destroy_bs(self.encoder, self.bitstream_buf);
                    }
                }
                self.bitstream_buf = core::ptr::null_mut();
            }

            if let Some(destroy_enc) = self.fns.nv_enc_destroy_encoder {
                unsafe {
                    let _ = destroy_enc(self.encoder);
                }
            }
            self.encoder = core::ptr::null_mut();
        } else {
            self.registered.clear();
        }
        drop(_lock);

        if !self.dll.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.dll);
            }
        }
    }
}

/// Writes `plan` into the NVENC rate-control block (mode, bitrates, VBV, QP limits, AQ).
fn apply_rate_plan(rc: &mut NvEncRcParams, plan: &RatePlan, idr_scale: u8) {
    let qp = |l: crate::rate_plan::QpLimits| NvEncQp {
        qp_inter_p: l.inter_p,
        qp_inter_b: l.inter_p,
        qp_intra: l.intra,
    };
    rc.version = NV_ENC_RC_PARAMS_VER;
    rc.rate_control_mode = if plan.vbr {
        NV_ENC_PARAMS_RC_VBR
    } else {
        NV_ENC_PARAMS_RC_CBR
    };
    rc.average_bit_rate = plan.average_bps;
    rc.max_bit_rate = plan.max_bps;
    rc.vbv_buffer_size = plan.vbv_bits;
    rc.vbv_initial_delay = plan.vbv_bits;
    rc.multi_pass = NV_ENC_MULTI_PASS_DISABLED;
    rc.low_delay_key_frame_scale = idr_scale.clamp(2, 4);
    if let Some(min) = plan.min_qp {
        rc.min_qp = qp(min);
    }
    if let Some(max) = plan.max_qp {
        rc.max_qp = qp(max);
    }
    // Spatial AQ on, lookahead and temporal AQ off, zero reorder delay on (all decided by the plan).
    rc.bitfields = rc_bitfields(rc.bitfields, plan);
}

fn set_bt709_vui(vui: &mut NvEncConfigH264VuiParameters, full_range: bool) {
    vui.video_signal_type_present_flag = 1;
    vui.video_format = 5; // Unspecified
    vui.video_full_range_flag = u32::from(full_range);
    vui.colour_description_present_flag = 1;
    vui.colour_primaries = 1; // BT.709
    vui.transfer_characteristics = 1; // BT.709
    vui.colour_matrix = 1; // BT.709
}

fn configure_low_latency_config(
    cfg: &mut NvEncConfig,
    codec: VideoCodec,
    plan: &RatePlan,
    idr_scale: u8,
    yuv444: bool,
    enable_intra_refresh: bool,
) {
    cfg.version = NV_ENC_CONFIG_VER;
    cfg.profile_guid = match codec {
        VideoCodec::H264 => NV_ENC_H264_PROFILE_HIGH_GUID,
        VideoCodec::Hevc if yuv444 => NV_ENC_HEVC_PROFILE_FREXT_GUID,
        VideoCodec::Hevc => NV_ENC_HEVC_PROFILE_MAIN_GUID,
        VideoCodec::Av1 => NV_ENC_HEVC_PROFILE_MAIN_GUID,
    };
    cfg.gop_length = NVENC_INFINITE_GOPLENGTH;
    cfg.frame_interval_p = 1; // IPP (no B-frames)
    cfg.frame_field_mode = NV_ENC_PARAMS_FRAME_FIELD_MODE_FRAME;

    apply_rate_plan(&mut cfg.rc_params, plan, idr_scale);
    // Protect 4:2:0 Cb/Cr chroma planes by -2 QP (~21% finer quantization step) so slow scrolling
    // over 1px colored IDE/web text never starves Cb/Cr into greenish deadzone skips.
    let chroma_qp_offset: i8 = if yuv444 { 0 } else { -2 };
    cfg.rc_params.cb_qp_index_offset = chroma_qp_offset;
    cfg.rc_params.cr_qp_index_offset = chroma_qp_offset;

    unsafe {
        match codec {
            VideoCodec::H264 => {
                let h = &mut cfg.encode_codec_config.h264_config;
                h.idr_period = NVENC_INFINITE_GOPLENGTH;
                h.max_num_ref_frames = 1;
                h.slice_mode = 0;
                h.slice_mode_data = 0;
                h.chroma_format_idc = 1;
                h.entropy_coding_mode = NV_ENC_H264_ENTROPY_CODING_MODE_CABAC;
                h.adaptive_transform_mode = NV_ENC_H264_ADAPTIVE_TRANSFORM_ENABLE;
                // repeatSPSPPS = 1 (bit 12); clear disableSPSPPS (7), buffering/picTiming SEI (4, 5).
                // Enable on-demand gradual Intra-Refresh (bit 10) with period = 0 (only fires when
                // `force_intra_refresh_with_frame_cnt > 0` is stamped on a frame).
                let ir_bit = if enable_intra_refresh { 1u32 << 10 } else { 0 };
                h.bitfields = (h.bitfields | (1 << 12) | ir_bit)
                    & !((1 << 4) | (1 << 5) | (1 << 7) | if enable_intra_refresh { 0 } else { 1 << 10 });
                h.intra_refresh_period = 0;
                h.intra_refresh_cnt = if enable_intra_refresh { 15 } else { 0 };
                set_bt709_vui(&mut h.h264_vui_parameters, false);
            }
            VideoCodec::Hevc => {
                let h = &mut cfg.encode_codec_config.hevc_config;
                // Enable High Tier (`NV_ENC_TIER_HEVC_HIGH = 1`) so 4K60 streams above 30-40 Mbps
                // never trip ITU-T H.265 L5.0/L5.1 Main-Tier bitrate caps (`NV_ENC_ERR_INVALID_PARAM`).
                h.tier = 1;
                h.idr_period = NVENC_INFINITE_GOPLENGTH;
                h.max_num_ref_frames_in_dpb = 1;
                h.slice_mode = 0;
                h.slice_mode_data = 0;
                let chroma_idc: u32 = if yuv444 { 3 } else { 1 };
                // repeatSPSPPS = 1 (bit 7), chromaFormatIDC (bits 9..10), pixelBitDepthMinus8 = 0 (11..13);
                // clear SEI (2, 3), disableSPSPPS (6); toggle on-demand enableIntraRefresh (bit 8).
                let ir_bit = if enable_intra_refresh { 1u32 << 8 } else { 0 };
                h.bitfields = (h.bitfields
                    & !((1 << 2) | (1 << 3) | (1 << 6) | (1 << 8) | (0b11 << 9) | (0b111 << 11)))
                    | (1 << 7)
                    | ir_bit
                    | (chroma_idc << 9);
                h.intra_refresh_period = 0;
                h.intra_refresh_cnt = if enable_intra_refresh { 15 } else { 0 };
                set_bt709_vui(&mut h.hevc_vui_parameters, yuv444);
            }
            VideoCodec::Av1 => {}
        }
    }
}

/// Zero-copy direct NVENC hardware encoder sharing the capture `ID3D11Device`.
pub struct NvencEncoder {
    session: NvencSession,
    encode_config: Box<NvEncConfig>,
    init_params: NvEncInitializeParams,
    width: u32,
    height: u32,
    codec: VideoCodec,
    yuv444: bool,
    preset_tag: &'static str,
    idr_scale: u8,
    profile: NvencProfile,
    /// QP ceiling lifted because the link is congested (see [`Self::set_qp_cap_released`]).
    qp_cap_released: bool,
    /// Temporary tight QP ceiling (19/20) for stop-motion text sharpening settle P-frames.
    sharpness_boost: bool,
    /// Active when <1.2% of desktop pixels changed (e.g. cursor blink / clock tick).
    micro_dirty: bool,
    /// Latched when the driver rejects live VBV buffer resize so subsequent `reconfigure_rate`
    /// calls skip redundant double `nvEncReconfigureEncoder` driver round-trips under D3D11 lock.
    vbv_locked: bool,
    intra_refresh_supported: bool,
    pending_intra_refresh_frames: u32,
    frame_idx: u32,
    epoch: std::time::Instant,
    last_pts_100ns: u64,
}

// SAFETY: Every D3D11 and NVENC access is synchronized via `ID3D11Multithread` (`SetMultithreadProtected(1)`
// + `Enter`/`Leave` guards) and `NvencEncoder` is uniquely owned (`&mut self`) on the host encoder thread.
unsafe impl Send for NvencEncoder {}

impl NvencEncoder {
    #[allow(clippy::too_many_arguments)]
    pub fn new_d3d11(
        device: &ID3D11Device,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
        profile: NvencProfile,
        yuv444: bool,
    ) -> Result<Self, String> {
        if codec == VideoCodec::Av1 {
            return Err("NVENC 11.1 does not expose AV1; delegating to MF/AMF/VPL AV1".into());
        }
        if yuv444 && codec != VideoCodec::Hevc {
            return Err("NVENC hardware 4:4:4 encoding requires HEVC".into());
        }
        let dxgi_dev: IDXGIDevice = device
            .cast()
            .map_err(|e| format!("ID3D11Device -> IDXGIDevice: {e}"))?;
        let adapter = unsafe { dxgi_dev.GetAdapter() }
            .map_err(|e| format!("IDXGIDevice::GetAdapter: {e}"))?;
        let desc = unsafe { adapter.GetDesc() }
            .map_err(|e| format!("IDXGIAdapter::GetDesc: {e}"))?;
        if desc.VendorId != NVIDIA_PCI_VENDOR_ID {
            return Err(format!(
                "D3D11 adapter vendor 0x{:04x} is not NVIDIA",
                desc.VendorId
            ));
        }

        let multithread = device.cast::<ID3D11Multithread>().ok();
        if let Some(ref mt) = multithread {
            unsafe {
                let _ = mt.SetMultithreadProtected(BOOL(1));
            }
        }

        let dll = unsafe { LoadLibraryW(w!("nvEncodeAPI64.dll")) }
            .map_err(|e| format!("LoadLibraryW(nvEncodeAPI64.dll) failed: {e}"))?;

        let mut session = NvencSession {
            dll,
            fns: NvEncodeApiFunctionList {
                version: NV_ENCODE_API_FUNCTION_LIST_VER,
                ..Default::default()
            },
            encoder: core::ptr::null_mut(),
            bitstream_buf: core::ptr::null_mut(),
            registered: HashMap::new(),
            multithread,
            _device: device.clone(),
        };

        unsafe {
            let max_ver_proc = GetProcAddress(dll, s!("NvEncodeAPIGetMaxSupportedVersion"))
                .ok_or_else(|| "NvEncodeAPIGetMaxSupportedVersion symbol missing".to_string())?;
            let get_max_ver: PfnNvEncodeAPIGetMaxSupportedVersion =
                core::mem::transmute(max_ver_proc);
            let mut max_ver = 0u32;
            let st = get_max_ver(&mut max_ver);
            if st != NV_ENC_SUCCESS {
                return Err(format!("NvEncodeAPIGetMaxSupportedVersion failed ({st})"));
            }
            let driver_major = max_ver >> 4;
            let driver_minor = max_ver & 0xF;
            if (driver_major, driver_minor) < (NVENCAPI_MAJOR_VERSION, NVENCAPI_MINOR_VERSION) {
                return Err(format!(
                    "NVIDIA driver NVENC {driver_major}.{driver_minor} < {NVENCAPI_MAJOR_VERSION}.{NVENCAPI_MINOR_VERSION}"
                ));
            }

            let create_proc = GetProcAddress(dll, s!("NvEncodeAPICreateInstance"))
                .ok_or_else(|| "NvEncodeAPICreateInstance symbol missing".to_string())?;
            let create_inst: PfnNvEncodeAPICreateInstance = core::mem::transmute(create_proc);
            let st = create_inst(&mut session.fns);
            if st != NV_ENC_SUCCESS {
                return Err(format!("NvEncodeAPICreateInstance failed ({st})"));
            }
        }

        let open_session_ex = session
            .fns
            .nv_enc_open_encode_session_ex
            .ok_or_else(|| "nvEncOpenEncodeSessionEx missing".to_string())?;
        let get_preset_ex = session
            .fns
            .nv_enc_get_encode_preset_config_ex
            .ok_or_else(|| "nvEncGetEncodePresetConfigEx missing".to_string())?;
        let init_enc = session
            .fns
            .nv_enc_initialize_encoder
            .ok_or_else(|| "nvEncInitializeEncoder missing".to_string())?;
        let create_bs = session
            .fns
            .nv_enc_create_bitstream_buffer
            .ok_or_else(|| "nvEncCreateBitstreamBuffer missing".to_string())?;

        let _lock = D3d11LockGuard::acquire(session.multithread.as_ref());

        let mut open_params = NvEncOpenEncodeSessionExParams {
            version: NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER,
            device_type: NV_ENC_DEVICE_TYPE_DIRECTX,
            device: device.as_raw(),
            api_version: NVENCAPI_VERSION,
            ..Default::default()
        };
        let st = unsafe { open_session_ex(&mut open_params, &mut session.encoder) };
        if st != NV_ENC_SUCCESS || session.encoder.is_null() {
            return Err(session.nvenc_err("nvEncOpenEncodeSessionEx", st));
        }

        let codec_guid: NvGuid = match codec {
            VideoCodec::H264 => NV_ENC_CODEC_H264_GUID,
            VideoCodec::Hevc => NV_ENC_CODEC_HEVC_GUID,
            VideoCodec::Av1 => return Err("NVENC 11.1 does not expose AV1".into()),
        };

        // Quality: use ultra-fast NVENC P2 at >=2560x1440 or 4:4:4 (1.5-3 ms 4K encode time with
        // zero DWM drag contention; paired with `-2` chroma QP offset & 135 ms crisp settle P-frame),
        // while keeping P4 at <=1920x1200 4:2:0.
        let preset_candidates: &[(NvGuid, &'static str)] = match profile {
            NvencProfile::Quality if width >= 2560 || height >= 1440 || yuv444 => &[
                (NV_ENC_PRESET_P2_GUID, "P2"),
                (NV_ENC_PRESET_P4_GUID, "P4"),
                (NV_ENC_PRESET_P1_GUID, "P1"),
            ],
            NvencProfile::Quality => &[
                (NV_ENC_PRESET_P4_GUID, "P4"),
                (NV_ENC_PRESET_P2_GUID, "P2"),
                (NV_ENC_PRESET_P1_GUID, "P1"),
            ],
            NvencProfile::Safe => &[(NV_ENC_PRESET_P1_GUID, "P1")],
        };

        let mut preset_cfg = NvEncPresetConfig {
            version: NV_ENC_PRESET_CONFIG_VER,
            ..Default::default()
        };
        let mut chosen_preset = preset_candidates[0];
        let mut preset_st = NV_ENC_SUCCESS;
        for &(cand_guid, cand_name) in preset_candidates {
            preset_cfg = NvEncPresetConfig {
                version: NV_ENC_PRESET_CONFIG_VER,
                ..Default::default()
            };
            preset_cfg.preset_cfg.version = NV_ENC_CONFIG_VER;
            preset_st = unsafe {
                get_preset_ex(
                    session.encoder,
                    codec_guid,
                    cand_guid,
                    NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY,
                    &mut preset_cfg,
                )
            };
            if preset_st == NV_ENC_SUCCESS {
                chosen_preset = (cand_guid, cand_name);
                break;
            }
        }
        let (preset_guid, preset_name) = chosen_preset;
        if preset_st != NV_ENC_SUCCESS {
            return Err(session.nvenc_err(
                &format!("nvEncGetEncodePresetConfigEx({preset_name}/ULL)"),
                preset_st,
            ));
        }

        let idr_scale = 2u8;
        let bitrate_bps = (u64::from(bitrate_kbps) * 1_000).min(800_000_000) as u32;
        let plan = RatePlan::new(profile, bitrate_bps, fps, width, height, false);
        let mut encode_config = Box::new(preset_cfg.preset_cfg);
        let mut intra_refresh_supported = profile == NvencProfile::Quality;
        configure_low_latency_config(
            &mut encode_config,
            codec,
            &plan,
            idr_scale,
            yuv444,
            intra_refresh_supported,
        );

        let mut init_params = NvEncInitializeParams {
            version: NV_ENC_INITIALIZE_PARAMS_VER,
            encode_guid: codec_guid,
            preset_guid,
            encode_width: width,
            encode_height: height,
            dar_width: width,
            dar_height: height,
            frame_rate_num: fps.clamp(15, 60),
            frame_rate_den: 1,
            enable_encode_async: 0,
            enable_ptd: 1,
            encode_config: encode_config.as_mut(),
            // Pre-reserve 4K ceiling (`4096x2304`) so window resizes (`1080p <-> 1536x880 <-> 4K`)
            // execute in <0.5 ms via `nvEncReconfigureEncoder` without tearing down NVENC!
            max_encode_width: width.max(4096),
            max_encode_height: height.max(2304),
            tuning_info: NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY,
            buffer_format: NV_ENC_BUFFER_FORMAT_UNDEFINED,
            ..Default::default()
        };

        let mut st = unsafe { init_enc(session.encoder, &mut init_params) };
        if st != NV_ENC_SUCCESS && intra_refresh_supported {
            // Older GPU/driver branches that reject `enableIntraRefresh`: gracefully disable it.
            intra_refresh_supported = false;
            unsafe {
                match codec {
                    VideoCodec::H264 => {
                        encode_config.encode_codec_config.h264_config.bitfields &= !(1 << 10);
                        encode_config.encode_codec_config.h264_config.intra_refresh_cnt = 0;
                    }
                    VideoCodec::Hevc => {
                        encode_config.encode_codec_config.hevc_config.bitfields &= !(1 << 8);
                        encode_config.encode_codec_config.hevc_config.intra_refresh_cnt = 0;
                    }
                    VideoCodec::Av1 => {}
                }
            }
            init_params.encode_config = encode_config.as_mut();
            st = unsafe { init_enc(session.encoder, &mut init_params) };
        }
        if st != NV_ENC_SUCCESS
            && (encode_config.rc_params.cb_qp_index_offset != 0
                || encode_config.rc_params.cr_qp_index_offset != 0)
        {
            // Older GeForce driver branches may reject non-zero chroma QP offsets on certain GPUs.
            encode_config.rc_params.cb_qp_index_offset = 0;
            encode_config.rc_params.cr_qp_index_offset = 0;
            init_params.encode_config = encode_config.as_mut();
            st = unsafe { init_enc(session.encoder, &mut init_params) };
        }
        if st != NV_ENC_SUCCESS && codec == VideoCodec::Hevc {
            // Legacy Maxwell GM206 / early Pascal fallback: retry Main Tier (`tier = 0`).
            encode_config.encode_codec_config.hevc_config.tier = 0;
            init_params.encode_config = encode_config.as_mut();
            st = unsafe { init_enc(session.encoder, &mut init_params) };
        }
        if st != NV_ENC_SUCCESS
            && (init_params.max_encode_width > width || init_params.max_encode_height > height)
        {
            // Fallback for 1080p-capped legacy chips that reject 4K `maxEncodeWidth`.
            init_params.max_encode_width = width;
            init_params.max_encode_height = height;
            init_params.encode_config = encode_config.as_mut();
            st = unsafe { init_enc(session.encoder, &mut init_params) };
        }
        if st != NV_ENC_SUCCESS {
            return Err(session.nvenc_err("nvEncInitializeEncoder", st));
        }

        let mut bs_params = NvEncCreateBitstreamBuffer {
            version: NV_ENC_CREATE_BITSTREAM_BUFFER_VER,
            ..Default::default()
        };
        let st = unsafe { create_bs(session.encoder, &mut bs_params) };
        if st != NV_ENC_SUCCESS || bs_params.bitstream_buffer.is_null() {
            return Err(session.nvenc_err("nvEncCreateBitstreamBuffer", st));
        }
        session.bitstream_buf = bs_params.bitstream_buffer;
        drop(_lock);

        // Do not keep a stack-stale pointer inside stored init_params.
        init_params.encode_config = core::ptr::null_mut();

        Ok(Self {
            session,
            encode_config,
            init_params,
            width,
            height,
            codec,
            yuv444,
            preset_tag: preset_name,
            idr_scale,
            profile,
            qp_cap_released: false,
            sharpness_boost: false,
            micro_dirty: false,
            vbv_locked: false,
            intra_refresh_supported,
            pending_intra_refresh_frames: 0,
            frame_idx: 0,
            epoch: std::time::Instant::now(),
            last_pts_100ns: 0,
        })
    }

    /// Queues an on-demand hardware gradual Intra-Refresh wave spanning `wave_frames` frames.
    /// Returns `false` if this GPU/profile initialized without Intra-Refresh support.
    pub fn request_intra_refresh(&mut self, wave_frames: u16) -> bool {
        if !self.intra_refresh_supported {
            return false;
        }
        self.pending_intra_refresh_frames = u32::from(wave_frames.clamp(5, 60));
        true
    }

    pub fn is_yuv444(&self) -> bool {
        self.yuv444
    }

    /// Probes whether the given D3D11 display adapter natively supports hardware HEVC 4:4:4
    /// encoding (cached per `(VendorId, DeviceId)`). Non-NVIDIA adapters (AMD AMF, Intel) and
    /// NVIDIA chips lacking HEVC FRExt 4:4:4 return a concise Chinese explanation.
    pub fn supports_hevc_yuv444_on_device(device: &ID3D11Device) -> Result<(), String> {
        let (vendor_id, device_id) = unsafe {
            let dxgi_dev: IDXGIDevice = device
                .cast()
                .map_err(|_| "被控端显卡不支持硬件 4:4:4 编码".to_string())?;
            let adapter = dxgi_dev
                .GetAdapter()
                .map_err(|_| "被控端显卡不支持硬件 4:4:4 编码".to_string())?;
            let desc = adapter
                .GetDesc()
                .map_err(|_| "被控端显卡不支持硬件 4:4:4 编码".to_string())?;
            (desc.VendorId, desc.DeviceId)
        };
        if vendor_id == AMD_PCI_VENDOR_ID {
            return Err("被控端显卡 (AMD AMF) 不支持硬件 4:4:4 编码".into());
        }
        if vendor_id == INTEL_PCI_VENDOR_ID {
            return Err("被控端显卡 (Intel) 不支持硬件 4:4:4 编码".into());
        }
        if vendor_id != NVIDIA_PCI_VENDOR_ID {
            return Err("被控端显卡不支持硬件 4:4:4 编码".into());
        }

        static CACHE: OnceLock<Mutex<HashMap<(u32, u32), Result<(), String>>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(cached) = cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(vendor_id, device_id))
            .cloned()
        {
            return cached;
        }
        let probe = Self::new_d3d11(
            device,
            256,
            256,
            12_000,
            60,
            VideoCodec::Hevc,
            NvencProfile::Quality,
            true,
        )
        .or_else(|_| {
            Self::new_d3d11(
                device,
                256,
                256,
                12_000,
                60,
                VideoCodec::Hevc,
                NvencProfile::Safe,
                true,
            )
        })
        .map(|_| ())
        .map_err(|_| "被控端 NVIDIA 显卡不支持硬件 HEVC 4:4:4 编码".to_string());
        cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((vendor_id, device_id), probe.clone());
        probe
    }

    /// Probes the primary DXGI hardware display adapter for hardware HEVC 4:4:4 encoding support.
    pub fn probe_primary_adapter_hevc_yuv444() -> Result<(), String> {
        unsafe {
            let factory: IDXGIFactory1 = CreateDXGIFactory1()
                .map_err(|_| "被控端显卡不支持硬件 4:4:4 编码".to_string())?;
            let mut idx = 0u32;
            let mut fallback: Option<(u32, IDXGIAdapter)> = None;
            let mut primary: Option<(u32, IDXGIAdapter)> = None;
            while let Ok(adapter1) = factory.EnumAdapters1(idx) {
                idx += 1;
                if let Ok(desc) = adapter1.GetDesc1() {
                    let is_sw = (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0;
                    if is_sw {
                        continue;
                    }
                    if let Ok(base) = adapter1.cast::<IDXGIAdapter>() {
                        if adapter1.EnumOutputs(0).is_ok() && primary.is_none() {
                            primary = Some((desc.VendorId, base));
                            break;
                        }
                        if fallback.is_none() {
                            fallback = Some((desc.VendorId, base));
                        }
                    }
                }
            }
            let Some((vendor_id, adapter)) = primary.or(fallback) else {
                return Err("被控端未检测到支持硬件 4:4:4 编码的显卡".into());
            };
            if vendor_id == AMD_PCI_VENDOR_ID {
                return Err("被控端显卡 (AMD AMF) 不支持硬件 4:4:4 编码".into());
            }
            if vendor_id == INTEL_PCI_VENDOR_ID {
                return Err("被控端显卡 (Intel) 不支持硬件 4:4:4 编码".into());
            }
            if vendor_id != NVIDIA_PCI_VENDOR_ID {
                return Err("被控端显卡不支持硬件 4:4:4 编码".into());
            }
            let mut dev_opt: Option<ID3D11Device> = None;
            let flags = D3D11_CREATE_DEVICE_FLAG(
                D3D11_CREATE_DEVICE_BGRA_SUPPORT.0 | D3D11_CREATE_DEVICE_VIDEO_SUPPORT.0,
            );
            D3D11CreateDevice(
                Some(&adapter),
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                flags,
                Some(&[D3D_FEATURE_LEVEL_11_0]),
                D3D11_SDK_VERSION,
                Some(&mut dev_opt),
                None,
                None,
            )
            .map_err(|_| "被控端 NVIDIA 显卡不支持硬件 HEVC 4:4:4 编码".to_string())?;
            let dev = dev_opt
                .ok_or_else(|| "被控端 NVIDIA 显卡不支持硬件 HEVC 4:4:4 编码".to_string())?;
            Self::supports_hevc_yuv444_on_device(&dev)
        }
    }

    #[allow(dead_code)]
    pub fn codec(&self) -> VideoCodec {
        self.codec
    }

    pub fn set_idr_boost(&mut self, factor: u32) {
        let scale = (factor / 2).clamp(2, 4) as u8;
        self.idr_scale = scale;
        self.encode_config.rc_params.low_delay_key_frame_scale = scale;
    }

    /// Releases (or restores) the QP ceiling. Released while the link is congested so the encoder
    /// can obey a lowered bitrate; the very next [`Self::reconfigure_rate`] applies it.
    pub fn set_qp_cap_released(&mut self, released: bool) {
        self.qp_cap_released = released;
    }

    pub fn set_sharpness_boost(&mut self, active: bool) {
        self.sharpness_boost = active;
    }

    pub fn set_micro_dirty(&mut self, active: bool) {
        self.micro_dirty = active;
    }

    /// Short label of the active quality profile for the HUD.
    pub fn profile_label(&self) -> &'static str {
        match (self.yuv444, self.profile, self.preset_tag) {
            (true, NvencProfile::Quality, "P2") => "4:4:4 P2 AQ VBR",
            (true, NvencProfile::Quality, _) => "4:4:4 P4 AQ VBR",
            (true, NvencProfile::Safe, _) => "4:4:4 P1 CBR",
            (false, NvencProfile::Quality, "P2") => "P2 AQ VBR",
            (false, NvencProfile::Quality, _) => "P4 AQ VBR",
            (false, NvencProfile::Safe, _) => "P1 CBR",
        }
    }

    pub fn reconfigure_rate(&mut self, bitrate_kbps: u32, fps: u32) -> bool {
        let Some(reconfig_fn) = self.session.fns.nv_enc_reconfigure_encoder else {
            return false;
        };
        let rc_fps = fps.clamp(15, 60);
        let bitrate_bps = (u64::from(bitrate_kbps) * 1_000).min(800_000_000) as u32;
        let mut plan = RatePlan::new(
            self.profile,
            bitrate_bps,
            rc_fps,
            self.width,
            self.height,
            self.qp_cap_released,
        );
        if self.sharpness_boost && self.profile == NvencProfile::Quality {
            plan.max_qp = Some(crate::rate_plan::MAX_QP_SHARP);
            plan.vbv_bits =
                crate::rate_plan::single_frame_vbv_bits(bitrate_bps, rc_fps, self.width, self.height);
        }

        let rc = &self.encode_config.rc_params;
        // Compare bitfields AND explicit min/max_qp values so QP transitions always reconfigure.
        let bitfields_match = rc_bitfields(rc.bitfields, &plan) == rc.bitfields;
        let min_qp_match = match plan.min_qp {
            Some(q) => rc.min_qp.qp_inter_p == q.inter_p && rc.min_qp.qp_intra == q.intra,
            None => true,
        };
        let max_qp_match = match plan.max_qp {
            Some(q) => rc.max_qp.qp_inter_p == q.inter_p && rc.max_qp.qp_intra == q.intra,
            None => true,
        };
        let vbv_match = self.vbv_locked
            || (rc.vbv_buffer_size == plan.vbv_bits && rc.vbv_initial_delay == plan.vbv_bits);
        if rc.average_bit_rate == plan.average_bps
            && rc.max_bit_rate == plan.max_bps
            && vbv_match
            && bitfields_match
            && min_qp_match
            && max_qp_match
            && self.init_params.frame_rate_num == rc_fps
        {
            return true;
        }

        let saved_rc = self.encode_config.rc_params;
        let saved_fps = self.init_params.frame_rate_num;
        apply_rate_plan(&mut self.encode_config.rc_params, &plan, self.idr_scale);
        if self.vbv_locked {
            self.encode_config.rc_params.vbv_buffer_size = saved_rc.vbv_buffer_size;
            self.encode_config.rc_params.vbv_initial_delay = saved_rc.vbv_initial_delay;
        }
        self.init_params.frame_rate_num = rc_fps;

        let _lock = D3d11LockGuard::acquire(self.session.multithread.as_ref());
        let mut re_init = self.init_params;
        re_init.encode_config = self.encode_config.as_mut();
        let mut params = NvEncReconfigureParams {
            version: NV_ENC_RECONFIGURE_PARAMS_VER,
            re_init_encode_params: re_init,
            bitfields: 0,
        };
        let mut st = unsafe { reconfig_fn(self.session.encoder, &mut params) };
        if st != NV_ENC_SUCCESS {
            // Some GeForce driver branches reject live VBV buffer size mutations without reset;
            // retry preserving the session's initial VBV capacity and latch `vbv_locked` so future
            // rate/QP checks never pay two synchronous driver calls under `D3d11LockGuard`.
            let tried_vbv_change = !self.vbv_locked
                && (self.encode_config.rc_params.vbv_buffer_size != saved_rc.vbv_buffer_size
                    || self.encode_config.rc_params.vbv_initial_delay
                        != saved_rc.vbv_initial_delay);
            self.encode_config.rc_params.vbv_buffer_size = saved_rc.vbv_buffer_size;
            self.encode_config.rc_params.vbv_initial_delay = saved_rc.vbv_initial_delay;
            let mut retry_init = self.init_params;
            retry_init.encode_config = self.encode_config.as_mut();
            let mut retry_params = NvEncReconfigureParams {
                version: NV_ENC_RECONFIGURE_PARAMS_VER,
                re_init_encode_params: retry_init,
                bitfields: 0,
            };
            st = unsafe { reconfig_fn(self.session.encoder, &mut retry_params) };
            if st == NV_ENC_SUCCESS && tried_vbv_change {
                self.vbv_locked = true;
            }
            if st != NV_ENC_SUCCESS
                && (self.encode_config.rc_params.cb_qp_index_offset != 0
                    || self.encode_config.rc_params.cr_qp_index_offset != 0)
            {
                self.encode_config.rc_params.cb_qp_index_offset = 0;
                self.encode_config.rc_params.cr_qp_index_offset = 0;
                let mut chroma_init = self.init_params;
                chroma_init.encode_config = self.encode_config.as_mut();
                let mut chroma_params = NvEncReconfigureParams {
                    version: NV_ENC_RECONFIGURE_PARAMS_VER,
                    re_init_encode_params: chroma_init,
                    bitfields: 0,
                };
                st = unsafe { reconfig_fn(self.session.encoder, &mut chroma_params) };
                if st == NV_ENC_SUCCESS && tried_vbv_change {
                    self.vbv_locked = true;
                }
            }
            if st != NV_ENC_SUCCESS {
                self.encode_config.rc_params = saved_rc;
                self.init_params.frame_rate_num = saved_fps;
                return false;
            }
        }
        true
    }

    /// Reconfigures NVENC dimensions (`encode_width x encode_height`) and rate in-place (<0.5 ms)
    /// without destroying the hardware session or hitting GeForce concurrent-session limits.
    pub fn reconfigure_dimensions_and_rate(
        &mut self,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
    ) -> bool {
        if width < 16
            || height < 16
            || width > self.init_params.max_encode_width
            || height > self.init_params.max_encode_height
        {
            return false;
        }
        let Some(reconfig_fn) = self.session.fns.nv_enc_reconfigure_encoder else {
            return false;
        };
        let rc_fps = fps.clamp(15, 60);
        let bitrate_bps = (u64::from(bitrate_kbps) * 1_000).min(800_000_000) as u32;
        let plan = RatePlan::new(
            self.profile,
            bitrate_bps,
            rc_fps,
            width,
            height,
            self.qp_cap_released,
        );

        let _lock = D3d11LockGuard::acquire(self.session.multithread.as_ref());
        if let Some(unreg) = self.session.fns.nv_enc_unregister_resource {
            for (_, (tex, handle)) in self.session.registered.drain() {
                if !handle.is_null() {
                    unsafe {
                        let _ = unreg(self.session.encoder, handle);
                    }
                }
                drop(tex);
            }
        } else {
            self.session.registered.clear();
        }

        let saved_rc = self.encode_config.rc_params;
        let saved_init = self.init_params;
        apply_rate_plan(&mut self.encode_config.rc_params, &plan, self.idr_scale);
        self.init_params.encode_width = width;
        self.init_params.encode_height = height;
        self.init_params.dar_width = width;
        self.init_params.dar_height = height;
        self.init_params.frame_rate_num = rc_fps;

        let mut re_init = self.init_params;
        re_init.encode_config = self.encode_config.as_mut();
        // `resetEncoder = 1 (bit 0) | forceIDR = 1 (bit 1)` per official `NV_ENC_RECONFIGURE_PARAMS`.
        let mut params = NvEncReconfigureParams {
            version: NV_ENC_RECONFIGURE_PARAMS_VER,
            re_init_encode_params: re_init,
            bitfields: 0x3,
        };
        let st = unsafe { reconfig_fn(self.session.encoder, &mut params) };
        if st == NV_ENC_SUCCESS {
            self.width = width;
            self.height = height;
            self.frame_idx = 0;
            true
        } else {
            self.encode_config.rc_params = saved_rc;
            self.init_params = saved_init;
            false
        }
    }

    fn ensure_registered(&mut self, nv12_tex: &ID3D11Texture2D) -> Result<*mut c_void, String> {
        let key = nv12_tex.as_raw() as usize;
        if let Some((_, handle)) = self.session.registered.get(&key) {
            return Ok(*handle);
        }

        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe {
            nv12_tex.GetDesc(&mut desc);
        }
        let buffer_format = match desc.Format {
            DXGI_FORMAT_NV12 => NV_ENC_BUFFER_FORMAT_NV12,
            DXGI_FORMAT_B8G8R8A8_UNORM | DXGI_FORMAT_B8G8R8A8_UNORM_SRGB => {
                NV_ENC_BUFFER_FORMAT_ARGB
            }
            DXGI_FORMAT_R8G8B8A8_UNORM | DXGI_FORMAT_R8G8B8A8_UNORM_SRGB => {
                NV_ENC_BUFFER_FORMAT_ABGR
            }
            other => {
                return Err(format!(
                    "NVENC input texture unsupported format {:?} ({}x{})",
                    other, desc.Width, desc.Height
                ));
            }
        };
        if desc.Width != self.width || desc.Height != self.height {
            return Err(format!(
                "NVENC input texture mismatch: got {}x{} fmt={:?}, expected {}x{}",
                desc.Width, desc.Height, desc.Format, self.width, self.height
            ));
        }

        // Cap registered D3D11 textures at 16 so pool rotations never exhaust NVENC's resource table.
        if self.session.registered.len() >= 16 {
            if let Some(&evict_key) = self.session.registered.keys().next() {
                if let Some((old_tex, old_handle)) = self.session.registered.remove(&evict_key) {
                    if !old_handle.is_null() {
                        if let Some(unreg) = self.session.fns.nv_enc_unregister_resource {
                            unsafe {
                                let _ = unreg(self.session.encoder, old_handle);
                            }
                        }
                    }
                    drop(old_tex);
                }
            }
        }

        let reg_fn = self
            .session
            .fns
            .nv_enc_register_resource
            .ok_or_else(|| "nvEncRegisterResource missing".to_string())?;

        let mut reg = NvEncRegisterResource {
            version: NV_ENC_REGISTER_RESOURCE_VER,
            resource_type: NV_ENC_INPUT_RESOURCE_TYPE_DIRECTX,
            width: self.width,
            height: self.height,
            pitch: 0, // Must be 0 for DirectX surfaces
            sub_resource_index: 0,
            resource_to_register: nv12_tex.as_raw(),
            buffer_format,
            buffer_usage: NV_ENC_INPUT_IMAGE,
            ..Default::default()
        };
        let st = unsafe { reg_fn(self.session.encoder, &mut reg) };
        if st != NV_ENC_SUCCESS || reg.registered_resource.is_null() {
            return Err(self.session.nvenc_err("nvEncRegisterResource", st));
        }
        let handle = reg.registered_resource;
        self.session
            .registered
            .insert(key, (nv12_tex.clone(), handle));
        Ok(handle)
    }

    pub fn encode_dxgi_surface(
        &mut self,
        nv12_tex: &ID3D11Texture2D,
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        let map_fn = self
            .session
            .fns
            .nv_enc_map_input_resource
            .ok_or_else(|| "nvEncMapInputResource missing".to_string())?;
        let encode_fn = self
            .session
            .fns
            .nv_enc_encode_picture
            .ok_or_else(|| "nvEncEncodePicture missing".to_string())?;
        let lock_bs_fn = self
            .session
            .fns
            .nv_enc_lock_bitstream
            .ok_or_else(|| "nvEncLockBitstream missing".to_string())?;

        let mt = self.session.multithread.clone();
        let _lock = D3d11LockGuard::acquire(mt.as_ref());
        let registered_handle = self.ensure_registered(nv12_tex)?;

        let mut map = NvEncMapInputResource {
            version: NV_ENC_MAP_INPUT_RESOURCE_VER,
            registered_resource: registered_handle,
            ..Default::default()
        };
        let st = unsafe { map_fn(self.session.encoder, &mut map) };
        if st != NV_ENC_SUCCESS || map.mapped_resource.is_null() {
            return Err(self.session.nvenc_err("nvEncMapInputResource", st));
        }
        let _map_guard = MappedInputGuard {
            session: &self.session,
            mapped: map.mapped_resource,
        };

        let frame_idx = self.frame_idx;
        let encode_pic_flags = if force_keyframe {
            NV_ENC_PIC_FLAG_FORCEIDR | NV_ENC_PIC_FLAG_OUTPUT_SPSPPS
        } else {
            0
        };
        let raw_pts = (self.epoch.elapsed().as_nanos() / 100) as u64;
        let pts_100ns = raw_pts.max(self.last_pts_100ns.saturating_add(1));
        self.last_pts_100ns = pts_100ns;
        let dur_100ns = 10_000_000 / u64::from(self.init_params.frame_rate_num.max(15));
        let mut pic = NvEncPicParams {
            version: NV_ENC_PIC_PARAMS_VER,
            input_width: self.width,
            input_height: self.height,
            input_pitch: 0,
            encode_pic_flags,
            frame_idx,
            input_time_stamp: pts_100ns,
            input_duration: dur_100ns,
            input_buffer: map.mapped_resource,
            output_bitstream: self.session.bitstream_buf,
            buffer_fmt: map.mapped_buffer_fmt,
            picture_struct: NV_ENC_PIC_STRUCT_FRAME,
            picture_type: NV_ENC_PIC_TYPE_P,
            ..Default::default()
        };
        if !force_keyframe && self.pending_intra_refresh_frames > 0 {
            let cnt = self.pending_intra_refresh_frames;
            self.pending_intra_refresh_frames = 0;
            match self.codec {
                VideoCodec::H264 => {
                    pic.codec_pic_params.h264_pic_params.force_intra_refresh_with_frame_cnt = cnt;
                }
                VideoCodec::Hevc => {
                    pic.codec_pic_params.hevc_pic_params.force_intra_refresh_with_frame_cnt = cnt;
                }
                VideoCodec::Av1 => {}
            }
        } else if force_keyframe {
            self.pending_intra_refresh_frames = 0;
        }

        let st = unsafe { encode_fn(self.session.encoder, &mut pic) };
        if st == NV_ENC_ERR_NEED_MORE_INPUT {
            self.frame_idx = self.frame_idx.wrapping_add(1);
            return Ok(None);
        }
        if st != NV_ENC_SUCCESS {
            return Err(self.session.nvenc_err("nvEncEncodePicture", st));
        }
        self.frame_idx = self.frame_idx.wrapping_add(1);

        let mut lock_bs = NvEncLockBitstream {
            version: NV_ENC_LOCK_BITSTREAM_VER,
            output_bitstream: self.session.bitstream_buf,
            ..Default::default()
        };
        let st = unsafe { lock_bs_fn(self.session.encoder, &mut lock_bs) };
        if st != NV_ENC_SUCCESS {
            return Err(self.session.nvenc_err("nvEncLockBitstream", st));
        }
        let _bs_guard = BitstreamLockGuard {
            session: &self.session,
            bitstream: self.session.bitstream_buf,
        };

        let size = lock_bs.bitstream_size_in_bytes as usize;
        if size == 0 || lock_bs.bitstream_buffer_ptr.is_null() {
            return Ok(None);
        }
        let bytes = unsafe {
            core::slice::from_raw_parts(lock_bs.bitstream_buffer_ptr as *const u8, size)
        }
        .to_vec();
        let is_keyframe =
            matches!(lock_bs.picture_type, NV_ENC_PIC_TYPE_IDR | NV_ENC_PIC_TYPE_I)
                || force_keyframe;

        Ok(Some((bytes, is_keyframe)))
    }
}
