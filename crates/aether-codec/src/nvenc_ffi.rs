//! Minimal MIT-clean FFI layout bindings for the NVIDIA Video Codec SDK (NVENC API 11.1).
//!
//! Zero external headers or proprietary libraries are linked at build time: `nvEncodeAPI64.dll`
//! (shipped with the NVIDIA display driver) is loaded dynamically at runtime on Windows.
//! Using API 11.1 struct versions keeps binary compatibility across GeForce 471.41+ drivers
//! through current RTX GPUs.

#![allow(dead_code, non_camel_case_types, non_snake_case)]

use core::ffi::{c_char, c_void};

pub type NvencStatus = u32;

pub const NVENCAPI_MAJOR_VERSION: u32 = 11;
pub const NVENCAPI_MINOR_VERSION: u32 = 1;
pub const NVENCAPI_VERSION: u32 = NVENCAPI_MAJOR_VERSION | (NVENCAPI_MINOR_VERSION << 24);

pub const fn nvenc_struct_version(ver: u32) -> u32 {
    NVENCAPI_VERSION | (ver << 16) | (0x7 << 28)
}

pub const NV_ENCODE_API_FUNCTION_LIST_VER: u32 = nvenc_struct_version(2);
pub const NV_ENC_CAPS_PARAM_VER: u32 = nvenc_struct_version(1);
pub const NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER: u32 = nvenc_struct_version(1);
pub const NV_ENC_CREATE_BITSTREAM_BUFFER_VER: u32 = nvenc_struct_version(1);
pub const NV_ENC_REGISTER_RESOURCE_VER: u32 = nvenc_struct_version(3);
pub const NV_ENC_MAP_INPUT_RESOURCE_VER: u32 = nvenc_struct_version(4);
pub const NV_ENC_LOCK_BITSTREAM_VER: u32 = nvenc_struct_version(1);
pub const NV_ENC_RC_PARAMS_VER: u32 = nvenc_struct_version(1);
pub const NV_ENC_CONFIG_VER: u32 = nvenc_struct_version(7) | (1u32 << 31);
pub const NV_ENC_PRESET_CONFIG_VER: u32 = nvenc_struct_version(4) | (1u32 << 31);
pub const NV_ENC_INITIALIZE_PARAMS_VER: u32 = nvenc_struct_version(5) | (1u32 << 31);
pub const NV_ENC_RECONFIGURE_PARAMS_VER: u32 = nvenc_struct_version(1) | (1u32 << 31);
pub const NV_ENC_PIC_PARAMS_VER: u32 = nvenc_struct_version(4) | (1u32 << 31);

pub const NVENC_INFINITE_GOPLENGTH: u32 = 0xffff_ffff;

pub const NV_ENC_SUCCESS: NvencStatus = 0;
pub const NV_ENC_ERR_NEED_MORE_INPUT: NvencStatus = 17;

pub const NV_ENC_DEVICE_TYPE_DIRECTX: u32 = 0x0;
pub const NV_ENC_INPUT_RESOURCE_TYPE_DIRECTX: u32 = 0x0;

pub const NV_ENC_BUFFER_FORMAT_UNDEFINED: u32 = 0x0000_0000;
pub const NV_ENC_BUFFER_FORMAT_NV12: u32 = 0x0000_0001;
pub const NV_ENC_BUFFER_FORMAT_ARGB: u32 = 0x0100_0000;
pub const NV_ENC_BUFFER_FORMAT_AYUV: u32 = 0x0400_0000;
pub const NV_ENC_BUFFER_FORMAT_ABGR: u32 = 0x1000_0000;

pub const NV_ENC_INPUT_IMAGE: u32 = 0x0;

pub const NV_ENC_PARAMS_RC_VBR: u32 = 0x1;
pub const NV_ENC_PARAMS_RC_CBR: u32 = 0x2;
pub const NV_ENC_MULTI_PASS_DISABLED: u32 = 0x0;
pub const NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY: u32 = 3;
pub const NV_ENC_PARAMS_FRAME_FIELD_MODE_FRAME: u32 = 0x01;
pub const NV_ENC_PIC_STRUCT_FRAME: u32 = 0x01;

pub const NV_ENC_PIC_TYPE_P: u32 = 0x0;
pub const NV_ENC_PIC_TYPE_I: u32 = 0x02;
pub const NV_ENC_PIC_TYPE_IDR: u32 = 0x03;

pub const NV_ENC_PIC_FLAG_FORCEIDR: u32 = 0x2;
pub const NV_ENC_PIC_FLAG_OUTPUT_SPSPPS: u32 = 0x4;

pub const NV_ENC_H264_ENTROPY_CODING_MODE_CABAC: u32 = 0x1;
pub const NV_ENC_H264_ADAPTIVE_TRANSFORM_ENABLE: u32 = 0x2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub const NV_ENC_CODEC_H264_GUID: NvGuid = NvGuid {
    data1: 0x6bc8_2762,
    data2: 0x4e63,
    data3: 0x4ca4,
    data4: [0xaa, 0x85, 0x1e, 0x50, 0xf3, 0x21, 0xf6, 0xbf],
};

pub const NV_ENC_CODEC_HEVC_GUID: NvGuid = NvGuid {
    data1: 0x790c_dc88,
    data2: 0x4522,
    data3: 0x4d7b,
    data4: [0x94, 0x25, 0xbd, 0xa9, 0x97, 0x5f, 0x76, 0x03],
};

pub const NV_ENC_H264_PROFILE_HIGH_GUID: NvGuid = NvGuid {
    data1: 0xe7cb_c309,
    data2: 0x4f7a,
    data3: 0x4b89,
    data4: [0xaf, 0x2a, 0xd5, 0x37, 0xc9, 0x2b, 0xe3, 0x10],
};

pub const NV_ENC_HEVC_PROFILE_MAIN_GUID: NvGuid = NvGuid {
    data1: 0xb514_c39a,
    data2: 0xb55b,
    data3: 0x40fa,
    data4: [0x87, 0x8f, 0xf1, 0x25, 0x3b, 0x4d, 0xfd, 0xec],
};

/// `{51EC32B5-1B4C-453C-9CBD-B616BD621341}` (HEVC Range Extensions / FRExt for native 4:4:4).
pub const NV_ENC_HEVC_PROFILE_FREXT_GUID: NvGuid = NvGuid {
    data1: 0x51ec_32b5,
    data2: 0x1b4c,
    data3: 0x453c,
    data4: [0x9c, 0xbd, 0xb6, 0x16, 0xbd, 0x62, 0x13, 0x41],
};

pub const NV_ENC_PRESET_P1_GUID: NvGuid = NvGuid {
    data1: 0xfc0a_8d3e,
    data2: 0x45f8,
    data3: 0x4cf8,
    data4: [0x80, 0xc7, 0x29, 0x88, 0x71, 0x59, 0x0e, 0xbf],
};

/// `{F581CFB8-88D6-4381-93F0-DF13F9C27DAB}` (P2: ultra-fast 4K/4:4:4 real-time ULL preset).
pub const NV_ENC_PRESET_P2_GUID: NvGuid = NvGuid {
    data1: 0xf581_cfb8,
    data2: 0x88d6,
    data3: 0x4381,
    data4: [0x93, 0xf0, 0xdf, 0x13, 0xf9, 0xc2, 0x7d, 0xab],
};

/// `{90A7B826-DF06-4862-B9D2-CD6D73A08681}` (P4: balanced; still ~2-4 ms at 4K on current GPUs).
pub const NV_ENC_PRESET_P4_GUID: NvGuid = NvGuid {
    data1: 0x90a7_b826,
    data2: 0xdf06,
    data3: 0x4862,
    data4: [0xb9, 0xd2, 0xcd, 0x6d, 0x73, 0xa0, 0x86, 0x81],
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncCapsParam {
    pub version: u32,
    pub caps_to_query: u32,
    pub reserved: [u32; 62],
}

impl Default for NvEncCapsParam {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncOpenEncodeSessionExParams {
    pub version: u32,
    pub device_type: u32,
    pub device: *mut c_void,
    pub reserved: *mut c_void,
    pub api_version: u32,
    pub reserved1: [u32; 253],
    pub reserved2: [*mut c_void; 64],
}

impl Default for NvEncOpenEncodeSessionExParams {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncCreateBitstreamBuffer {
    pub version: u32,
    pub size: u32,
    pub memory_heap: u32,
    pub reserved: u32,
    pub bitstream_buffer: *mut c_void,
    pub bitstream_buffer_ptr: *mut c_void,
    pub reserved1: [u32; 58],
    pub reserved2: [*mut c_void; 64],
}

impl Default for NvEncCreateBitstreamBuffer {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NvEncQp {
    pub qp_inter_p: u32,
    pub qp_inter_b: u32,
    pub qp_intra: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncRcParams {
    pub version: u32,
    pub rate_control_mode: u32,
    pub const_qp: NvEncQp,
    pub average_bit_rate: u32,
    pub max_bit_rate: u32,
    pub vbv_buffer_size: u32,
    pub vbv_initial_delay: u32,
    /// Bit 3 = `enableAQ`, 5 = `enableLookahead`, 8 = `enableTemporalAQ`, 9 = `zeroReorderDelay`.
    pub bitfields: u32,
    pub min_qp: NvEncQp,
    pub max_qp: NvEncQp,
    pub initial_rc_qp: NvEncQp,
    pub temporal_layer_idx_mask: u32,
    pub temporal_layer_qp: [u8; 8],
    pub target_quality: u8,
    pub target_quality_lsb: u8,
    pub lookahead_depth: u16,
    pub low_delay_key_frame_scale: u8,
    pub reserved1: [u8; 3],
    pub qp_map_mode: u32,
    pub multi_pass: u32,
    pub alpha_layer_bitrate_ratio: u32,
    pub cb_qp_index_offset: i8,
    pub cr_qp_index_offset: i8,
    pub reserved2: u16,
    pub reserved: [u32; 4],
}

impl Default for NvEncRcParams {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncConfigH264VuiParameters {
    pub overscan_info_present_flag: u32,
    pub overscan_info: u32,
    pub video_signal_type_present_flag: u32,
    pub video_format: u32,
    pub video_full_range_flag: u32,
    pub colour_description_present_flag: u32,
    pub colour_primaries: u32,
    pub transfer_characteristics: u32,
    pub colour_matrix: u32,
    pub chroma_sample_location_flag: u32,
    pub chroma_sample_location_top: u32,
    pub chroma_sample_location_bot: u32,
    pub bitstream_restriction_flag: u32,
    pub reserved: [u32; 15],
}

impl Default for NvEncConfigH264VuiParameters {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NvEncExternalMeHintCountsPerBlocktype {
    pub bitfields: u32,
    pub reserved1: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncConfigH264 {
    /// Bit 4/5 = buffering/picTiming SEI, 7 = `disableSPSPPS`, 10 = `enableIntraRefresh`, 12 = `repeatSPSPPS`.
    pub bitfields: u32,
    pub level: u32,
    pub idr_period: u32,
    pub separate_colour_plane_flag: u32,
    pub disable_deblocking_filter_idc: u32,
    pub num_temporal_layers: u32,
    pub sps_id: u32,
    pub pps_id: u32,
    pub adaptive_transform_mode: u32,
    pub fmo_mode: u32,
    pub bdirect_mode: u32,
    pub entropy_coding_mode: u32,
    pub stereo_mode: u32,
    pub intra_refresh_period: u32,
    pub intra_refresh_cnt: u32,
    pub max_num_ref_frames: u32,
    pub slice_mode: u32,
    pub slice_mode_data: u32,
    pub h264_vui_parameters: NvEncConfigH264VuiParameters,
    pub ltr_num_frames: u32,
    pub ltr_trust_mode: u32,
    pub chroma_format_idc: u32,
    pub max_temporal_layers: u32,
    pub use_bframes_as_ref: u32,
    pub num_ref_l0: u32,
    pub num_ref_l1: u32,
    pub reserved1: [u32; 267],
    pub reserved2: [*mut c_void; 64],
}

impl Default for NvEncConfigH264 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncConfigHevc {
    pub level: u32,
    pub tier: u32,
    pub min_cu_size: u32,
    pub max_cu_size: u32,
    /// Bit 2/3 = SEI, 6 = `disableSPSPPS`, 7 = `repeatSPSPPS`, 8 = `enableIntraRefresh`,
    /// 9..10 = `chromaFormatIDC`, 11..13 = `pixelBitDepthMinus8`.
    pub bitfields: u32,
    pub idr_period: u32,
    pub intra_refresh_period: u32,
    pub intra_refresh_cnt: u32,
    pub max_num_ref_frames_in_dpb: u32,
    pub ltr_num_frames: u32,
    pub vps_id: u32,
    pub sps_id: u32,
    pub pps_id: u32,
    pub slice_mode: u32,
    pub slice_mode_data: u32,
    pub max_temporal_layers_minus1: u32,
    pub hevc_vui_parameters: NvEncConfigH264VuiParameters,
    pub ltr_trust_mode: u32,
    pub use_bframes_as_ref: u32,
    pub num_ref_l0: u32,
    pub num_ref_l1: u32,
    pub reserved1: [u32; 214],
    pub reserved2: [*mut c_void; 64],
}

impl Default for NvEncConfigHevc {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncConfigH264MeOnly {
    pub bitfields: u32,
    pub reserved1: [u32; 255],
    pub reserved2: [*mut c_void; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncConfigHevcMeOnly {
    pub reserved: [u32; 256],
    pub reserved1: [*mut c_void; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union NvEncCodecConfig {
    pub h264_config: NvEncConfigH264,
    pub hevc_config: NvEncConfigHevc,
    pub h264_me_only_config: NvEncConfigH264MeOnly,
    pub hevc_me_only_config: NvEncConfigHevcMeOnly,
    pub reserved: [u32; 320],
}

impl Default for NvEncCodecConfig {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncConfig {
    pub version: u32,
    pub profile_guid: NvGuid,
    pub gop_length: u32,
    pub frame_interval_p: i32,
    pub mono_chrome_encoding: u32,
    pub frame_field_mode: u32,
    pub mv_precision: u32,
    pub rc_params: NvEncRcParams,
    pub encode_codec_config: NvEncCodecConfig,
    pub reserved: [u32; 278],
    pub reserved2: [*mut c_void; 64],
}

impl Default for NvEncConfig {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncInitializeParams {
    pub version: u32,
    pub encode_guid: NvGuid,
    pub preset_guid: NvGuid,
    pub encode_width: u32,
    pub encode_height: u32,
    pub dar_width: u32,
    pub dar_height: u32,
    pub frame_rate_num: u32,
    pub frame_rate_den: u32,
    pub enable_encode_async: u32,
    pub enable_ptd: u32,
    pub bitfields: u32,
    pub priv_data_size: u32,
    pub priv_data: *mut c_void,
    pub encode_config: *mut NvEncConfig,
    pub max_encode_width: u32,
    pub max_encode_height: u32,
    pub max_me_hint_counts_per_block: [NvEncExternalMeHintCountsPerBlocktype; 2],
    pub tuning_info: u32,
    pub buffer_format: u32,
    pub reserved: [u32; 287],
    pub reserved2: [*mut c_void; 64],
}

impl Default for NvEncInitializeParams {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncReconfigureParams {
    pub version: u32,
    pub re_init_encode_params: NvEncInitializeParams,
    pub bitfields: u32,
}

impl Default for NvEncReconfigureParams {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncPresetConfig {
    pub version: u32,
    pub preset_cfg: NvEncConfig,
    pub reserved1: [u32; 255],
    pub reserved2: [*mut c_void; 64],
}

impl Default for NvEncPresetConfig {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncPicParamsMvc {
    pub version: u32,
    pub view_id: u32,
    pub temporal_id: u32,
    pub priority_id: u32,
    pub reserved1: [u32; 12],
    pub reserved2: [*mut c_void; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union NvEncPicParamsH264Ext {
    pub mvc_pic_params: NvEncPicParamsMvc,
    pub reserved1: [u32; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncSeiPayload {
    pub payload_size: u32,
    pub payload_type: u32,
    pub payload: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncPicParamsH264 {
    pub display_poc_syntax: u32,
    pub reserved3: u32,
    pub ref_pic_flag: u32,
    pub colour_plane_id: u32,
    pub force_intra_refresh_with_frame_cnt: u32,
    pub bitfields: u32,
    pub slice_type_data: *mut u8,
    pub slice_type_array_cnt: u32,
    pub sei_payload_array_cnt: u32,
    pub sei_payload_array: *mut NvEncSeiPayload,
    pub slice_mode: u32,
    pub slice_mode_data: u32,
    pub ltr_mark_frame_idx: u32,
    pub ltr_use_frame_bitmap: u32,
    pub ltr_usage_mode: u32,
    pub force_intra_slice_count: u32,
    pub force_intra_slice_idx: *mut u32,
    pub h264_ext_pic_params: NvEncPicParamsH264Ext,
    pub reserved: [u32; 210],
    pub reserved2: [*mut c_void; 61],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncPicParamsHevc {
    pub display_poc_syntax: u32,
    pub ref_pic_flag: u32,
    pub temporal_id: u32,
    pub force_intra_refresh_with_frame_cnt: u32,
    pub bitfields: u32,
    pub slice_type_data: *mut u8,
    pub slice_type_array_cnt: u32,
    pub slice_mode: u32,
    pub slice_mode_data: u32,
    pub ltr_mark_frame_idx: u32,
    pub ltr_use_frame_bitmap: u32,
    pub ltr_usage_mode: u32,
    pub sei_payload_array_cnt: u32,
    pub reserved: u32,
    pub sei_payload_array: *mut NvEncSeiPayload,
    pub reserved2: [u32; 244],
    pub reserved3: [*mut c_void; 61],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union NvEncCodecPicParams {
    pub h264_pic_params: NvEncPicParamsH264,
    pub hevc_pic_params: NvEncPicParamsHevc,
    pub reserved: [u32; 256],
}

impl Default for NvEncCodecPicParams {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncPicParams {
    pub version: u32,
    pub input_width: u32,
    pub input_height: u32,
    pub input_pitch: u32,
    pub encode_pic_flags: u32,
    pub frame_idx: u32,
    pub input_time_stamp: u64,
    pub input_duration: u64,
    pub input_buffer: *mut c_void,
    pub output_bitstream: *mut c_void,
    pub completion_event: *mut c_void,
    pub buffer_fmt: u32,
    pub picture_struct: u32,
    pub picture_type: u32,
    pub codec_pic_params: NvEncCodecPicParams,
    pub me_hint_counts_per_block: [NvEncExternalMeHintCountsPerBlocktype; 2],
    pub me_external_hints: *mut c_void,
    pub reserved1: [u32; 6],
    pub reserved2: [*mut c_void; 2],
    pub qp_delta_map: *mut i8,
    pub qp_delta_map_size: u32,
    pub reserved_bit_fields: u32,
    pub me_hint_ref_pic_dist: [u16; 2],
    pub alpha_buffer: *mut c_void,
    pub reserved3: [u32; 286],
    pub reserved4: [*mut c_void; 59],
}

impl Default for NvEncPicParams {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncLockBitstream {
    pub version: u32,
    pub bitfields: u32,
    pub output_bitstream: *mut c_void,
    pub slice_offsets: *mut u32,
    pub frame_idx: u32,
    pub hw_encode_status: u32,
    pub num_slices: u32,
    pub bitstream_size_in_bytes: u32,
    pub output_time_stamp: u64,
    pub output_duration: u64,
    pub bitstream_buffer_ptr: *mut c_void,
    pub picture_type: u32,
    pub picture_struct: u32,
    pub frame_avg_qp: u32,
    pub frame_satd: u32,
    pub ltr_frame_idx: u32,
    pub ltr_frame_bitmap: u32,
    pub temporal_id: u32,
    pub reserved: [u32; 12],
    pub intra_mb_count: u32,
    pub inter_mb_count: u32,
    pub average_mvx: i32,
    pub average_mvy: i32,
    pub alpha_layer_size_in_bytes: u32,
    pub reserved1: [u32; 218],
    pub reserved2: [*mut c_void; 64],
}

impl Default for NvEncLockBitstream {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncMapInputResource {
    pub version: u32,
    pub sub_resource_index: u32,
    pub input_resource: *mut c_void,
    pub registered_resource: *mut c_void,
    pub mapped_resource: *mut c_void,
    pub mapped_buffer_fmt: u32,
    pub reserved1: [u32; 251],
    pub reserved2: [*mut c_void; 63],
}

impl Default for NvEncMapInputResource {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncRegisterResource {
    pub version: u32,
    pub resource_type: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub sub_resource_index: u32,
    pub resource_to_register: *mut c_void,
    pub registered_resource: *mut c_void,
    pub buffer_format: u32,
    pub buffer_usage: u32,
    pub p_input_fence_point: *mut c_void,
    pub p_output_fence_point: *mut c_void,
    pub reserved1: [u32; 247],
    pub reserved2: [*mut c_void; 60],
}

impl Default for NvEncRegisterResource {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

pub type PfnNvEncodeAPIGetMaxSupportedVersion =
    unsafe extern "system" fn(version: *mut u32) -> NvencStatus;
pub type PfnNvEncodeAPICreateInstance =
    unsafe extern "system" fn(function_list: *mut NvEncodeApiFunctionList) -> NvencStatus;

pub type PfnNvEncOpenEncodeSession =
    Option<unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> NvencStatus>;
pub type PfnNvEncGetEncodeGUIDCount =
    Option<unsafe extern "system" fn(*mut c_void, *mut u32) -> NvencStatus>;
pub type PfnNvEncGetEncodeProfileGUIDCount =
    Option<unsafe extern "system" fn(*mut c_void, NvGuid, *mut u32) -> NvencStatus>;
pub type PfnNvEncGetEncodeProfileGUIDs =
    Option<unsafe extern "system" fn(*mut c_void, NvGuid, *mut NvGuid, u32, *mut u32) -> NvencStatus>;
pub type PfnNvEncGetEncodeGUIDs =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvGuid, u32, *mut u32) -> NvencStatus>;
pub type PfnNvEncGetInputFormatCount =
    Option<unsafe extern "system" fn(*mut c_void, NvGuid, *mut u32) -> NvencStatus>;
pub type PfnNvEncGetInputFormats =
    Option<unsafe extern "system" fn(*mut c_void, NvGuid, *mut u32, u32, *mut u32) -> NvencStatus>;
pub type PfnNvEncGetEncodeCaps =
    Option<unsafe extern "system" fn(*mut c_void, NvGuid, *mut NvEncCapsParam, *mut i32) -> NvencStatus>;
pub type PfnNvEncGetEncodePresetCount =
    Option<unsafe extern "system" fn(*mut c_void, NvGuid, *mut u32) -> NvencStatus>;
pub type PfnNvEncGetEncodePresetGUIDs =
    Option<unsafe extern "system" fn(*mut c_void, NvGuid, *mut NvGuid, u32, *mut u32) -> NvencStatus>;
pub type PfnNvEncGetEncodePresetConfig =
    Option<unsafe extern "system" fn(*mut c_void, NvGuid, NvGuid, *mut NvEncPresetConfig) -> NvencStatus>;
pub type PfnNvEncInitializeEncoder =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvEncInitializeParams) -> NvencStatus>;
pub type PfnNvEncCreateInputBuffer =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncDestroyInputBuffer =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncCreateBitstreamBuffer =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvEncCreateBitstreamBuffer) -> NvencStatus>;
pub type PfnNvEncDestroyBitstreamBuffer =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncEncodePicture =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvEncPicParams) -> NvencStatus>;
pub type PfnNvEncLockBitstream =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvEncLockBitstream) -> NvencStatus>;
pub type PfnNvEncUnlockBitstream =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncLockInputBuffer =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncUnlockInputBuffer =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncGetEncodeStats =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncGetSequenceParams =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncRegisterAsyncEvent =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncUnregisterAsyncEvent =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncMapInputResource =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvEncMapInputResource) -> NvencStatus>;
pub type PfnNvEncUnmapInputResource =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncDestroyEncoder = Option<unsafe extern "system" fn(*mut c_void) -> NvencStatus>;
pub type PfnNvEncInvalidateRefFrames =
    Option<unsafe extern "system" fn(*mut c_void, u64) -> NvencStatus>;
pub type PfnNvEncOpenEncodeSessionEx =
    Option<unsafe extern "system" fn(*mut NvEncOpenEncodeSessionExParams, *mut *mut c_void) -> NvencStatus>;
pub type PfnNvEncRegisterResource =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvEncRegisterResource) -> NvencStatus>;
pub type PfnNvEncUnregisterResource =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncReconfigureEncoder =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvEncReconfigureParams) -> NvencStatus>;
pub type PfnNvEncCreateMVBuffer =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncDestroyMVBuffer =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncRunMotionEstimationOnly =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncGetLastErrorString =
    Option<unsafe extern "system" fn(*mut c_void) -> *const c_char>;
pub type PfnNvEncSetIOCudaStreams =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> NvencStatus>;
pub type PfnNvEncGetEncodePresetConfigEx = Option<
    unsafe extern "system" fn(*mut c_void, NvGuid, NvGuid, u32, *mut NvEncPresetConfig) -> NvencStatus,
>;
pub type PfnNvEncGetSequenceParamEx =
    Option<unsafe extern "system" fn(*mut c_void, *mut NvEncInitializeParams, *mut c_void) -> NvencStatus>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NvEncodeApiFunctionList {
    pub version: u32,
    pub reserved: u32,
    pub nv_enc_open_encode_session: PfnNvEncOpenEncodeSession,
    pub nv_enc_get_encode_guid_count: PfnNvEncGetEncodeGUIDCount,
    pub nv_enc_get_encode_profile_guid_count: PfnNvEncGetEncodeProfileGUIDCount,
    pub nv_enc_get_encode_profile_guids: PfnNvEncGetEncodeProfileGUIDs,
    pub nv_enc_get_encode_guids: PfnNvEncGetEncodeGUIDs,
    pub nv_enc_get_input_format_count: PfnNvEncGetInputFormatCount,
    pub nv_enc_get_input_formats: PfnNvEncGetInputFormats,
    pub nv_enc_get_encode_caps: PfnNvEncGetEncodeCaps,
    pub nv_enc_get_encode_preset_count: PfnNvEncGetEncodePresetCount,
    pub nv_enc_get_encode_preset_guids: PfnNvEncGetEncodePresetGUIDs,
    pub nv_enc_get_encode_preset_config: PfnNvEncGetEncodePresetConfig,
    pub nv_enc_initialize_encoder: PfnNvEncInitializeEncoder,
    pub nv_enc_create_input_buffer: PfnNvEncCreateInputBuffer,
    pub nv_enc_destroy_input_buffer: PfnNvEncDestroyInputBuffer,
    pub nv_enc_create_bitstream_buffer: PfnNvEncCreateBitstreamBuffer,
    pub nv_enc_destroy_bitstream_buffer: PfnNvEncDestroyBitstreamBuffer,
    pub nv_enc_encode_picture: PfnNvEncEncodePicture,
    pub nv_enc_lock_bitstream: PfnNvEncLockBitstream,
    pub nv_enc_unlock_bitstream: PfnNvEncUnlockBitstream,
    pub nv_enc_lock_input_buffer: PfnNvEncLockInputBuffer,
    pub nv_enc_unlock_input_buffer: PfnNvEncUnlockInputBuffer,
    pub nv_enc_get_encode_stats: PfnNvEncGetEncodeStats,
    pub nv_enc_get_sequence_params: PfnNvEncGetSequenceParams,
    pub nv_enc_register_async_event: PfnNvEncRegisterAsyncEvent,
    pub nv_enc_unregister_async_event: PfnNvEncUnregisterAsyncEvent,
    pub nv_enc_map_input_resource: PfnNvEncMapInputResource,
    pub nv_enc_unmap_input_resource: PfnNvEncUnmapInputResource,
    pub nv_enc_destroy_encoder: PfnNvEncDestroyEncoder,
    pub nv_enc_invalidate_ref_frames: PfnNvEncInvalidateRefFrames,
    pub nv_enc_open_encode_session_ex: PfnNvEncOpenEncodeSessionEx,
    pub nv_enc_register_resource: PfnNvEncRegisterResource,
    pub nv_enc_unregister_resource: PfnNvEncUnregisterResource,
    pub nv_enc_reconfigure_encoder: PfnNvEncReconfigureEncoder,
    pub reserved1: *mut c_void,
    pub nv_enc_create_mv_buffer: PfnNvEncCreateMVBuffer,
    pub nv_enc_destroy_mv_buffer: PfnNvEncDestroyMVBuffer,
    pub nv_enc_run_motion_estimation_only: PfnNvEncRunMotionEstimationOnly,
    pub nv_enc_get_last_error_string: PfnNvEncGetLastErrorString,
    pub nv_enc_set_io_cuda_streams: PfnNvEncSetIOCudaStreams,
    pub nv_enc_get_encode_preset_config_ex: PfnNvEncGetEncodePresetConfigEx,
    pub nv_enc_get_sequence_param_ex: PfnNvEncGetSequenceParamEx,
    pub reserved2: [*mut c_void; 277],
}

impl Default for NvEncodeApiFunctionList {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[cfg(all(test, target_pointer_width = "64"))]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn test_nvenc_11_1_abi_sizes_and_offsets() {
        assert_eq!(NVENCAPI_VERSION, 0x0100_000B);
        assert_eq!(NV_ENCODE_API_FUNCTION_LIST_VER, 0x7102_000B);
        assert_eq!(NV_ENC_INITIALIZE_PARAMS_VER, 0xF105_000B);

        assert_eq!(size_of::<NvEncOpenEncodeSessionExParams>(), 1552);
        assert_eq!(size_of::<NvEncCreateBitstreamBuffer>(), 776);
        assert_eq!(size_of::<NvEncRcParams>(), 128);
        assert_eq!(size_of::<NvEncConfigH264VuiParameters>(), 112);
        assert_eq!(size_of::<NvEncConfigH264>(), 1792);
        assert_eq!(size_of::<NvEncConfigHevc>(), 1560);
        assert_eq!(size_of::<NvEncCodecConfig>(), 1792);
        assert_eq!(size_of::<NvEncConfig>(), 3584);
        assert_eq!(size_of::<NvEncInitializeParams>(), 1808);
        assert_eq!(size_of::<NvEncReconfigureParams>(), 1824);
        assert_eq!(size_of::<NvEncPresetConfig>(), 5128);
        assert_eq!(size_of::<NvEncPicParamsH264>(), 1536);
        assert_eq!(size_of::<NvEncPicParamsHevc>(), 1536);
        assert_eq!(size_of::<NvEncCodecPicParams>(), 1536);
        assert_eq!(size_of::<NvEncPicParams>(), 3344);
        assert_eq!(size_of::<NvEncLockBitstream>(), 1544);
        assert_eq!(size_of::<NvEncRegisterResource>(), 1536);
        assert_eq!(size_of::<NvEncMapInputResource>(), 1544);
        assert_eq!(size_of::<NvEncodeApiFunctionList>(), 2552);

        assert_eq!(offset_of!(NvEncInitializeParams, encode_config), 88);
        assert_eq!(offset_of!(NvEncInitializeParams, tuning_info), 136);
        assert_eq!(offset_of!(NvEncInitializeParams, buffer_format), 140);

        assert_eq!(offset_of!(NvEncPicParams, input_buffer), 40);
        assert_eq!(offset_of!(NvEncPicParams, output_bitstream), 48);
        assert_eq!(offset_of!(NvEncPicParams, codec_pic_params), 80);

        assert_eq!(offset_of!(NvEncLockBitstream, bitstream_size_in_bytes), 36);
        assert_eq!(offset_of!(NvEncLockBitstream, bitstream_buffer_ptr), 56);
        assert_eq!(offset_of!(NvEncLockBitstream, picture_type), 64);

        assert_eq!(offset_of!(NvEncRegisterResource, resource_to_register), 24);
        assert_eq!(offset_of!(NvEncRegisterResource, registered_resource), 32);

        assert_eq!(offset_of!(NvEncMapInputResource, registered_resource), 16);
        assert_eq!(offset_of!(NvEncMapInputResource, mapped_resource), 24);
        assert_eq!(offset_of!(NvEncMapInputResource, mapped_buffer_fmt), 32);

        assert_eq!(
            offset_of!(NvEncodeApiFunctionList, nv_enc_open_encode_session_ex),
            8 + 29 * 8
        );
        assert_eq!(
            offset_of!(NvEncodeApiFunctionList, nv_enc_get_encode_preset_config_ex),
            8 + 39 * 8
        );
    }
}
