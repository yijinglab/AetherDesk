//! Minimal, zero-dependency C ABI FFI bindings for NVIDIA CUDA Driver (`nvcuda.dll`) and
//! NVDEC / CUVID (`nvcuvid.dll`).
//!
//! Struct layouts and enum values are verified against official NVIDIA Video Codec SDK headers
//! (`dynlink_cuda.h`, `dynlink_cuviddec.h`, `dynlink_nvcuvid.h`) for Windows x64 MSVC
//! (`unsigned long` = 32-bit `u32`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::c_void;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub type CUresult = i32;
pub const CUDA_SUCCESS: CUresult = 0;

pub type CUdevice = i32;
pub type CUcontext = *mut c_void;
pub type CUstream = *mut c_void;
pub type CUdeviceptr = u64;
pub type CUgraphicsResource = *mut c_void;
pub type CUarray = *mut c_void;
pub type CUvideoparser = *mut c_void;
pub type CUvideodecoder = *mut c_void;
pub type CUvideoctxlock = *mut c_void;

pub type cudaVideoCodec = i32;
pub const CUDA_VIDEO_CODEC_H264: cudaVideoCodec = 4;
pub const CUDA_VIDEO_CODEC_HEVC: cudaVideoCodec = 8;
pub const CUDA_VIDEO_CODEC_AV1: cudaVideoCodec = 11;

pub type cudaVideoChromaFormat = i32;
pub const CUDA_VIDEO_CHROMA_420: cudaVideoChromaFormat = 1;
pub const CUDA_VIDEO_CHROMA_444: cudaVideoChromaFormat = 3;

pub type cudaVideoSurfaceFormat = i32;
pub const CUDA_VIDEO_SURFACE_NV12: cudaVideoSurfaceFormat = 0;
pub const CUDA_VIDEO_SURFACE_YUV444: cudaVideoSurfaceFormat = 2;

pub type cudaVideoDeinterlaceMode = i32;
pub const CUDA_VIDEO_DEINTERLACE_WEAVE: cudaVideoDeinterlaceMode = 0;

/// `cudaVideoCreate_PreferCUVID = 2` (dedicated NVDEC hardware ASIC).
pub const CUDA_VIDEO_CREATE_PREFER_CUVID: u32 = 2;

/// `CUVID_PKT_ENDOFPICTURE = 0x08` — flushes decoded picture immediately for zero-latency streaming.
pub const CUVID_PKT_ENDOFPICTURE: u32 = 0x08;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CudaFrameRate {
    pub numerator: u32,
    pub denominator: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CudaDisplayAreaI32 {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CudaRectI16 {
    pub left: i16,
    pub top: i16,
    pub right: i16,
    pub bottom: i16,
}

/// Prefix of `CUVIDEOFORMAT` (only the leading fields we read in `pfnSequenceCallback`;
/// passed by pointer from `nvcuvid.dll`, never allocated by us).
#[repr(C)]
pub struct CUVIDEOFORMAT {
    pub codec: cudaVideoCodec,
    pub frame_rate: CudaFrameRate,
    pub progressive_sequence: u8,
    pub bit_depth_luma_minus8: u8,
    pub bit_depth_chroma_minus8: u8,
    pub min_num_decode_surfaces: u8,
    pub coded_width: u32,
    pub coded_height: u32,
    pub display_area: CudaDisplayAreaI32,
    pub chroma_format: cudaVideoChromaFormat,
    pub bitrate: u32,
}

/// Leading 6 `i32` header fields of `CUVIDPICPARAMS` from official NVIDIA `cuviddec.h`.
/// Passed by pointer from `nvcuvid.dll` into `pfnDecodePicture` (`on_decode_picture`), enabling
/// official `NvDecoder::m_bForce_zero_latency` immediate `CurrPicIdx` harvest without waiting
/// 2..4 frames on `nvcuvid`'s SPS DPB reorder display queue.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CuvidPicParamsPrefix {
    pub PicWidthInMbs: i32,
    pub FrameHeightInMbs: i32,
    pub CurrPicIdx: i32,
    pub field_pic_flag: i32,
    pub bottom_field_flag: i32,
    pub second_field: i32,
}

const _: () = {
    assert!(std::mem::offset_of!(CuvidPicParamsPrefix, PicWidthInMbs) == 0);
    assert!(std::mem::offset_of!(CuvidPicParamsPrefix, FrameHeightInMbs) == 4);
    assert!(std::mem::offset_of!(CuvidPicParamsPrefix, CurrPicIdx) == 8);
    assert!(std::mem::offset_of!(CuvidPicParamsPrefix, field_pic_flag) == 12);
    assert!(std::mem::offset_of!(CuvidPicParamsPrefix, bottom_field_flag) == 16);
    assert!(std::mem::offset_of!(CuvidPicParamsPrefix, second_field) == 20);
};

/// Exact Windows x64 `CUVIDDECODECAPS` layout (`dynlink_cuviddec.h`, 88 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CUVIDDECODECAPS {
    pub eCodecType: cudaVideoCodec,
    pub eChromaFormat: cudaVideoChromaFormat,
    pub nBitDepthMinus8: u32,
    pub reserved1: [u32; 3],
    pub bIsSupported: u8,
    pub nNumNVDECs: u8,
    pub nOutputFormatMask: u16,
    pub nMaxWidth: u32,
    pub nMaxHeight: u32,
    pub nMaxMBCount: u32,
    pub nMinWidth: u16,
    pub nMinHeight: u16,
    pub bIsHistogramSupported: u8,
    pub nCounterBitDepth: u8,
    pub nMaxHistogramBins: u16,
    pub bIsDecodeStatsSupported: u8,
    pub reserved4: [u8; 3],
    pub reserved3: [u32; 9],
}

impl Default for CUVIDDECODECAPS {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

/// Exact Windows x64 `CUVIDRECONFIGUREDECODERINFO` layout (`dynlink_cuviddec.h`, 128 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CUVIDRECONFIGUREDECODERINFO {
    pub ulWidth: u32,
    pub ulHeight: u32,
    pub ulTargetWidth: u32,
    pub ulTargetHeight: u32,
    pub ulNumDecodeSurfaces: u32,
    pub reserved1: [u32; 12],
    pub display_area: CudaRectI16,
    pub target_rect: CudaRectI16,
    pub reserved2: [u32; 11],
}

impl Default for CUVIDRECONFIGUREDECODERINFO {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

const _: () = {
    assert!(std::mem::size_of::<CUVIDDECODECAPS>() == 88);
    assert!(std::mem::offset_of!(CUVIDDECODECAPS, bIsSupported) == 24);
    assert!(std::mem::offset_of!(CUVIDDECODECAPS, nMaxWidth) == 28);
    assert!(std::mem::size_of::<CUVIDRECONFIGUREDECODERINFO>() == 128);
    assert!(std::mem::offset_of!(CUVIDRECONFIGUREDECODERINFO, display_area) == 68);
    assert!(std::mem::offset_of!(CUVIDRECONFIGUREDECODERINFO, target_rect) == 76);
};

/// Exact Windows x64 `CUVIDDECODECREATEINFO` layout (`tcu_ulong` = `u32`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CUVIDDECODECREATEINFO {
    pub ulWidth: u32,
    pub ulHeight: u32,
    pub ulNumDecodeSurfaces: u32,
    pub CodecType: cudaVideoCodec,
    pub ChromaFormat: cudaVideoChromaFormat,
    pub ulCreationFlags: u32,
    pub bitDepthMinus8: u32,
    pub ulIntraDecodeOnly: u32,
    pub ulMaxWidth: u32,
    pub ulMaxHeight: u32,
    pub Reserved1: u32,
    pub display_area: CudaRectI16,
    pub OutputFormat: cudaVideoSurfaceFormat,
    pub DeinterlaceMode: cudaVideoDeinterlaceMode,
    pub ulTargetWidth: u32,
    pub ulTargetHeight: u32,
    pub ulNumOutputSurfaces: u32,
    pub vidLock: CUvideoctxlock,
    pub target_rect: CudaRectI16,
    pub enableHistogram: u32,
    pub enableDecodeFeatures: u32,
    pub Reserved2: [u32; 3],
}

impl Default for CUVIDDECODECREATEINFO {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

/// Exact Windows x64 `CUVIDSOURCEDATAPACKET` layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CUVIDSOURCEDATAPACKET {
    pub flags: u32,
    pub payload_size: u32,
    pub payload: *const u8,
    pub timestamp: i64,
}

/// Exact Windows x64 `CUVIDPARSERDISPINFO` layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CUVIDPARSERDISPINFO {
    pub picture_index: i32,
    pub progressive_frame: i32,
    pub top_field_first: i32,
    pub repeat_first_field: i32,
    pub timestamp: i64,
}

pub type PfnVidSequenceCallback =
    Option<unsafe extern "system" fn(*mut c_void, *mut CUVIDEOFORMAT) -> i32>;
pub type PfnVidDecodeCallback =
    Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32>;
pub type PfnVidDisplayCallback =
    Option<unsafe extern "system" fn(*mut c_void, *mut CUVIDPARSERDISPINFO) -> i32>;

/// Exact Windows x64 `CUVIDPARSERPARAMS` layout.
#[repr(C)]
pub struct CUVIDPARSERPARAMS {
    pub CodecType: cudaVideoCodec,
    pub ulMaxNumDecodeSurfaces: u32,
    pub ulClockRate: u32,
    pub ulErrorThreshold: u32,
    pub ulMaxDisplayDelay: u32,
    pub bitfields: u32,
    pub uReserved1: [u32; 4],
    pub pUserData: *mut c_void,
    pub pfnSequenceCallback: PfnVidSequenceCallback,
    pub pfnDecodePicture: PfnVidDecodeCallback,
    pub pfnDisplayPicture: PfnVidDisplayCallback,
    pub pfnGetOperatingPoint: *mut c_void,
    pub pfnGetSEIMsg: *mut c_void,
    pub pvReserved2: [*mut c_void; 5],
    pub pExtVideoInfo: *mut c_void,
}

impl Default for CUVIDPARSERPARAMS {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

/// Exact Windows x64 `CUVIDPROCPARAMS` layout.
#[repr(C)]
pub struct CUVIDPROCPARAMS {
    pub progressive_frame: i32,
    pub second_field: i32,
    pub top_field_first: i32,
    pub unpaired_field: i32,
    pub reserved_flags: u32,
    pub reserved_zero: u32,
    pub raw_input_dptr: u64,
    pub raw_input_pitch: u32,
    pub raw_input_format: u32,
    pub raw_output_dptr: u64,
    pub raw_output_pitch: u32,
    pub Reserved1: u32,
    pub output_stream: CUstream,
    pub Reserved: [u32; 46],
    pub histogram_dptr: *mut u64,
    pub pCuvidProcExt: *mut c_void,
}

impl Default for CUVIDPROCPARAMS {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

/// `CUDA_MEMCPY2D` (v2) for strided GPU->Host NV12 plane copy.
#[repr(C)]
#[derive(Default)]
pub struct CUDA_MEMCPY2D {
    pub srcXInBytes: usize,
    pub srcY: usize,
    pub srcMemoryType: i32, // 2 = CU_MEMORYTYPE_DEVICE
    pub srcHost: *const c_void,
    pub srcDevice: CUdeviceptr,
    pub srcArray: *mut c_void,
    pub srcPitch: usize,
    pub dstXInBytes: usize,
    pub dstY: usize,
    pub dstMemoryType: i32, // 1 = CU_MEMORYTYPE_HOST
    pub dstHost: *mut c_void,
    pub dstDevice: CUdeviceptr,
    pub dstArray: *mut c_void,
    pub dstPitch: usize,
    pub WidthInBytes: usize,
    pub Height: usize,
}

pub const CU_MEMORYTYPE_HOST: i32 = 1;
pub const CU_MEMORYTYPE_DEVICE: i32 = 2;
pub const CU_MEMORYTYPE_ARRAY: i32 = 3;

pub struct NvdecApi {
    _cuda_mod: HMODULE,
    _cuvid_mod: HMODULE,
    pub cuInit: unsafe extern "system" fn(u32) -> CUresult,
    pub cuDeviceGetCount: Option<unsafe extern "system" fn(*mut i32) -> CUresult>,
    pub cuDeviceGet: unsafe extern "system" fn(*mut CUdevice, i32) -> CUresult,
    pub cuDevicePrimaryCtxRetain: unsafe extern "system" fn(*mut CUcontext, CUdevice) -> CUresult,
    pub cuDevicePrimaryCtxRelease: unsafe extern "system" fn(CUdevice) -> CUresult,
    pub cuCtxPushCurrent: unsafe extern "system" fn(CUcontext) -> CUresult,
    pub cuCtxPopCurrent: unsafe extern "system" fn(*mut CUcontext) -> CUresult,
    pub cuMemcpy2D: unsafe extern "system" fn(*const CUDA_MEMCPY2D) -> CUresult,
    // Optional CUDA-D3D11 graphics interop for zero-copy VRAM NVDEC -> D3D11 presentation:
    pub cuD3D11GetDevice: Option<unsafe extern "system" fn(*mut CUdevice, *mut c_void) -> CUresult>,
    pub cuGraphicsD3D11RegisterResource:
        Option<unsafe extern "system" fn(*mut CUgraphicsResource, *mut c_void, u32) -> CUresult>,
    pub cuGraphicsUnregisterResource:
        Option<unsafe extern "system" fn(CUgraphicsResource) -> CUresult>,
    pub cuGraphicsMapResources:
        Option<unsafe extern "system" fn(u32, *mut CUgraphicsResource, CUstream) -> CUresult>,
    pub cuGraphicsUnmapResources:
        Option<unsafe extern "system" fn(u32, *mut CUgraphicsResource, CUstream) -> CUresult>,
    pub cuGraphicsSubResourceGetMappedArray:
        Option<unsafe extern "system" fn(*mut CUarray, CUgraphicsResource, u32, u32) -> CUresult>,
    pub cuvidCtxLockCreate: unsafe extern "system" fn(*mut CUvideoctxlock, CUcontext) -> CUresult,
    pub cuvidCtxLockDestroy: unsafe extern "system" fn(CUvideoctxlock) -> CUresult,
    pub cuvidCreateVideoParser:
        unsafe extern "system" fn(*mut CUvideoparser, *mut CUVIDPARSERPARAMS) -> CUresult,
    pub cuvidDestroyVideoParser: unsafe extern "system" fn(CUvideoparser) -> CUresult,
    pub cuvidParseVideoData:
        unsafe extern "system" fn(CUvideoparser, *mut CUVIDSOURCEDATAPACKET) -> CUresult,
    pub cuvidGetDecoderCaps: Option<unsafe extern "system" fn(*mut CUVIDDECODECAPS) -> CUresult>,
    pub cuvidCreateDecoder:
        unsafe extern "system" fn(*mut CUvideodecoder, *mut CUVIDDECODECREATEINFO) -> CUresult,
    pub cuvidReconfigureDecoder: Option<
        unsafe extern "system" fn(CUvideodecoder, *mut CUVIDRECONFIGUREDECODERINFO) -> CUresult,
    >,
    pub cuvidDestroyDecoder: unsafe extern "system" fn(CUvideodecoder) -> CUresult,
    pub cuvidDecodePicture: unsafe extern "system" fn(CUvideodecoder, *mut c_void) -> CUresult,
    pub cuvidMapVideoFrame64: unsafe extern "system" fn(
        CUvideodecoder,
        i32,
        *mut u64,
        *mut u32,
        *mut CUVIDPROCPARAMS,
    ) -> CUresult,
    pub cuvidUnmapVideoFrame64: unsafe extern "system" fn(CUvideodecoder, u64) -> CUresult,
}

unsafe impl Send for NvdecApi {}
unsafe impl Sync for NvdecApi {}

unsafe fn sym<T>(module: HMODULE, name: &'static [u8]) -> Result<T, String> {
    let proc = GetProcAddress(module, PCSTR(name.as_ptr())).ok_or_else(|| {
        format!(
            "GetProcAddress({}) failed",
            String::from_utf8_lossy(&name[..name.len().saturating_sub(1)])
        )
    })?;
    Ok(std::mem::transmute_copy(&proc))
}

impl NvdecApi {
    pub fn load() -> Result<Self, String> {
        let cuda_name: Vec<u16> = "nvcuda.dll\0".encode_utf16().collect();
        let cuvid_name: Vec<u16> = "nvcuvid.dll\0".encode_utf16().collect();
        unsafe {
            let cuda_mod = LoadLibraryW(PCWSTR(cuda_name.as_ptr()))
                .map_err(|e| format!("LoadLibraryW(nvcuda.dll) failed: {e}"))?;
            let cuvid_mod = LoadLibraryW(PCWSTR(cuvid_name.as_ptr()))
                .map_err(|e| format!("LoadLibraryW(nvcuvid.dll) failed: {e}"))?;
            let api = Self {
                _cuda_mod: cuda_mod,
                _cuvid_mod: cuvid_mod,
                cuInit: sym(cuda_mod, b"cuInit\0")?,
                cuDeviceGetCount: sym(cuda_mod, b"cuDeviceGetCount\0").ok(),
                cuDeviceGet: sym(cuda_mod, b"cuDeviceGet\0")?,
                cuDevicePrimaryCtxRetain: sym(cuda_mod, b"cuDevicePrimaryCtxRetain\0")?,
                cuDevicePrimaryCtxRelease: sym(cuda_mod, b"cuDevicePrimaryCtxRelease\0")?,
                cuCtxPushCurrent: sym(cuda_mod, b"cuCtxPushCurrent_v2\0")?,
                cuCtxPopCurrent: sym(cuda_mod, b"cuCtxPopCurrent_v2\0")?,
                cuMemcpy2D: sym(cuda_mod, b"cuMemcpy2D_v2\0")?,
                cuD3D11GetDevice: sym(cuda_mod, b"cuD3D11GetDevice\0").ok(),
                cuGraphicsD3D11RegisterResource: sym(
                    cuda_mod,
                    b"cuGraphicsD3D11RegisterResource\0",
                )
                .ok(),
                cuGraphicsUnregisterResource: sym(cuda_mod, b"cuGraphicsUnregisterResource\0").ok(),
                cuGraphicsMapResources: sym(cuda_mod, b"cuGraphicsMapResources\0").ok(),
                cuGraphicsUnmapResources: sym(cuda_mod, b"cuGraphicsUnmapResources\0").ok(),
                cuGraphicsSubResourceGetMappedArray: sym(
                    cuda_mod,
                    b"cuGraphicsSubResourceGetMappedArray\0",
                )
                .ok(),
                cuvidCtxLockCreate: sym(cuvid_mod, b"cuvidCtxLockCreate\0")?,
                cuvidCtxLockDestroy: sym(cuvid_mod, b"cuvidCtxLockDestroy\0")?,
                cuvidCreateVideoParser: sym(cuvid_mod, b"cuvidCreateVideoParser\0")?,
                cuvidDestroyVideoParser: sym(cuvid_mod, b"cuvidDestroyVideoParser\0")?,
                cuvidParseVideoData: sym(cuvid_mod, b"cuvidParseVideoData\0")?,
                cuvidGetDecoderCaps: sym(cuvid_mod, b"cuvidGetDecoderCaps\0").ok(),
                cuvidCreateDecoder: sym(cuvid_mod, b"cuvidCreateDecoder\0")?,
                cuvidReconfigureDecoder: sym(cuvid_mod, b"cuvidReconfigureDecoder\0").ok(),
                cuvidDestroyDecoder: sym(cuvid_mod, b"cuvidDestroyDecoder\0")?,
                cuvidDecodePicture: sym(cuvid_mod, b"cuvidDecodePicture\0")?,
                cuvidMapVideoFrame64: sym(cuvid_mod, b"cuvidMapVideoFrame64\0")?,
                cuvidUnmapVideoFrame64: sym(cuvid_mod, b"cuvidUnmapVideoFrame64\0")?,
            };
            let rc = (api.cuInit)(0);
            if rc != CUDA_SUCCESS {
                return Err(format!("cuInit(0) failed with CUresult={rc}"));
            }
            Ok(api)
        }
    }
}
