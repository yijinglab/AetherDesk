//! Pure-Rust C ABI bindings and Windows DriverStore dynamic loader for Intel® oneVPL
//! (`libmfx64-gen.dll`, API 2.x: 11th Gen Tiger Lake, 12th Gen Alder Lake / N100, 13th/14th Gen,
//! Arc) and Intel® Media SDK (`libmfxhw64.dll`, API 1.x: 6th–10th Gen Skylake–Comet Lake).
//!
//! Zero external C/C++ build dependencies and zero FFmpeg libraries: discovers the Intel GPU
//! driver's bundled hardware runtime DLL directly from the active PnP Display adapter's Windows
//! `DriverStore` registry entry (`DriverStorePathForVPL` / `DriverStorePathForMediaSDK`) via
//! `cfgmgr32.dll` + `advapi32.dll`, with `DriverStore\FileRepository\iigd*` and `System32`
//! fallbacks.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LoadLibraryW, LOAD_LIBRARY_FLAGS,
    LOAD_WITH_ALTERED_SEARCH_PATH,
};

pub type mfxStatus = i32;
pub type mfxIMPL = i32;
pub type mfxHDL = *mut c_void;
pub type mfxMemId = *mut c_void;
pub type mfxSession = *mut c_void;
pub type mfxSyncPoint = *mut c_void;

// Status codes (`mfxStatus`)
pub const MFX_ERR_NONE: mfxStatus = 0;
pub const MFX_ERR_UNKNOWN: mfxStatus = -1;
pub const MFX_ERR_NULL_PTR: mfxStatus = -2;
pub const MFX_ERR_UNSUPPORTED: mfxStatus = -3;
pub const MFX_ERR_MEMORY_ALLOC: mfxStatus = -4;
pub const MFX_ERR_NOT_ENOUGH_BUFFER: mfxStatus = -5;
pub const MFX_ERR_INVALID_HANDLE: mfxStatus = -6;
pub const MFX_ERR_LOCK_MEMORY: mfxStatus = -7;
pub const MFX_ERR_NOT_INITIALIZED: mfxStatus = -8;
pub const MFX_ERR_NOT_FOUND: mfxStatus = -9;
pub const MFX_ERR_MORE_DATA: mfxStatus = -10;
pub const MFX_ERR_MORE_SURFACE: mfxStatus = -11;
pub const MFX_ERR_ABORTED: mfxStatus = -12;
pub const MFX_ERR_DEVICE_LOST: mfxStatus = -13;
pub const MFX_ERR_INCOMPATIBLE_VIDEO_PARAM: mfxStatus = -14;
pub const MFX_ERR_INVALID_VIDEO_PARAM: mfxStatus = -15;
pub const MFX_ERR_UNDEFINED_BEHAVIOR: mfxStatus = -16;
pub const MFX_ERR_DEVICE_FAILED: mfxStatus = -17;
pub const MFX_ERR_MORE_BITSTREAM: mfxStatus = -18;

pub const MFX_WRN_IN_EXECUTION: mfxStatus = 1;
pub const MFX_WRN_DEVICE_BUSY: mfxStatus = 2;
pub const MFX_WRN_VIDEO_PARAM_CHANGED: mfxStatus = 3;
pub const MFX_WRN_PARTIAL_ACCELERATION: mfxStatus = 4;
pub const MFX_WRN_INCOMPATIBLE_VIDEO_PARAM: mfxStatus = 5;
pub const MFX_WRN_VALUE_NOT_CHANGED: mfxStatus = 6;
pub const MFX_WRN_OUT_OF_RANGE: mfxStatus = 7;

// Implementation & acceleration flags
pub const MFX_IMPL_HARDWARE: mfxIMPL = 0x0002;
pub const MFX_IMPL_HARDWARE_ANY: mfxIMPL = 0x0004;
pub const MFX_IMPL_HARDWARE2: mfxIMPL = 0x0005;
pub const MFX_IMPL_HARDWARE3: mfxIMPL = 0x0006;
pub const MFX_IMPL_HARDWARE4: mfxIMPL = 0x0007;
pub const MFX_IMPL_VIA_D3D11: mfxIMPL = 0x0300;
pub const MFX_ACCEL_MODE_VIA_D3D11: u32 = 0x0300;
pub const MFX_HANDLE_D3D11_DEVICE: u32 = 3;
pub const MFX_GPUCOPY_DEFAULT: u16 = 0;
pub const MFX_GPUCOPY_ON: u16 = 1;

// IO patterns
pub const MFX_IOPATTERN_IN_VIDEO_MEMORY: u16 = 0x0001;
pub const MFX_IOPATTERN_IN_SYSTEM_MEMORY: u16 = 0x0002;
pub const MFX_IOPATTERN_OUT_VIDEO_MEMORY: u16 = 0x0010;
pub const MFX_IOPATTERN_OUT_SYSTEM_MEMORY: u16 = 0x0020;

// FourCC & Codec IDs
// `MFX_FOURCC_*` values are `MFX_MAKEFOURCC(a,b,c,d) = a | b<<8 | c<<16 | d<<24` from Intel
// oneVPL `mfxcommon.h` (MediaSDK `mfxdefs.h`).
pub const MFX_CODEC_AVC: u32 = 0x2043_5641; // "AVC "
pub const MFX_CODEC_HEVC: u32 = 0x4356_4548; // "HEVC"
pub const MFX_CODEC_AV1: u32 = 0x3130_5641; // "AV01"
pub const MFX_FOURCC_NV12: u32 = 0x3231_564E; // "NV12"
pub const MFX_FOURCC_I420: u32 = 0x5655_5949; // "IYUV"
/// Packed B,G,R,A 8-bit input (`MFX_MAKEFOURCC('R','G','B','4')`).
pub const MFX_FOURCC_RGB4: u32 = 0x3442_4752; // "RGB4"
/// Packed V,U,Y,A 8-bit 4:4:4 surface (`MFX_MAKEFOURCC('A','Y','U','V')`).
pub const MFX_FOURCC_AYUV: u32 = 0x5655_5941; // "AYUV"

// Profiles, Chroma, PicStruct, RateControl, CodingOption
pub const MFX_CHROMAFORMAT_YUV420: u16 = 1;
/// `MFX_CHROMAFORMAT_YUV444` (Intel oneVPL `mfxcommon.h`, MediaSDK `mfxdefs.h`).
pub const MFX_CHROMAFORMAT_YUV444: u16 = 3;
pub const MFX_PICSTRUCT_PROGRESSIVE: u16 = 1;
pub const MFX_PROFILE_AVC_MAIN: u16 = 77;
pub const MFX_PROFILE_AVC_HIGH: u16 = 100;
pub const MFX_PROFILE_HEVC_MAIN: u16 = 1;
/// HEVC Range Extensions profile; required for 4:4:4 (`mfxcommon.h` / `mfxdefs.h`).
pub const MFX_PROFILE_HEVC_REXT: u16 = 4;
pub const MFX_PROFILE_AV1_MAIN: u16 = 1;

pub const MFX_TARGETUSAGE_BALANCED: u16 = 4;
pub const MFX_TARGETUSAGE_BEST_SPEED: u16 = 7;

pub const MFX_RATECONTROL_CBR: u16 = 1;
pub const MFX_RATECONTROL_VBR: u16 = 2;

pub const MFX_CODINGOPTION_UNKNOWN: u16 = 0x0000;
pub const MFX_CODINGOPTION_ON: u16 = 0x0010;
pub const MFX_CODINGOPTION_OFF: u16 = 0x0020;

// GopOptFlag, Trellis & mfxExtCodingOption3 constants (`mfxstructures.h`)
pub const MFX_GOP_CLOSED: u16 = 0x0001;
pub const MFX_GOP_STRICT: u16 = 0x0002;
pub const MFX_TRELLIS_OFF: u16 = 0x0001;
pub const MFX_P_REF_DEFAULT: u16 = 0;
pub const MFX_P_REF_SIMPLE: u16 = 1;
pub const MFX_P_REF_PYRAMID: u16 = 2;

// FrameType & Bitstream flags
pub const MFX_FRAMETYPE_I: u16 = 0x0001;
pub const MFX_FRAMETYPE_P: u16 = 0x0002;
pub const MFX_FRAMETYPE_REF: u16 = 0x0040;
pub const MFX_FRAMETYPE_IDR: u16 = 0x0080;

pub const MFX_BITSTREAM_COMPLETE_FRAME: u16 = 0x0001;
pub const MFX_BITSTREAM_EOS: u16 = 0x0002;

// Extension buffer IDs
pub const MFX_EXTBUFF_CODING_OPTION: u32 = 0x504F_4443; // "CDOP"
pub const MFX_EXTBUFF_CODING_OPTION2: u32 = 0x324F_4443; // "CDO2"
pub const MFX_EXTBUFF_CODING_OPTION3: u32 = 0x334F_4443; // "CDO3"
pub const MFX_EXTBUFF_CODING_OPTION_SPSPPS: u32 = 0x5053_4F43; // "COSP"
pub const MFX_EXTBUFF_CODING_OPTION_VPS: u32 = 0x5056_4F43; // "COVP"
pub const MFX_EXTBUFF_VIDEO_SIGNAL_INFO: u32 = 0x4E49_5356; // "VSIN"

// Memory type bitflags (`mfxFrameAllocRequest::Type`)
pub const MFX_MEMTYPE_INTERNAL_FRAME: u16 = 0x0001;
pub const MFX_MEMTYPE_EXTERNAL_FRAME: u16 = 0x0002;
pub const MFX_MEMTYPE_VIDEO_MEMORY_DECODER_TARGET: u16 = 0x0010;
pub const MFX_MEMTYPE_VIDEO_MEMORY_PROCESSOR_TARGET: u16 = 0x0020;
pub const MFX_MEMTYPE_SYSTEM_MEMORY: u16 = 0x0040;
pub const MFX_MEMTYPE_FROM_ENCODE: u16 = 0x0100;
pub const MFX_MEMTYPE_FROM_DECODE: u16 = 0x0200;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct mfxVersion {
    pub Minor: u16,
    pub Major: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct mfxExtBuffer {
    pub BufferId: u32,
    pub BufferSz: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxInitParam {
    pub Implementation: mfxIMPL,
    pub Version: mfxVersion,
    pub ExternalThreads: u16,
    pub _pad0: [u16; 3],
    pub ExtParam: *mut *mut mfxExtBuffer,
    pub NumExtParam: u16,
    pub _pad1: [u16; 3],
    pub GPUCopy: u16,
    pub reserved: [u16; 23],
}

impl Default for mfxInitParam {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxInitializationParam {
    pub AccelerationMode: u32,
    pub DeviceCopy: u16,
    pub reserved0: [u16; 2],
    pub NumExtParam: u16,
    pub _pad0: [u16; 2],
    pub ExtParam: *mut *mut mfxExtBuffer,
    pub VendorImplID: u32,
    pub reserved2: [u32; 3],
}

impl Default for mfxInitializationParam {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct mfxFrameId {
    pub TemporalId: u16,
    pub PriorityId: u16,
    pub DependencyId: u16,
    pub QualityId: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxFrameInfo {
    pub reserved: [u32; 4],
    pub ChannelId: u16,
    pub BitDepthLuma: u16,
    pub BitDepthChroma: u16,
    pub Shift: u16,
    pub FrameId: mfxFrameId,
    pub FourCC: u32,
    pub Width: u16,
    pub Height: u16,
    pub CropX: u16,
    pub CropY: u16,
    pub CropW: u16,
    pub CropH: u16,
    pub FrameRateExtN: u32,
    pub FrameRateExtD: u32,
    pub reserved3: u16,
    pub AspectRatioW: u16,
    pub AspectRatioH: u16,
    pub PicStruct: u16,
    pub ChromaFormat: u16,
    pub reserved2: u16,
}

impl Default for mfxFrameInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxFrameData {
    pub ExtParam: *mut *mut mfxExtBuffer,
    pub NumExtParam: u16,
    pub reserved: [u16; 9],
    pub MemType: u16,
    pub PitchHigh: u16,
    pub TimeStamp: u64,
    pub FrameOrder: u32,
    pub Locked: u16,
    pub PitchLow: u16,
    pub Y: *mut u8,
    pub UV: *mut u8,
    pub V: *mut u8,
    pub A: *mut u8,
    pub MemId: mfxMemId,
    pub Corrupted: u16,
    pub DataFlag: u16,
    pub _tail_pad: u32,
}

impl Default for mfxFrameData {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxFrameSurface1 {
    pub FrameInterface: *mut c_void,
    pub Version: u16,
    pub reserved1: [u16; 3],
    pub Info: mfxFrameInfo,
    pub _pad_info: u32,
    pub Data: mfxFrameData,
}

impl Default for mfxFrameSurface1 {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxInfoMFX {
    pub reserved: [u32; 7],
    pub LowPower: u16,
    pub BRCParamMultiplier: u16,
    pub FrameInfo: mfxFrameInfo,
    pub CodecId: u32,
    pub CodecProfile: u16,
    pub CodecLevel: u16,
    pub NumThread: u16,
    /// Shared union offset (110): `TargetUsage` for ENCODE, `DecodedOrder` for DECODE.
    pub TargetUsageOrDecodedOrder: u16,
    pub GopPicSize: u16,
    pub GopRefDist: u16,
    pub GopOptFlag: u16,
    pub IdrInterval: u16,
    pub RateControlMethod: u16,
    pub InitialDelayInKB: u16,
    pub BufferSizeInKB: u16,
    pub TargetKbps: u16,
    pub MaxKbps: u16,
    pub NumSlice: u16,
    pub NumRefFrame: u16,
    pub EncodedOrder: u16,
}

impl Default for mfxInfoMFX {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union mfxInfoUnion {
    pub mfx: mfxInfoMFX,
    pub vpp_bytes: [u32; 42], // sizeof(mfxInfoVPP) == 168 bytes
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxVideoParam {
    pub AllocId: u32,
    pub reserved: [u32; 2],
    pub reserved3: u16,
    pub AsyncDepth: u16,
    pub u: mfxInfoUnion,
    pub Protected: u16,
    pub IOPattern: u16,
    pub _pad0: u32,
    pub ExtParam: *mut *mut mfxExtBuffer,
    pub NumExtParam: u16,
    pub reserved2: u16,
    pub _tail_pad: u32,
}

impl Default for mfxVideoParam {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxBitstream {
    pub EncryptedData: *mut c_void,
    pub ExtParam: *mut *mut mfxExtBuffer,
    pub NumExtParam: u16,
    pub reserved2: u16,
    pub CodecId: u32,
    pub DecodeTimeStamp: i64,
    pub TimeStamp: u64,
    pub Data: *mut u8,
    pub DataOffset: u32,
    pub DataLength: u32,
    pub MaxLength: u32,
    pub PicStruct: u16,
    pub FrameType: u16,
    pub DataFlag: u16,
    pub reserved3: u16,
    pub _tail_pad: u32,
}

impl Default for mfxBitstream {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxEncodeCtrl {
    pub Header: mfxExtBuffer,
    pub reserved: [u32; 5],
    pub SkipFrame: u16,
    pub QP: u16,
    pub FrameType: u16,
    pub NumExtParam: u16,
    pub NumPayload: u16,
    pub reserved2: u16,
    pub ExtParam: *mut *mut mfxExtBuffer,
    pub Payload: *mut *mut c_void,
}

impl Default for mfxEncodeCtrl {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxExtCodingOption {
    pub Header: mfxExtBuffer,
    pub reserved1: u16,
    pub RateDistortionOpt: u16,
    pub MECostType: u16,
    pub MESearchType: u16,
    pub MVSearchWindow: [i16; 2],
    pub EndOfSequence: u16,
    pub FramePicture: u16,
    pub CAVLC: u16,
    pub reserved2: [u16; 2],
    pub RecoveryPointSEI: u16,
    pub ViewOutput: u16,
    pub NalHrdConformance: u16,
    pub SingleSeiNalUnit: u16,
    pub VuiVclHrdParameters: u16,
    pub RefPicListReordering: u16,
    pub ResetRefList: u16,
    pub RefPicMarkRep: u16,
    pub FieldOutput: u16,
    pub IntraPredBlockSize: u16,
    pub InterPredBlockSize: u16,
    pub MVPrecision: u16,
    pub MaxDecFrameBuffering: u16,
    pub AUDelimiter: u16,
    pub EndOfStream: u16,
    pub PicTimingSEI: u16,
    pub VuiNalHrdParameters: u16,
}

impl Default for mfxExtCodingOption {
    fn default() -> Self {
        let mut s: Self = unsafe { std::mem::zeroed() };
        s.Header.BufferId = MFX_EXTBUFF_CODING_OPTION;
        s.Header.BufferSz = std::mem::size_of::<Self>() as u32;
        s
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxExtCodingOption2 {
    pub Header: mfxExtBuffer,
    pub IntRefType: u16,
    pub IntRefCycleSize: u16,
    pub IntRefQPDelta: i16,
    pub reserved0: u16,
    pub MaxFrameSize: u32,
    pub MaxSliceSize: u32,
    pub BitrateLimit: u16,
    pub MBBRC: u16,
    pub ExtBRC: u16,
    pub LookAheadDepth: u16,
    pub Trellis: u16,
    pub RepeatPPS: u16,
    pub BRefType: u16,
    pub AdaptiveI: u16,
    pub AdaptiveB: u16,
    pub LookAheadDS: u16,
    pub NumMbPerSlice: u16,
    pub SkipFrame: u16,
    pub MinQPI: u8,
    pub MaxQPI: u8,
    pub MinQPP: u8,
    pub MaxQPP: u8,
    pub MinQPB: u8,
    pub MaxQPB: u8,
    pub FixedFrameRate: u16,
    pub DisableDeblockingIdc: u16,
    pub DisableVUI: u16,
    pub BufferingPeriodSEI: u16,
    pub EnableMAD: u16,
    pub UseRawRef: u16,
}

impl Default for mfxExtCodingOption2 {
    fn default() -> Self {
        let mut s: Self = unsafe { std::mem::zeroed() };
        s.Header.BufferId = MFX_EXTBUFF_CODING_OPTION2;
        s.Header.BufferSz = std::mem::size_of::<Self>() as u32;
        s
    }
}

/// Exact 20-byte Intel oneVPL `mfxExtVideoSignalInfo` (`BufferId = MFX_EXTBUFF_VIDEO_SIGNAL_INFO`)
/// signaling ITU-T H.273 / CICP colorimetry into H.264/HEVC VUI.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxExtVideoSignalInfo {
    pub Header: mfxExtBuffer,
    pub VideoFormat: u16,
    pub VideoFullRange: u16,
    pub ColourDescriptionPresent: u16,
    pub ColourPrimaries: u16,
    pub TransferCharacteristics: u16,
    pub MatrixCoefficients: u16,
}

const _: () = assert!(std::mem::size_of::<mfxExtVideoSignalInfo>() == 20);

impl Default for mfxExtVideoSignalInfo {
    fn default() -> Self {
        Self {
            Header: mfxExtBuffer {
                BufferId: MFX_EXTBUFF_VIDEO_SIGNAL_INFO,
                BufferSz: std::mem::size_of::<Self>() as u32,
            },
            VideoFormat: 5, // Unspecified
            VideoFullRange: 0,
            ColourDescriptionPresent: 1,
            ColourPrimaries: 1,         // BT.709
            TransferCharacteristics: 1, // BT.709
            MatrixCoefficients: 1,      // BT.709
        }
    }
}

/// Exact 512-byte `mfxExtCodingOption3` (`BufferId = MFX_EXTBUFF_CODING_OPTION3`) layout verified
/// against Intel `mfxstructures.h` (`PRefType` @ 58, `GPB` @ 66, `LowDelayBRC` @ 166).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxExtCodingOption3 {
    pub Header: mfxExtBuffer,
    pub words: [u16; 252], // 8 + 252*2 = 512 bytes
}

impl Default for mfxExtCodingOption3 {
    fn default() -> Self {
        let mut s = Self {
            Header: mfxExtBuffer {
                BufferId: MFX_EXTBUFF_CODING_OPTION3,
                BufferSz: std::mem::size_of::<Self>() as u32,
            },
            words: [0u16; 252],
        };
        let _ = &mut s;
        s
    }
}

impl mfxExtCodingOption3 {
    #[inline]
    pub fn set_enable_mbqp(&mut self, val: u16) {
        // offsetof(mfxExtCodingOption3, EnableMBQP) == 20 -> (20 - 8) / 2 = 6
        self.words[6] = val;
    }

    #[inline]
    pub fn set_repartition_check_enable(&mut self, val: u16) {
        // offsetof(mfxExtCodingOption3, RepartitionCheckEnable) == 26 -> (26 - 8) / 2 = 9
        self.words[9] = val;
    }

    #[inline]
    pub fn set_p_ref_type(&mut self, val: u16) {
        // offsetof(mfxExtCodingOption3, PRefType) == 58 -> (58 - 8) / 2 = 25.
        // Setting `MFX_P_REF_SIMPLE (1)` disables Intel HEVC VDENC's default P-Pyramid so the
        // emitted HEVC SPS sets `sps_max_num_reorder_pics = 0` & minimal DPB buffering for
        // cross-vendor zero-latency AMD AMF / NVIDIA NVDEC / DXVA hardware decoders.
        self.words[25] = val;
    }

    #[inline]
    pub fn set_gpb(&mut self, val: u16) {
        // offsetof(mfxExtCodingOption3, GPB) == 66 -> (66 - 8) / 2 = 29
        self.words[29] = val;
    }

    #[inline]
    pub fn set_low_delay_brc(&mut self, val: u16) {
        // offsetof(mfxExtCodingOption3, LowDelayBRC) == 166 -> (166 - 8) / 2 = 79
        self.words[79] = val;
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxFrameAllocRequest {
    pub AllocId: u32,
    pub reserved3: [u32; 3],
    pub Info: mfxFrameInfo,
    pub Type: u16,
    pub NumFrameMin: u16,
    pub NumFrameSuggested: u16,
    pub reserved2: u16,
}

impl Default for mfxFrameAllocRequest {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxFrameAllocResponse {
    pub AllocId: u32,
    pub reserved: [u32; 3],
    pub mids: *mut mfxMemId,
    pub NumFrameActual: u16,
    pub reserved2: u16,
    pub _tail_pad: u32,
}

impl Default for mfxFrameAllocResponse {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

pub type FnAlloc = unsafe extern "C" fn(
    pthis: mfxHDL,
    request: *mut mfxFrameAllocRequest,
    response: *mut mfxFrameAllocResponse,
) -> mfxStatus;
pub type FnLock =
    unsafe extern "C" fn(pthis: mfxHDL, mid: mfxMemId, ptr: *mut mfxFrameData) -> mfxStatus;
pub type FnUnlock =
    unsafe extern "C" fn(pthis: mfxHDL, mid: mfxMemId, ptr: *mut mfxFrameData) -> mfxStatus;
pub type FnGetHDL =
    unsafe extern "C" fn(pthis: mfxHDL, mid: mfxMemId, handle: *mut mfxHDL) -> mfxStatus;
pub type FnFree =
    unsafe extern "C" fn(pthis: mfxHDL, response: *mut mfxFrameAllocResponse) -> mfxStatus;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxFrameAllocator {
    pub reserved: [u32; 4],
    pub pthis: mfxHDL,
    pub Alloc: Option<FnAlloc>,
    pub Lock: Option<FnLock>,
    pub Unlock: Option<FnUnlock>,
    pub GetHDL: Option<FnGetHDL>,
    pub Free: Option<FnFree>,
}

impl Default for mfxFrameAllocator {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxExtCodingOptionSPSPPS {
    pub Header: mfxExtBuffer,
    pub SPSBuffer: *mut u8,
    pub PPSBuffer: *mut u8,
    pub SPSBufSize: u16,
    pub PPSBufSize: u16,
    pub SPSId: u16,
    pub PPSId: u16,
}

impl Default for mfxExtCodingOptionSPSPPS {
    fn default() -> Self {
        let mut s: Self = unsafe { std::mem::zeroed() };
        s.Header.BufferId = MFX_EXTBUFF_CODING_OPTION_SPSPPS;
        s.Header.BufferSz = std::mem::size_of::<Self>() as u32;
        s
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxExtCodingOptionVPS {
    pub Header: mfxExtBuffer,
    pub VPSBuffer: *mut u8,
    pub VPSBufSize: u16,
    pub VPSId: u16,
    pub reserved: [u16; 6],
}

impl Default for mfxExtCodingOptionVPS {
    fn default() -> Self {
        let mut s: Self = unsafe { std::mem::zeroed() };
        s.Header.BufferId = MFX_EXTBUFF_CODING_OPTION_VPS;
        s.Header.BufferSz = std::mem::size_of::<Self>() as u32;
        s
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfxHDLPair {
    pub first: mfxHDL,
    pub second: mfxHDL,
}

// Compile-time x64 C ABI struct size guards (verified against official Intel libvpl headers)
const _: () = assert!(std::mem::size_of::<mfxExtCodingOptionSPSPPS>() == 32);
const _: () = assert!(std::mem::size_of::<mfxExtCodingOptionVPS>() == 32);
const _: () = assert!(std::mem::size_of::<mfxVersion>() == 4);
const _: () = assert!(std::mem::size_of::<mfxExtBuffer>() == 8);
const _: () = assert!(std::mem::size_of::<mfxInitParam>() == 80);
const _: () = assert!(std::mem::size_of::<mfxInitializationParam>() == 40);
const _: () = assert!(std::mem::size_of::<mfxFrameId>() == 8);
const _: () = assert!(std::mem::size_of::<mfxFrameInfo>() == 68);
const _: () = assert!(std::mem::size_of::<mfxFrameData>() == 96);
const _: () = assert!(std::mem::size_of::<mfxFrameSurface1>() == 184);
const _: () = assert!(std::mem::size_of::<mfxInfoMFX>() == 136);
const _: () = assert!(std::mem::size_of::<mfxInfoUnion>() == 168);
const _: () = assert!(std::mem::size_of::<mfxVideoParam>() == 208);
const _: () = assert!(std::mem::size_of::<mfxBitstream>() == 72);
const _: () = assert!(std::mem::size_of::<mfxEncodeCtrl>() == 56);
const _: () = assert!(std::mem::size_of::<mfxExtCodingOption>() == 64);
const _: () = assert!(std::mem::size_of::<mfxExtCodingOption2>() == 68);
const _: () = assert!(std::mem::size_of::<mfxExtCodingOption3>() == 512);
const _: () = assert!(std::mem::size_of::<mfxFrameAllocRequest>() == 92);
const _: () = assert!(std::mem::size_of::<mfxFrameAllocResponse>() == 32);
const _: () = assert!(std::mem::size_of::<mfxFrameAllocator>() == 64);
const _: () = assert!(std::mem::size_of::<mfxHDLPair>() == 16);
const _: () = assert!(std::mem::offset_of!(mfxExtCodingOption, MaxDecFrameBuffering) == 54);
const _: () = assert!(std::mem::offset_of!(mfxExtCodingOption2, MaxQPI) == 49);
const _: () = assert!(std::mem::offset_of!(mfxVideoParam, IOPattern) == 186);
const _: () = assert!(std::mem::offset_of!(mfxFrameData, MemId) == 80);
const _: () = assert!(std::mem::offset_of!(mfxFrameAllocator, pthis) == 16);

// Exported DLL entrypoint signatures
pub type FnMFXInitialize =
    unsafe extern "C" fn(par: mfxInitializationParam, session: *mut mfxSession) -> mfxStatus;
pub type FnMFXInitEx =
    unsafe extern "C" fn(par: mfxInitParam, session: *mut mfxSession) -> mfxStatus;
pub type FnMFXInit =
    unsafe extern "C" fn(impl_type: mfxIMPL, ver: *mut mfxVersion, session: *mut mfxSession) -> mfxStatus;
pub type FnMFXClose = unsafe extern "C" fn(session: mfxSession) -> mfxStatus;
pub type FnMFXQueryVersion =
    unsafe extern "C" fn(session: mfxSession, version: *mut mfxVersion) -> mfxStatus;

pub type FnMFXVideoCORE_SetHandle =
    unsafe extern "C" fn(session: mfxSession, hdl_type: u32, hdl: mfxHDL) -> mfxStatus;
pub type FnMFXVideoCORE_SetFrameAllocator =
    unsafe extern "C" fn(session: mfxSession, allocator: *mut mfxFrameAllocator) -> mfxStatus;
pub type FnMFXVideoCORE_SyncOperation =
    unsafe extern "C" fn(session: mfxSession, syncp: mfxSyncPoint, wait: u32) -> mfxStatus;

pub type FnMFXVideoENCODE_Query = unsafe extern "C" fn(
    session: mfxSession,
    in_par: *mut mfxVideoParam,
    out_par: *mut mfxVideoParam,
) -> mfxStatus;
pub type FnMFXVideoENCODE_QueryIOSurf = unsafe extern "C" fn(
    session: mfxSession,
    par: *mut mfxVideoParam,
    request: *mut mfxFrameAllocRequest,
) -> mfxStatus;
pub type FnMFXVideoENCODE_Init =
    unsafe extern "C" fn(session: mfxSession, par: *mut mfxVideoParam) -> mfxStatus;
pub type FnMFXVideoENCODE_Reset =
    unsafe extern "C" fn(session: mfxSession, par: *mut mfxVideoParam) -> mfxStatus;
pub type FnMFXVideoENCODE_Close = unsafe extern "C" fn(session: mfxSession) -> mfxStatus;
pub type FnMFXVideoENCODE_GetVideoParam =
    unsafe extern "C" fn(session: mfxSession, par: *mut mfxVideoParam) -> mfxStatus;
pub type FnMFXVideoENCODE_EncodeFrameAsync = unsafe extern "C" fn(
    session: mfxSession,
    ctrl: *mut mfxEncodeCtrl,
    surface: *mut mfxFrameSurface1,
    bs: *mut mfxBitstream,
    syncp: *mut mfxSyncPoint,
) -> mfxStatus;

pub type FnMFXVideoDECODE_Query = unsafe extern "C" fn(
    session: mfxSession,
    in_par: *mut mfxVideoParam,
    out_par: *mut mfxVideoParam,
) -> mfxStatus;
pub type FnMFXVideoDECODE_DecodeHeader = unsafe extern "C" fn(
    session: mfxSession,
    bs: *mut mfxBitstream,
    par: *mut mfxVideoParam,
) -> mfxStatus;
pub type FnMFXVideoDECODE_QueryIOSurf = unsafe extern "C" fn(
    session: mfxSession,
    par: *mut mfxVideoParam,
    request: *mut mfxFrameAllocRequest,
) -> mfxStatus;
pub type FnMFXVideoDECODE_Init =
    unsafe extern "C" fn(session: mfxSession, par: *mut mfxVideoParam) -> mfxStatus;
pub type FnMFXVideoDECODE_Reset =
    unsafe extern "C" fn(session: mfxSession, par: *mut mfxVideoParam) -> mfxStatus;
pub type FnMFXVideoDECODE_Close = unsafe extern "C" fn(session: mfxSession) -> mfxStatus;
pub type FnMFXVideoDECODE_GetVideoParam =
    unsafe extern "C" fn(session: mfxSession, par: *mut mfxVideoParam) -> mfxStatus;
pub type FnMFXVideoDECODE_DecodeFrameAsync = unsafe extern "C" fn(
    session: mfxSession,
    bs: *mut mfxBitstream,
    surface_work: *mut mfxFrameSurface1,
    surface_out: *mut *mut mfxFrameSurface1,
    syncp: *mut mfxSyncPoint,
) -> mfxStatus;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VplRuntimeKind {
    /// API >= 2.0 (`libmfx64-gen.dll`): 11th Gen Tiger Lake, 12th Gen Alder Lake / N100, 13th/14th Gen, Arc.
    OneVpl2x,
    /// API 1.x (`libmfxhw64.dll`): 6th–10th Gen Skylake–Comet Lake.
    MediaSdk1x,
}

pub struct VplLibrary {
    _module: HMODULE,
    pub kind: VplRuntimeKind,
    pub dll_label: String,
    pub MFXInitialize: Option<FnMFXInitialize>,
    pub MFXInitEx: Option<FnMFXInitEx>,
    pub MFXInit: Option<FnMFXInit>,
    pub MFXClose: FnMFXClose,
    pub MFXQueryVersion: FnMFXQueryVersion,
    pub MFXVideoCORE_SetHandle: FnMFXVideoCORE_SetHandle,
    pub MFXVideoCORE_SetFrameAllocator: FnMFXVideoCORE_SetFrameAllocator,
    pub MFXVideoCORE_SyncOperation: FnMFXVideoCORE_SyncOperation,
    pub MFXVideoENCODE_Query: FnMFXVideoENCODE_Query,
    pub MFXVideoENCODE_QueryIOSurf: FnMFXVideoENCODE_QueryIOSurf,
    pub MFXVideoENCODE_Init: FnMFXVideoENCODE_Init,
    pub MFXVideoENCODE_Reset: FnMFXVideoENCODE_Reset,
    pub MFXVideoENCODE_Close: FnMFXVideoENCODE_Close,
    pub MFXVideoENCODE_GetVideoParam: FnMFXVideoENCODE_GetVideoParam,
    pub MFXVideoENCODE_EncodeFrameAsync: FnMFXVideoENCODE_EncodeFrameAsync,
    pub MFXVideoDECODE_Query: FnMFXVideoDECODE_Query,
    pub MFXVideoDECODE_DecodeHeader: FnMFXVideoDECODE_DecodeHeader,
    pub MFXVideoDECODE_QueryIOSurf: FnMFXVideoDECODE_QueryIOSurf,
    pub MFXVideoDECODE_Init: FnMFXVideoDECODE_Init,
    pub MFXVideoDECODE_Reset: FnMFXVideoDECODE_Reset,
    pub MFXVideoDECODE_Close: FnMFXVideoDECODE_Close,
    pub MFXVideoDECODE_GetVideoParam: Option<FnMFXVideoDECODE_GetVideoParam>,
    pub MFXVideoDECODE_DecodeFrameAsync: FnMFXVideoDECODE_DecodeFrameAsync,
}

unsafe impl Send for VplLibrary {}
unsafe impl Sync for VplLibrary {}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn get_sym<T: Copy>(module: HMODULE, name: &[u8]) -> Result<T, String> {
    let proc = GetProcAddress(module, windows::core::PCSTR(name.as_ptr())).ok_or_else(|| {
        let label = String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]);
        format!("missing Intel VPL symbol `{label}`")
    })?;
    Ok(std::mem::transmute_copy(&proc))
}

unsafe fn try_get_sym<T: Copy>(module: HMODULE, name: &[u8]) -> Option<T> {
    let proc = GetProcAddress(module, windows::core::PCSTR(name.as_ptr()))?;
    Some(std::mem::transmute_copy(&proc))
}

impl VplLibrary {
    /// Discovers and loads the Intel GPU hardware media runtime DLL (`libmfx64-gen.dll` preferred,
    /// `libmfxhw64.dll` fallback for Gen6–Gen10) matching `intel_device_id` when known.
    pub fn load_for_device(intel_device_id: Option<u32>) -> Result<Self, String> {
        let candidates = discover_candidate_dlls(intel_device_id);
        let mut errors = Vec::new();
        for path in candidates {
            match unsafe { Self::try_load_path(&path) } {
                Ok(lib) => return Ok(lib),
                Err(err) => errors.push(format!("{}: {err}", path.display())),
            }
        }
        if errors.is_empty() {
            Err("Intel oneVPL/MediaSDK driver DLL (libmfx64-gen.dll / libmfxhw64.dll) not found".to_string())
        } else {
            Err(format!(
                "Intel oneVPL/MediaSDK load failed ({})",
                errors.into_iter().take(3).collect::<Vec<_>>().join("; ")
            ))
        }
    }

    unsafe fn try_load_path(path: &Path) -> Result<Self, String> {
        let raw = path.to_string_lossy();
        let w = wide_z(&raw);
        let is_abs = path.is_absolute();
        let module = if is_abs {
            LoadLibraryExW(
                PCWSTR(w.as_ptr()),
                None,
                LOAD_LIBRARY_FLAGS(LOAD_WITH_ALTERED_SEARCH_PATH.0),
            )
        } else {
            LoadLibraryW(PCWSTR(w.as_ptr()))
        }
        .map_err(|e| format!("LoadLibrary failed: {e}"))?;

        let load_res = (|| -> Result<Self, String> {
            let mfx_initialize: Option<FnMFXInitialize> =
                try_get_sym(module, b"MFXInitialize\0");
            let mfx_init_ex: Option<FnMFXInitEx> = try_get_sym(module, b"MFXInitEx\0");
            let mfx_init: Option<FnMFXInit> = try_get_sym(module, b"MFXInit\0");

            let kind = if mfx_initialize.is_some() {
                VplRuntimeKind::OneVpl2x
            } else if mfx_init_ex.is_some() || mfx_init.is_some() {
                VplRuntimeKind::MediaSdk1x
            } else {
                return Err("neither MFXInitialize nor MFXInitEx exported".to_string());
            };

            let dll_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("libmfx64-gen.dll")
                .to_string();

            Ok(Self {
                _module: module,
                kind,
                dll_label: dll_name,
                MFXInitialize: mfx_initialize,
                MFXInitEx: mfx_init_ex,
                MFXInit: mfx_init,
                MFXClose: get_sym(module, b"MFXClose\0")?,
                MFXQueryVersion: get_sym(module, b"MFXQueryVersion\0")?,
                MFXVideoCORE_SetHandle: get_sym(module, b"MFXVideoCORE_SetHandle\0")?,
                MFXVideoCORE_SetFrameAllocator: get_sym(
                    module,
                    b"MFXVideoCORE_SetFrameAllocator\0",
                )?,
                MFXVideoCORE_SyncOperation: get_sym(module, b"MFXVideoCORE_SyncOperation\0")?,
                MFXVideoENCODE_Query: get_sym(module, b"MFXVideoENCODE_Query\0")?,
                MFXVideoENCODE_QueryIOSurf: get_sym(module, b"MFXVideoENCODE_QueryIOSurf\0")?,
                MFXVideoENCODE_Init: get_sym(module, b"MFXVideoENCODE_Init\0")?,
                MFXVideoENCODE_Reset: get_sym(module, b"MFXVideoENCODE_Reset\0")?,
                MFXVideoENCODE_Close: get_sym(module, b"MFXVideoENCODE_Close\0")?,
                MFXVideoENCODE_GetVideoParam: get_sym(module, b"MFXVideoENCODE_GetVideoParam\0")?,
                MFXVideoENCODE_EncodeFrameAsync: get_sym(
                    module,
                    b"MFXVideoENCODE_EncodeFrameAsync\0",
                )?,
                MFXVideoDECODE_Query: get_sym(module, b"MFXVideoDECODE_Query\0")?,
                MFXVideoDECODE_DecodeHeader: get_sym(module, b"MFXVideoDECODE_DecodeHeader\0")?,
                MFXVideoDECODE_QueryIOSurf: get_sym(module, b"MFXVideoDECODE_QueryIOSurf\0")?,
                MFXVideoDECODE_Init: get_sym(module, b"MFXVideoDECODE_Init\0")?,
                MFXVideoDECODE_Reset: get_sym(module, b"MFXVideoDECODE_Reset\0")?,
                MFXVideoDECODE_Close: get_sym(module, b"MFXVideoDECODE_Close\0")?,
                MFXVideoDECODE_GetVideoParam: try_get_sym(
                    module,
                    b"MFXVideoDECODE_GetVideoParam\0",
                ),
                MFXVideoDECODE_DecodeFrameAsync: get_sym(
                    module,
                    b"MFXVideoDECODE_DecodeFrameAsync\0",
                )?,
            })
        })();

        if load_res.is_err() {
            let _ = FreeLibrary(module);
        }
        load_res
    }

    /// Creates a new hardware D3D11 `mfxSession` on `dxgi_adapter_idx`.
    pub unsafe fn create_d3d11_session(&self, dxgi_adapter_idx: u32) -> Result<mfxSession, String> {
        match self.kind {
            VplRuntimeKind::OneVpl2x => {
                let init_fn = self
                    .MFXInitialize
                    .ok_or_else(|| "MFXInitialize missing".to_string())?;
                // Try matching DXGI adapter index first (hybrid multi-GPU laptops/desktops), then 0.
                let candidates = if dxgi_adapter_idx == 0 {
                    vec![0u32]
                } else {
                    vec![dxgi_adapter_idx, 0u32]
                };
                let mut last_sts = MFX_ERR_NOT_FOUND;
                for vendor_impl_id in candidates {
                    for dev_copy in [MFX_GPUCOPY_ON, 0u16] {
                        let mut par = mfxInitializationParam::default();
                        par.AccelerationMode = MFX_ACCEL_MODE_VIA_D3D11;
                        par.DeviceCopy = dev_copy;
                        par.VendorImplID = vendor_impl_id;
                        let mut session: mfxSession = std::ptr::null_mut();
                        let sts = init_fn(par, &mut session);
                        if sts == MFX_ERR_NONE && !session.is_null() {
                            return Ok(session);
                        }
                        last_sts = sts;
                    }
                }
                Err(format!(
                    "{} MFXInitialize(D3D11) failed: sts={last_sts}",
                    self.dll_label
                ))
            }
            VplRuntimeKind::MediaSdk1x => {
                let hw_impl = match dxgi_adapter_idx {
                    0 => MFX_IMPL_HARDWARE,
                    1 => MFX_IMPL_HARDWARE2,
                    2 => MFX_IMPL_HARDWARE3,
                    3 => MFX_IMPL_HARDWARE4,
                    _ => MFX_IMPL_HARDWARE_ANY,
                };
                let impl_candidates = [
                    hw_impl | MFX_IMPL_VIA_D3D11,
                    MFX_IMPL_HARDWARE_ANY | MFX_IMPL_VIA_D3D11,
                ];
                if let Some(init_ex) = self.MFXInitEx {
                    let mut last_sts = MFX_ERR_UNSUPPORTED;
                    for imp in impl_candidates {
                        for gpu_copy in [MFX_GPUCOPY_ON, 0u16] {
                            let mut par = mfxInitParam::default();
                            par.Implementation = imp;
                            par.Version = mfxVersion { Major: 1, Minor: 19 };
                            par.GPUCopy = gpu_copy;
                            let mut session: mfxSession = std::ptr::null_mut();
                            let sts = init_ex(par, &mut session);
                            if sts >= MFX_ERR_NONE && !session.is_null() {
                                return Ok(session);
                            }
                            last_sts = sts;
                        }
                    }
                    return Err(format!(
                        "{} MFXInitEx(D3D11) failed: sts={last_sts}",
                        self.dll_label
                    ));
                }
                if let Some(init_legacy) = self.MFXInit {
                    let mut ver = mfxVersion { Major: 1, Minor: 0 };
                    let mut session: mfxSession = std::ptr::null_mut();
                    let sts = init_legacy(
                        MFX_IMPL_HARDWARE_ANY | MFX_IMPL_VIA_D3D11,
                        &mut ver,
                        &mut session,
                    );
                    if sts >= MFX_ERR_NONE && !session.is_null() {
                        return Ok(session);
                    }
                    return Err(format!("{} MFXInit failed: sts={sts}", self.dll_label));
                }
                Err("no MFXInit entrypoint".to_string())
            }
        }
    }
}

fn push_unique(out: &mut Vec<PathBuf>, p: PathBuf) {
    if !out.contains(&p) {
        out.push(p);
    }
}

fn discover_candidate_dlls(intel_device_id: Option<u32>) -> Vec<PathBuf> {
    let mut out = Vec::new();

    // 1. Optional user/test environment override
    if let Ok(custom) = std::env::var("AETHER_VPL_DLL") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            push_unique(&mut out, PathBuf::from(trimmed));
        }
    }

    // 2. Official Intel Windows PnP Display DriverStore lookup via cfgmgr32.dll + advapi32.dll
    for (reg_value, dll_name) in [
        ("DriverStorePathForVPL", "libmfx64-gen.dll"),
        ("DriverStorePathForMediaSDK", "libmfxhw64.dll"),
    ] {
        for dir in query_pnp_driver_store_dirs(intel_device_id, reg_value) {
            let candidate = dir.join(dll_name);
            if candidate.is_file() {
                push_unique(&mut out, candidate);
            }
        }
    }

    // 3. Filesystem scan of `%SystemRoot%\System32\DriverStore\FileRepository\iigd*` (sorted newest first)
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let repo_dir = sys_root
        .join("System32")
        .join("DriverStore")
        .join("FileRepository");
    if let Ok(entries) = std::fs::read_dir(&repo_dir) {
        let mut intel_dirs: Vec<(std::time::SystemTime, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let lower = name.to_string_lossy().to_ascii_lowercase();
                if lower.starts_with("iigd") || lower.starts_with("igdlh") {
                    let mtime = e
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::UNIX_EPOCH);
                    Some((mtime, e.path()))
                } else {
                    None
                }
            })
            .collect();
        intel_dirs.sort_by(|a, b| b.0.cmp(&a.0));

        for (_, dir) in &intel_dirs {
            let vpl_dll = dir.join("libmfx64-gen.dll");
            if vpl_dll.is_file() {
                push_unique(&mut out, vpl_dll);
            }
        }
        for (_, dir) in &intel_dirs {
            let msdk_dll = dir.join("libmfxhw64.dll");
            if msdk_dll.is_file() {
                push_unique(&mut out, msdk_dll);
            }
        }
    }

    // 4. System32 / PATH fallback
    let sys32 = sys_root.join("System32");
    for name in ["libmfx64-gen.dll", "libmfxhw64.dll"] {
        let p = sys32.join(name);
        if p.is_file() {
            push_unique(&mut out, p);
        }
        push_unique(&mut out, PathBuf::from(name));
    }

    out
}

/// Queries Windows PnP Configuration Manager (`cfgmgr32.dll`) for present Intel (`VEN_8086`)
/// display adapters (`GUID_DEVCLASS_DISPLAY`) and reads `value_name` (`DriverStorePathForVPL` or
/// `DriverStorePathForMediaSDK`) from their software registry keys — mirroring Intel's official
/// `mfx_driver_store_loader.cpp` without requiring extra crate features.
fn query_pnp_driver_store_dirs(target_device_id: Option<u32>, value_name: &str) -> Vec<PathBuf> {
    const CR_SUCCESS: u32 = 0;
    const CM_GETIDLIST_FILTER_CLASS: u32 = 0x0000_0200;
    const CM_GETIDLIST_FILTER_PRESENT: u32 = 0x0000_0100;
    const CM_LOCATE_DEVNODE_NORMAL: u32 = 0;
    const CM_REGISTRY_SOFTWARE: u32 = 0x0000_0001;
    const REG_DISPOSITION_OPEN_EXISTING: u32 = 0x0000_0001;
    const KEY_READ_ACCESS: u32 = 0x20019;
    const DISPLAY_CLASS_GUID: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";

    type FnGetIdListSizeW =
        unsafe extern "system" fn(pul_len: *mut u32, psz_filter: *const u16, ul_flags: u32) -> u32;
    type FnGetIdListW = unsafe extern "system" fn(
        psz_filter: *const u16,
        buffer: *mut u16,
        buffer_len: u32,
        ul_flags: u32,
    ) -> u32;
    type FnLocateDevNodeW = unsafe extern "system" fn(
        pdn_dev_inst: *mut u32,
        p_device_id: *const u16,
        ul_flags: u32,
    ) -> u32;
    type FnOpenDevNodeKey = unsafe extern "system" fn(
        dn_dev_node: u32,
        sam_desired: u32,
        ul_hardware_profile: u32,
        disposition: u32,
        phk_device: *mut isize,
        ul_flags: u32,
    ) -> u32;
    type FnRegQueryValueExW = unsafe extern "system" fn(
        hkey: isize,
        lp_value_name: *const u16,
        lp_reserved: *const u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    type FnRegCloseKey = unsafe extern "system" fn(hkey: isize) -> u32;

    let mut exact_matches = Vec::new();
    let mut other_intel = Vec::new();

    unsafe {
        let cfg_w = wide_z("cfgmgr32.dll");
        let adv_w = wide_z("advapi32.dll");
        let Ok(cfg_mod) = LoadLibraryW(PCWSTR(cfg_w.as_ptr())) else {
            return exact_matches;
        };
        let Ok(adv_mod) = LoadLibraryW(PCWSTR(adv_w.as_ptr())) else {
            let _ = FreeLibrary(cfg_mod);
            return exact_matches;
        };

        let syms = (
            try_get_sym::<FnGetIdListSizeW>(cfg_mod, b"CM_Get_Device_ID_List_SizeW\0"),
            try_get_sym::<FnGetIdListW>(cfg_mod, b"CM_Get_Device_ID_ListW\0"),
            try_get_sym::<FnLocateDevNodeW>(cfg_mod, b"CM_Locate_DevNodeW\0"),
            try_get_sym::<FnOpenDevNodeKey>(cfg_mod, b"CM_Open_DevNode_Key\0"),
            try_get_sym::<FnRegQueryValueExW>(adv_mod, b"RegQueryValueExW\0"),
            try_get_sym::<FnRegCloseKey>(adv_mod, b"RegCloseKey\0"),
        );

        if let (
            Some(get_size),
            Some(get_list),
            Some(locate_node),
            Some(open_key),
            Some(reg_query),
            Some(reg_close),
        ) = syms
        {
            let filter_w = wide_z(DISPLAY_CLASS_GUID);
            let flags = CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT;
            let mut list_len: u32 = 0;
            if get_size(&mut list_len, filter_w.as_ptr(), flags) == CR_SUCCESS && list_len > 1 {
                let mut buf = vec![0u16; list_len as usize];
                if get_list(filter_w.as_ptr(), buf.as_mut_ptr(), list_len, flags) == CR_SUCCESS {
                    let val_name_w = wide_z(value_name);
                    let mut start = 0usize;
                    while start < buf.len() && buf[start] != 0 {
                        let mut end = start;
                        while end < buf.len() && buf[end] != 0 {
                            end += 1;
                        }
                        let inst_slice = &buf[start..end];
                        let inst_str = String::from_utf16_lossy(inst_slice);
                        let upper = inst_str.to_ascii_uppercase();
                        if upper.contains("VEN_8086") {
                            let parsed_dev = upper.find("DEV_").and_then(|idx| {
                                let hex_part = &upper[idx + 4..];
                                let hex_digits: String = hex_part
                                    .chars()
                                    .take_while(|c| c.is_ascii_hexdigit())
                                    .collect();
                                u32::from_str_radix(&hex_digits, 16).ok()
                            });
                            let mut dev_inst: u32 = 0;
                            if locate_node(
                                &mut dev_inst,
                                buf[start..=end].as_ptr(),
                                CM_LOCATE_DEVNODE_NORMAL,
                            ) == CR_SUCCESS
                            {
                                let mut hkey: isize = 0;
                                if open_key(
                                    dev_inst,
                                    KEY_READ_ACCESS,
                                    0,
                                    REG_DISPOSITION_OPEN_EXISTING,
                                    &mut hkey,
                                    CM_REGISTRY_SOFTWARE,
                                ) == CR_SUCCESS
                                {
                                    let mut path_buf = vec![0u16; 1024];
                                    let mut byte_len = (path_buf.len() * 2) as u32;
                                    let qrc = reg_query(
                                        hkey,
                                        val_name_w.as_ptr(),
                                        std::ptr::null(),
                                        std::ptr::null_mut(),
                                        path_buf.as_mut_ptr() as *mut u8,
                                        &mut byte_len,
                                    );
                                    let _ = reg_close(hkey);
                                    if qrc == 0 && byte_len >= 4 {
                                        let u16_len = (byte_len as usize / 2).min(path_buf.len());
                                        let nul_pos = path_buf[..u16_len]
                                            .iter()
                                            .position(|&c| c == 0)
                                            .unwrap_or(u16_len);
                                        let dir_str =
                                            String::from_utf16_lossy(&path_buf[..nul_pos]);
                                        if !dir_str.trim().is_empty() {
                                            let p = PathBuf::from(dir_str.trim());
                                            if target_device_id.is_some()
                                                && parsed_dev == target_device_id
                                            {
                                                push_unique(&mut exact_matches, p);
                                            } else {
                                                push_unique(&mut other_intel, p);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        start = end + 1;
                    }
                }
            }
        }

        let _ = FreeLibrary(adv_mod);
        let _ = FreeLibrary(cfg_mod);
    }

    for p in other_intel {
        push_unique(&mut exact_matches, p);
    }
    exact_matches
}
