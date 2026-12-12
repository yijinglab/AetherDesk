//! Minimal, zero-dependency C ABI FFI bindings for AMD Advanced Media Framework (`amfrt64.dll`).
//!
//! All vtable layouts, interface GUIDs, struct sizes, result codes, and property strings are
//! verified against official `GPUOpen-LibrariesAndSDKs/AMF` headers (`Interface.h`, `Result.h`,
//! `Factory.h`, `Context.h`, `Component.h`, `Data.h`, `Buffer.h`, `Surface.h`, `Plane.h`,
//! `Variant.h`, `VideoEncoderHEVC.h`, `VideoEncoderVCE.h`, `VideoDecoderUVD.h`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::c_void;
use windows::core::PCWSTR;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

/// Request AMF 1.4.30.0 — supported across Polaris (RX 480) through RDNA4 and Ryzen APUs.
pub const AMF_FULL_VERSION: u64 = (1u64 << 48) | (4u64 << 32) | (30u64 << 16);

pub type AMF_RESULT = i32;
// Verified against official `amf/public/include/core/Result.h`:
pub const AMF_OK: AMF_RESULT = 0;
pub const AMF_ALREADY_INITIALIZED: AMF_RESULT = 12;
pub const AMF_DIRECTX_FAILED: AMF_RESULT = 18;
pub const AMF_EOF: AMF_RESULT = 23;
pub const AMF_REPEAT: AMF_RESULT = 24;
pub const AMF_INPUT_FULL: AMF_RESULT = 25;
pub const AMF_RESOLUTION_CHANGED: AMF_RESULT = 26;
pub const AMF_RESOLUTION_UPDATED: AMF_RESULT = 27;
pub const AMF_DECODER_NO_FREE_SURFACES: AMF_RESULT = 35;
pub const AMF_NEED_MORE_INPUT: AMF_RESULT = 44;

pub type AMF_MEMORY_TYPE = i32;
pub const AMF_MEMORY_UNKNOWN: AMF_MEMORY_TYPE = 0;
pub const AMF_MEMORY_HOST: AMF_MEMORY_TYPE = 1;
pub const AMF_MEMORY_DX11: AMF_MEMORY_TYPE = 3;

pub type AMF_SURFACE_FORMAT = i32;
pub const AMF_SURFACE_UNKNOWN: AMF_SURFACE_FORMAT = 0;
pub const AMF_SURFACE_NV12: AMF_SURFACE_FORMAT = 1;

pub type AMF_DX_VERSION = i32;
pub const AMF_DX11_0: AMF_DX_VERSION = 110;

pub type AMF_VARIANT_TYPE = i32;
pub const AMF_VARIANT_BOOL: AMF_VARIANT_TYPE = 1;
pub const AMF_VARIANT_INT64: AMF_VARIANT_TYPE = 2;
pub const AMF_VARIANT_SIZE: AMF_VARIANT_TYPE = 5;
pub const AMF_VARIANT_RATE: AMF_VARIANT_TYPE = 7;
pub const AMF_VARIANT_INTERFACE: AMF_VARIANT_TYPE = 12;

/// Official `amf::AMFGuid` (`Interface.h`), binary-compatible with Win32 `GUID`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AMFGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// Official `IID_AMFBuffer` from `amf/public/include/core/Buffer.h`:
/// `(0xb04b7248, 0xb6f0, 0x4321, 0xb6, 0x91, 0xba, 0xa4, 0x74, 0x0f, 0x9f, 0xcb)`.
pub const IID_AMF_BUFFER: AMFGuid = AMFGuid {
    data1: 0xb04b_7248,
    data2: 0xb6f0,
    data3: 0x4321,
    data4: [0xb6, 0x91, 0xba, 0xa4, 0x74, 0x0f, 0x9f, 0xcb],
};

/// Official `IID_AMFSurface` from `amf/public/include/core/Surface.h`:
/// `(0x3075dbe3, 0x8718, 0x4cfa, 0x86, 0xfb, 0x21, 0x14, 0xc0, 0xa5, 0xa4, 0x51)`.
pub const IID_AMF_SURFACE: AMFGuid = AMFGuid {
    data1: 0x3075_dbe3,
    data2: 0x8718,
    data3: 0x4cfa,
    data4: [0x86, 0xfb, 0x21, 0x14, 0xc0, 0xa5, 0xa4, 0x51],
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AMFSize {
    pub width: i32,
    pub height: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AMFRate {
    pub num: u32,
    pub den: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union AMFVariantValue {
    pub bool_val: u8,
    pub int64_val: i64,
    pub size_val: AMFSize,
    pub rate_val: AMFRate,
    pub ptr_val: *mut c_void,
    pub _pad: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AMFVariantStruct {
    pub r#type: AMF_VARIANT_TYPE,
    pub value: AMFVariantValue,
}

impl AMFVariantStruct {
    pub fn zeroed() -> Self {
        Self {
            r#type: 0,
            value: AMFVariantValue { _pad: [0; 16] },
        }
    }

    pub fn from_bool(v: bool) -> Self {
        let mut s = Self {
            r#type: AMF_VARIANT_BOOL,
            value: AMFVariantValue { _pad: [0; 16] },
        };
        s.value.bool_val = u8::from(v);
        s
    }

    pub fn from_i64(v: i64) -> Self {
        let mut s = Self {
            r#type: AMF_VARIANT_INT64,
            value: AMFVariantValue { _pad: [0; 16] },
        };
        s.value.int64_val = v;
        s
    }

    pub fn from_size(width: i32, height: i32) -> Self {
        let mut s = Self {
            r#type: AMF_VARIANT_SIZE,
            value: AMFVariantValue { _pad: [0; 16] },
        };
        s.value.size_val = AMFSize { width, height };
        s
    }

    pub fn from_rate(num: u32, den: u32) -> Self {
        let mut s = Self {
            r#type: AMF_VARIANT_RATE,
            value: AMFVariantValue { _pad: [0; 16] },
        };
        s.value.rate_val = AMFRate { num, den };
        s
    }

    pub fn from_interface(ptr: *mut c_void) -> Self {
        let mut s = Self {
            r#type: AMF_VARIANT_INTERFACE,
            value: AMFVariantValue { _pad: [0; 16] },
        };
        s.value.ptr_val = ptr;
        s
    }
}

pub fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// --- Opaque COM-style AMF C object wrappers ---

#[repr(C)]
pub struct AMFFactory {
    pub pVtbl: *const AMFFactoryVtbl,
}

#[repr(C)]
pub struct AMFFactoryVtbl {
    pub CreateContext: unsafe extern "system" fn(*mut AMFFactory, *mut *mut AMFContext) -> AMF_RESULT,
    pub CreateComponent: unsafe extern "system" fn(
        *mut AMFFactory,
        *mut AMFContext,
        *const u16,
        *mut *mut AMFComponent,
    ) -> AMF_RESULT,
    pub _rest: [*const c_void; 5],
}

#[repr(C)]
pub struct AMFContext {
    pub pVtbl: *const AMFContextVtbl,
}

/// Exact 55-slot `AMFContextVtbl` from `amf/public/include/core/Context.h`.
#[repr(C)]
pub struct AMFContextVtbl {
    pub Acquire: unsafe extern "system" fn(*mut AMFContext) -> i64,               // 0
    pub Release: unsafe extern "system" fn(*mut AMFContext) -> i64,               // 1
    pub _pad_2_12: [*const c_void; 11],                                           // 2..=12
    pub Terminate: unsafe extern "system" fn(*mut AMFContext) -> AMF_RESULT,      // 13
    pub _pad_14_17: [*const c_void; 4],                                           // 14..=17
    pub InitDX11: unsafe extern "system" fn(*mut AMFContext, *mut c_void, AMF_DX_VERSION) -> AMF_RESULT, // 18
    pub GetDX11Device: unsafe extern "system" fn(*mut AMFContext, AMF_DX_VERSION) -> *mut c_void, // 19
    pub LockDX11: unsafe extern "system" fn(*mut AMFContext) -> AMF_RESULT,       // 20
    pub UnlockDX11: unsafe extern "system" fn(*mut AMFContext) -> AMF_RESULT,     // 21
    pub _pad_22_42: [*const c_void; 21],                                          // 22..=42
    pub AllocBuffer: unsafe extern "system" fn(*mut AMFContext, AMF_MEMORY_TYPE, usize, *mut *mut AMFBuffer) -> AMF_RESULT, // 43
    pub _pad_44_48: [*const c_void; 5],                                           // 44..=48
    pub CreateSurfaceFromDX11Native: unsafe extern "system" fn(
        *mut AMFContext,
        *mut c_void,
        *mut *mut AMFSurface,
        *mut c_void,
    ) -> AMF_RESULT,                                                              // 49
    pub _pad_50_54: [*const c_void; 5],                                           // 50..=54
}

#[repr(C)]
pub struct AMFComponent {
    pub pVtbl: *const AMFComponentVtbl,
}

/// Exact 28-slot Windows `AMFComponentVtbl` from `amf/public/include/components/Component.h`.
#[repr(C)]
pub struct AMFComponentVtbl {
    pub Acquire: unsafe extern "system" fn(*mut AMFComponent) -> i64,             // 0
    pub Release: unsafe extern "system" fn(*mut AMFComponent) -> i64,             // 1
    pub QueryInterface: unsafe extern "system" fn(*mut AMFComponent, *const AMFGuid, *mut *mut c_void) -> AMF_RESULT, // 2
    pub SetProperty: unsafe extern "system" fn(*mut AMFComponent, *const u16, AMFVariantStruct) -> AMF_RESULT, // 3
    pub GetProperty: unsafe extern "system" fn(*mut AMFComponent, *const u16, *mut AMFVariantStruct) -> AMF_RESULT, // 4
    pub _pad_5_16: [*const c_void; 12],                                           // 5..=16
    pub Init: unsafe extern "system" fn(*mut AMFComponent, AMF_SURFACE_FORMAT, i32, i32) -> AMF_RESULT, // 17
    pub ReInit: unsafe extern "system" fn(*mut AMFComponent, i32, i32) -> AMF_RESULT, // 18
    pub Terminate: unsafe extern "system" fn(*mut AMFComponent) -> AMF_RESULT,    // 19
    pub Drain: unsafe extern "system" fn(*mut AMFComponent) -> AMF_RESULT,        // 20
    pub Flush: unsafe extern "system" fn(*mut AMFComponent) -> AMF_RESULT,        // 21
    pub SubmitInput: unsafe extern "system" fn(*mut AMFComponent, *mut AMFData) -> AMF_RESULT, // 22
    pub QueryOutput: unsafe extern "system" fn(*mut AMFComponent, *mut *mut AMFData) -> AMF_RESULT, // 23
    pub _pad_24_27: [*const c_void; 4],                                           // 24..=27
}

#[repr(C)]
pub struct AMFData {
    pub pVtbl: *const AMFDataVtbl,
}

#[repr(C)]
pub struct AMFDataVtbl {
    pub Acquire: unsafe extern "system" fn(*mut AMFData) -> i64,                  // 0
    pub Release: unsafe extern "system" fn(*mut AMFData) -> i64,                  // 1
    pub QueryInterface: unsafe extern "system" fn(*mut AMFData, *const AMFGuid, *mut *mut c_void) -> AMF_RESULT, // 2
    pub SetProperty: unsafe extern "system" fn(*mut AMFData, *const u16, AMFVariantStruct) -> AMF_RESULT, // 3
    pub GetProperty: unsafe extern "system" fn(*mut AMFData, *const u16, *mut AMFVariantStruct) -> AMF_RESULT, // 4
    pub _pad_5_12: [*const c_void; 8],                                            // 5..=12
    pub GetMemoryType: unsafe extern "system" fn(*mut AMFData) -> AMF_MEMORY_TYPE, // 13
    pub Duplicate: *const c_void,                                                 // 14
    pub Convert: unsafe extern "system" fn(*mut AMFData, AMF_MEMORY_TYPE) -> AMF_RESULT, // 15
    pub _pad_16_18: [*const c_void; 3],                                           // 16..=18
    pub SetPts: unsafe extern "system" fn(*mut AMFData, i64),                     // 19
    pub GetPts: unsafe extern "system" fn(*mut AMFData) -> i64,                   // 20
    pub SetDuration: unsafe extern "system" fn(*mut AMFData, i64),                // 21
    pub GetDuration: unsafe extern "system" fn(*mut AMFData) -> i64,              // 22
}

#[repr(C)]
pub struct AMFBuffer {
    pub pVtbl: *const AMFBufferVtbl,
}

#[repr(C)]
pub struct AMFBufferVtbl {
    pub Acquire: unsafe extern "system" fn(*mut AMFBuffer) -> i64,                // 0
    pub Release: unsafe extern "system" fn(*mut AMFBuffer) -> i64,                // 1
    pub QueryInterface: unsafe extern "system" fn(*mut AMFBuffer, *const AMFGuid, *mut *mut c_void) -> AMF_RESULT, // 2
    pub SetProperty: unsafe extern "system" fn(*mut AMFBuffer, *const u16, AMFVariantStruct) -> AMF_RESULT, // 3
    pub GetProperty: unsafe extern "system" fn(*mut AMFBuffer, *const u16, *mut AMFVariantStruct) -> AMF_RESULT, // 4
    pub _pad_5_12: [*const c_void; 8],                                            // 5..=12
    pub GetMemoryType: unsafe extern "system" fn(*mut AMFBuffer) -> AMF_MEMORY_TYPE, // 13
    pub Duplicate: *const c_void,                                                 // 14
    pub Convert: unsafe extern "system" fn(*mut AMFBuffer, AMF_MEMORY_TYPE) -> AMF_RESULT, // 15
    pub _pad_16_18: [*const c_void; 3],                                           // 16..=18
    pub SetPts: unsafe extern "system" fn(*mut AMFBuffer, i64),                   // 19
    pub _pad_20_22: [*const c_void; 3],                                           // 20..=22
    pub SetSize: unsafe extern "system" fn(*mut AMFBuffer, usize) -> AMF_RESULT,  // 23
    pub GetSize: unsafe extern "system" fn(*mut AMFBuffer) -> usize,              // 24
    pub GetNative: unsafe extern "system" fn(*mut AMFBuffer) -> *mut c_void,      // 25
    pub _pad_26_27: [*const c_void; 2],                                           // 26..=27
}

#[repr(C)]
pub struct AMFSurface {
    pub pVtbl: *const AMFSurfaceVtbl,
}

#[repr(C)]
pub struct AMFSurfaceVtbl {
    pub Acquire: unsafe extern "system" fn(*mut AMFSurface) -> i64,               // 0
    pub Release: unsafe extern "system" fn(*mut AMFSurface) -> i64,               // 1
    pub QueryInterface: unsafe extern "system" fn(*mut AMFSurface, *const AMFGuid, *mut *mut c_void) -> AMF_RESULT, // 2
    pub SetProperty: unsafe extern "system" fn(*mut AMFSurface, *const u16, AMFVariantStruct) -> AMF_RESULT, // 3
    pub GetProperty: unsafe extern "system" fn(*mut AMFSurface, *const u16, *mut AMFVariantStruct) -> AMF_RESULT, // 4
    pub _pad_5_12: [*const c_void; 8],                                            // 5..=12
    pub GetMemoryType: unsafe extern "system" fn(*mut AMFSurface) -> AMF_MEMORY_TYPE, // 13
    pub Duplicate: unsafe extern "system" fn(
        *mut AMFSurface,
        AMF_MEMORY_TYPE,
        *mut *mut AMFData,
    ) -> AMF_RESULT, // 14
    pub Convert: unsafe extern "system" fn(*mut AMFSurface, AMF_MEMORY_TYPE) -> AMF_RESULT, // 15
    pub _pad_16_22: [*const c_void; 7],                                           // 16..=22
    pub GetFormat: unsafe extern "system" fn(*mut AMFSurface) -> AMF_SURFACE_FORMAT, // 23
    pub GetPlanesCount: unsafe extern "system" fn(*mut AMFSurface) -> usize,      // 24
    pub GetPlaneAt: unsafe extern "system" fn(*mut AMFSurface, usize) -> *mut AMFPlane, // 25
    pub _pad_26_32: [*const c_void; 7],                                           // 26..=32
}

#[repr(C)]
pub struct AMFPlane {
    pub pVtbl: *const AMFPlaneVtbl,
}

#[repr(C)]
pub struct AMFPlaneVtbl {
    pub Acquire: unsafe extern "system" fn(*mut AMFPlane) -> i64,                 // 0
    pub Release: unsafe extern "system" fn(*mut AMFPlane) -> i64,                 // 1
    pub QueryInterface: unsafe extern "system" fn(*mut AMFPlane, *const AMFGuid, *mut *mut c_void) -> AMF_RESULT, // 2
    pub GetType: unsafe extern "system" fn(*mut AMFPlane) -> i32,                 // 3
    pub GetNative: unsafe extern "system" fn(*mut AMFPlane) -> *mut c_void,       // 4
    pub GetPixelSizeInBytes: unsafe extern "system" fn(*mut AMFPlane) -> i32,     // 5
    pub GetOffsetX: unsafe extern "system" fn(*mut AMFPlane) -> i32,              // 6
    pub GetOffsetY: unsafe extern "system" fn(*mut AMFPlane) -> i32,              // 7
    pub GetWidth: unsafe extern "system" fn(*mut AMFPlane) -> i32,                // 8
    pub GetHeight: unsafe extern "system" fn(*mut AMFPlane) -> i32,               // 9
    pub GetHPitch: unsafe extern "system" fn(*mut AMFPlane) -> i32,               // 10
    pub GetVPitch: unsafe extern "system" fn(*mut AMFPlane) -> i32,               // 11
    pub IsTiled: unsafe extern "system" fn(*mut AMFPlane) -> u8,                  // 12
}

/// Safely queries `AMFData*` for `IID_AMFBuffer` via `QueryInterface` and releases `data`.
/// Never performs an unchecked `data as *mut AMFBuffer` cast across C++ multiple-inheritance bases.
pub unsafe fn query_amf_buffer_and_release(data: *mut AMFData) -> Option<*mut AMFBuffer> {
    if data.is_null() {
        return None;
    }
    let mut raw: *mut c_void = std::ptr::null_mut();
    let rc = ((*(*data).pVtbl).QueryInterface)(data, &IID_AMF_BUFFER, &mut raw);
    let _ = ((*(*data).pVtbl).Release)(data);
    if rc == AMF_OK && !raw.is_null() {
        Some(raw as *mut AMFBuffer)
    } else {
        None
    }
}

/// Safely queries `AMFData*` for `IID_AMFSurface` via `QueryInterface` and releases `data`.
/// Prevents `0xC0000005` vtable crashes when `AMFData*` points to a non-primary C++ subobject.
pub unsafe fn query_amf_surface_and_release(data: *mut AMFData) -> Option<*mut AMFSurface> {
    if data.is_null() {
        return None;
    }
    let mut raw: *mut c_void = std::ptr::null_mut();
    let rc = ((*(*data).pVtbl).QueryInterface)(data, &IID_AMF_SURFACE, &mut raw);
    let _ = ((*(*data).pVtbl).Release)(data);
    if rc == AMF_OK && !raw.is_null() {
        Some(raw as *mut AMFSurface)
    } else {
        None
    }
}

pub type AmfInitFn = unsafe extern "C" fn(u64, *mut *mut AMFFactory) -> AMF_RESULT;

pub struct AmfRuntime {
    _module: HMODULE,
    pub factory: *mut AMFFactory,
}

unsafe impl Send for AmfRuntime {}
unsafe impl Sync for AmfRuntime {}

impl AmfRuntime {
    /// Dynamically loads `amfrt64.dll` from the AMD driver and initializes the AMF factory.
    pub fn load() -> Result<Self, String> {
        let dll = wide_z("amfrt64.dll");
        let module = unsafe { LoadLibraryW(PCWSTR(dll.as_ptr())) }
            .map_err(|e| format!("LoadLibraryW(amfrt64.dll) failed: {e}"))?;
        let proc = unsafe { GetProcAddress(module, windows::core::s!("AMFInit")) }
            .ok_or_else(|| "GetProcAddress(AMFInit) failed".to_string())?;
        let amf_init: AmfInitFn = unsafe { std::mem::transmute(proc) };
        let mut factory: *mut AMFFactory = std::ptr::null_mut();
        let rc = unsafe { amf_init(AMF_FULL_VERSION, &mut factory) };
        if rc != AMF_OK || factory.is_null() {
            return Err(format!("AMFInit failed with AMF_RESULT={rc}"));
        }
        Ok(Self {
            _module: module,
            factory,
        })
    }
}

#[cfg(test)]
mod vtbl_layout_tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn test_amf_context_vtbl_slot_offsets() {
        let ptr_sz = size_of::<*const c_void>();
        assert_eq!(size_of::<AMFContextVtbl>(), 55 * ptr_sz);
        assert_eq!(offset_of!(AMFContextVtbl, Terminate), 13 * ptr_sz);
        assert_eq!(offset_of!(AMFContextVtbl, InitDX11), 18 * ptr_sz);
        assert_eq!(offset_of!(AMFContextVtbl, GetDX11Device), 19 * ptr_sz);
        assert_eq!(offset_of!(AMFContextVtbl, LockDX11), 20 * ptr_sz);
        assert_eq!(offset_of!(AMFContextVtbl, UnlockDX11), 21 * ptr_sz);
        assert_eq!(offset_of!(AMFContextVtbl, AllocBuffer), 43 * ptr_sz);
        assert_eq!(offset_of!(AMFContextVtbl, CreateSurfaceFromDX11Native), 49 * ptr_sz);
    }
}
