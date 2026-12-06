//! Minimal, zero-dependency C ABI FFI bindings for AMD Advanced Media Framework (`amfrt64.dll`).
//!
//! All vtable layouts, struct sizes, result codes, and property strings are verified against
//! official `GPUOpen-LibrariesAndSDKs/AMF` headers (`Factory.h`, `Context.h`, `Component.h`,
//! `Buffer.h`, `Surface.h`, `Plane.h`, `Variant.h`, `VideoEncoderHEVC.h`, `VideoEncoderVCE.h`,
//! `VideoDecoderUVD.h`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::c_void;
use windows::core::PCWSTR;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

/// Request AMF 1.4.30.0 — supported across Polaris (RX 480) through RDNA4 and Ryzen APUs.
pub const AMF_FULL_VERSION: u64 = (1u64 << 48) | (4u64 << 32) | (30u64 << 16);

pub type AMF_RESULT = i32;
// Runtime-verified against amfrt64.dll (AMF 1.4.30):
pub const AMF_OK: AMF_RESULT = 0;
pub const AMF_ALREADY_INITIALIZED: AMF_RESULT = 12;
pub const AMF_EOF: AMF_RESULT = 23;
pub const AMF_REPEAT: AMF_RESULT = 24;
pub const AMF_INPUT_FULL: AMF_RESULT = 25;
pub const AMF_RESOLUTION_CHANGED: AMF_RESULT = 26;
pub const AMF_NEED_MORE_INPUT: AMF_RESULT = 44;

pub type AMF_MEMORY_TYPE = i32;
pub const AMF_MEMORY_HOST: AMF_MEMORY_TYPE = 1;
pub const AMF_MEMORY_DX11: AMF_MEMORY_TYPE = 3;

pub type AMF_SURFACE_FORMAT = i32;
pub const AMF_SURFACE_NV12: AMF_SURFACE_FORMAT = 1;

pub type AMF_DX_VERSION = i32;
pub const AMF_DX11_0: AMF_DX_VERSION = 110;

pub type AMF_VARIANT_TYPE = i32;
pub const AMF_VARIANT_BOOL: AMF_VARIANT_TYPE = 1;
pub const AMF_VARIANT_INT64: AMF_VARIANT_TYPE = 2;
pub const AMF_VARIANT_SIZE: AMF_VARIANT_TYPE = 5;
pub const AMF_VARIANT_RATE: AMF_VARIANT_TYPE = 7;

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
    pub _pad: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AMFVariantStruct {
    pub r#type: AMF_VARIANT_TYPE,
    pub value: AMFVariantValue,
}

impl AMFVariantStruct {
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
    pub _pad_19_42: [*const c_void; 24],                                          // 19..=42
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
    pub QueryInterface: *const c_void,                                            // 2
    pub SetProperty: unsafe extern "system" fn(*mut AMFComponent, *const u16, AMFVariantStruct) -> AMF_RESULT, // 3
    pub GetProperty: unsafe extern "system" fn(*mut AMFComponent, *const u16, *mut AMFVariantStruct) -> AMF_RESULT, // 4
    pub _pad_5_16: [*const c_void; 12],                                           // 5..=16 (5..12 PropertyStorage + 13..16 PropertyStorageEx on _WIN32)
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
    pub QueryInterface: *const c_void,                                            // 2
    pub SetProperty: unsafe extern "system" fn(*mut AMFData, *const u16, AMFVariantStruct) -> AMF_RESULT, // 3
    pub _pad_4_14: [*const c_void; 11],                                           // 4..=14
    pub Convert: unsafe extern "system" fn(*mut AMFData, AMF_MEMORY_TYPE) -> AMF_RESULT, // 15
    pub _pad_16_22: [*const c_void; 7],                                           // 16..=22
}

#[repr(C)]
pub struct AMFBuffer {
    pub pVtbl: *const AMFBufferVtbl,
}

#[repr(C)]
pub struct AMFBufferVtbl {
    pub Acquire: unsafe extern "system" fn(*mut AMFBuffer) -> i64,                // 0
    pub Release: unsafe extern "system" fn(*mut AMFBuffer) -> i64,                // 1
    pub _pad_2_14: [*const c_void; 13],                                           // 2..=14
    pub Convert: unsafe extern "system" fn(*mut AMFBuffer, AMF_MEMORY_TYPE) -> AMF_RESULT, // 15
    pub _pad_16_22: [*const c_void; 7],                                           // 16..=22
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
    pub QueryInterface: *const c_void,                                            // 2
    pub SetProperty: unsafe extern "system" fn(*mut AMFSurface, *const u16, AMFVariantStruct) -> AMF_RESULT, // 3
    pub _pad_4_14: [*const c_void; 11],                                           // 4..=14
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
    pub QueryInterface: *const c_void,                                            // 2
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
