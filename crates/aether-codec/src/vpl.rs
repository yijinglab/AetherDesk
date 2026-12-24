//! Pure-Rust Intel® oneVPL / Media SDK (`libmfx64-gen.dll` / `libmfxhw64.dll`) zero-CPU-copy
//! D3D11 hardware H.265 (HEVC) & H.264 encoder and hardware H.265 & H.264 decoder.
//!
//! Eliminates the 50–80 ms/frame `D3D11_USAGE_STAGING -> CPU Vec<u8> -> IMFMediaBuffer` round-trip
//! on Intel iGPUs (such as Alder Lake-N Intel N100 at 2880x1920) and unlocks out-of-the-box
//! hardware HEVC encoding and decoding without Microsoft Store "HEVC Video Extensions".

use crate::vpl_ffi::*;
use crate::{copy_strided_plane_into, ChromaMode, ChromaSiting, DecodedYuvPlanes, VideoCodec};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::core::Interface;
use windows::Win32::Foundation::{BOOL, LUID};
use windows::Win32::Graphics::{
    Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0},
    Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Resource,
        ID3D11Texture2D, D3D11_BIND_DECODER, D3D11_BIND_RENDER_TARGET,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_FLAG,
        D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION, D3D11_SUBRESOURCE_DATA,
        D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT,
    },
    Dxgi::{
        Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC},
        CreateDXGIFactory1, IDXGIAdapter, IDXGIAdapter1, IDXGIDevice, IDXGIFactory1,
    },
};

const INTEL_VENDOR_ID: u32 = 0x8086;
const EXTERNAL_DIRECT_MID: usize = 0x7FFF_0000;
const INPUT_RING_LEN: usize = 4;

#[inline]
fn align16(v: u32) -> u16 {
    (((v + 15) & !15).clamp(16, 16384)) as u16
}

#[inline]
fn align32(v: u32) -> u16 {
    (((v + 31) & !31).clamp(32, 16384)) as u16
}

struct D3d11MtGuard<'a>(Option<&'a ID3D11Multithread>);

impl<'a> D3d11MtGuard<'a> {
    fn acquire(mt: Option<&'a ID3D11Multithread>) -> Self {
        if let Some(m) = mt {
            unsafe {
                m.Enter();
            }
        }
        Self(mt)
    }
}

impl Drop for D3d11MtGuard<'_> {
    fn drop(&mut self) {
        if let Some(m) = self.0 {
            unsafe {
                m.Leave();
            }
        }
    }
}

struct IntelAdapterMatch {
    device_id: u32,
    dxgi_index: u32,
    adapter: IDXGIAdapter1,
    description: String,
}

fn find_intel_adapter_for_luid(target_luid: Option<LUID>) -> Result<IntelAdapterMatch, String> {
    unsafe {
        let factory: IDXGIFactory1 =
            CreateDXGIFactory1().map_err(|e| format!("CreateDXGIFactory1 failed: {e}"))?;
        let mut idx = 0u32;
        let mut fallback_intel: Option<IntelAdapterMatch> = None;
        while let Ok(adapter) = factory.EnumAdapters1(idx) {
            if let Ok(desc) = adapter.GetDesc1() {
                if desc.VendorId == INTEL_VENDOR_ID {
                    let nul = desc
                        .Description
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(desc.Description.len());
                    let name = String::from_utf16_lossy(&desc.Description[..nul])
                        .trim()
                        .to_string();
                    let info = IntelAdapterMatch {
                        device_id: desc.DeviceId,
                        dxgi_index: idx,
                        adapter: adapter.clone(),
                        description: name,
                    };
                    if let Some(want) = target_luid {
                        if desc.AdapterLuid.LowPart == want.LowPart
                            && desc.AdapterLuid.HighPart == want.HighPart
                        {
                            return Ok(info);
                        }
                    } else {
                        return Ok(info);
                    }
                    if fallback_intel.is_none() {
                        fallback_intel = Some(info);
                    }
                }
            }
            idx += 1;
        }
        if target_luid.is_none() {
            if let Some(found) = fallback_intel {
                return Ok(found);
            }
        }
        Err("no matching Intel (0x8086) DXGI adapter found".to_string())
    }
}

fn inspect_intel_d3d11_device(device: &ID3D11Device) -> Result<(u32, u32, String), String> {
    unsafe {
        let dxgi: IDXGIDevice = device
            .cast()
            .map_err(|e| format!("ID3D11Device->IDXGIDevice failed: {e}"))?;
        let adapter = dxgi
            .GetAdapter()
            .map_err(|e| format!("IDXGIDevice::GetAdapter failed: {e}"))?;
        let desc = adapter
            .GetDesc()
            .map_err(|e| format!("IDXGIAdapter::GetDesc failed: {e}"))?;
        if desc.VendorId != INTEL_VENDOR_ID {
            return Err(format!(
                "D3D11 adapter vendor 0x{:04x} is not Intel",
                desc.VendorId
            ));
        }
        let nul = desc
            .Description
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(desc.Description.len());
        let gpu_name = String::from_utf16_lossy(&desc.Description[..nul])
            .trim()
            .to_string();
        let dxgi_index = find_intel_adapter_for_luid(Some(desc.AdapterLuid))
            .map(|m| m.dxgi_index)
            .unwrap_or(0);
        Ok((desc.DeviceId, dxgi_index, gpu_name))
    }
}

/// Returns DXGI's user-mode driver version for the D3D11 interface on `device`.
///
/// `IDXGIAdapter::CheckInterfaceSupport(ID3D11Device)` returns the WDDM UMD version as a
/// `LARGE_INTEGER`. This is not the display-driver version string shown in Device Manager, but it
/// changes when the graphics driver is updated, which is exactly what the 4:4:4 probe cache key
/// needs. Returns `0` when the query is unavailable.
fn intel_driver_version_for_device(device: &ID3D11Device) -> u64 {
    unsafe {
        let Ok(dxgi) = device.cast::<IDXGIDevice>() else {
            return 0;
        };
        let Ok(adapter) = dxgi.GetAdapter() else {
            return 0;
        };
        adapter
            .CheckInterfaceSupport(&ID3D11Device::IID)
            .unwrap_or(0) as u64
    }
}

/// Heap-pinned D3D11 `mfxFrameAllocator` state bound to the capture `ID3D11Device`.
struct D3d11FrameAllocatorState {
    device: ID3D11Device,
    next_mid: usize,
    textures: HashMap<usize, ID3D11Texture2D>,
    batches: HashMap<usize, Box<[mfxMemId]>>,
    next_batch_key: usize,
}

impl D3d11FrameAllocatorState {
    fn new(device: ID3D11Device) -> Box<Self> {
        Box::new(Self {
            device,
            next_mid: 1,
            textures: HashMap::new(),
            batches: HashMap::new(),
            next_batch_key: 1,
        })
    }

    fn register_texture(&mut self, tex: ID3D11Texture2D) -> mfxMemId {
        let mid = self.next_mid;
        self.next_mid = self.next_mid.saturating_add(1);
        self.textures.insert(mid, tex);
        mid as mfxMemId
    }

    fn set_external_direct(&mut self, tex: ID3D11Texture2D) -> mfxMemId {
        self.textures.insert(EXTERNAL_DIRECT_MID, tex);
        EXTERNAL_DIRECT_MID as mfxMemId
    }

    fn clear_external_direct(&mut self) {
        self.textures.remove(&EXTERNAL_DIRECT_MID);
    }

    fn build_ffi_allocator(state: &mut Self) -> mfxFrameAllocator {
        let mut alloc = mfxFrameAllocator::default();
        alloc.pthis = (state as *mut Self) as mfxHDL;
        alloc.Alloc = Some(ffi_d3d11_alloc);
        alloc.Lock = Some(ffi_d3d11_lock);
        alloc.Unlock = Some(ffi_d3d11_unlock);
        alloc.GetHDL = Some(ffi_d3d11_get_hdl);
        alloc.Free = Some(ffi_d3d11_free);
        alloc
    }
}

unsafe extern "C" fn ffi_d3d11_alloc(
    pthis: mfxHDL,
    request: *mut mfxFrameAllocRequest,
    response: *mut mfxFrameAllocResponse,
) -> mfxStatus {
    if pthis.is_null() || request.is_null() || response.is_null() {
        return MFX_ERR_NULL_PTR;
    }
    let state = &mut *(pthis as *mut D3d11FrameAllocatorState);
    let req = &*request;
    if (req.Type & MFX_MEMTYPE_SYSTEM_MEMORY) != 0 {
        return MFX_ERR_UNSUPPORTED;
    }
    let format = match req.Info.FourCC {
        MFX_FOURCC_NV12 => DXGI_FORMAT_NV12,
        // HEVC RExt 4:4:4 encode probes pass BGRA surfaces with `MFX_FOURCC_RGB4`.
        MFX_FOURCC_RGB4 => DXGI_FORMAT_B8G8R8A8_UNORM,
        _ => return MFX_ERR_UNSUPPORTED,
    };

    let count = req.NumFrameSuggested.max(req.NumFrameMin).max(1) as usize;
    let bind_flags = if (req.Type & MFX_MEMTYPE_VIDEO_MEMORY_PROCESSOR_TARGET) != 0 {
        D3D11_BIND_RENDER_TARGET.0 as u32
    } else {
        D3D11_BIND_DECODER.0 as u32
    };

    let desc = D3D11_TEXTURE2D_DESC {
        Width: u32::from(req.Info.Width.max(16)),
        Height: u32::from(req.Info.Height.max(16)),
        MipLevels: 1,
        ArraySize: 1,
        Format: format,
        SampleDesc: DXGI_SAMPLE_DESC {
            Count: 1,
            Quality: 0,
        },
        Usage: D3D11_USAGE_DEFAULT,
        BindFlags: bind_flags,
        CPUAccessFlags: 0,
        MiscFlags: 0,
    };

    let mut mids = Vec::with_capacity(count);
    for _ in 0..count {
        let mut tex: Option<ID3D11Texture2D> = None;
        if state
            .device
            .CreateTexture2D(&desc, None, Some(&mut tex))
            .is_err()
        {
            for allocated in mids {
                state.textures.remove(&(allocated as usize));
            }
            return MFX_ERR_MEMORY_ALLOC;
        }
        let Some(t) = tex else {
            return MFX_ERR_MEMORY_ALLOC;
        };
        mids.push(state.register_texture(t));
    }

    let mut boxed = mids.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    let len = boxed.len() as u16;
    let batch_id = state.next_batch_key;
    state.next_batch_key = state.next_batch_key.saturating_add(1);
    state.batches.insert(ptr as usize, boxed);

    let resp = &mut *response;
    resp.AllocId = if req.AllocId != 0 {
        req.AllocId
    } else {
        batch_id as u32
    };
    resp.mids = ptr;
    resp.NumFrameActual = len;
    MFX_ERR_NONE
}

unsafe extern "C" fn ffi_d3d11_lock(
    _pthis: mfxHDL,
    _mid: mfxMemId,
    _ptr: *mut mfxFrameData,
) -> mfxStatus {
    MFX_ERR_UNSUPPORTED
}

unsafe extern "C" fn ffi_d3d11_unlock(
    _pthis: mfxHDL,
    _mid: mfxMemId,
    _ptr: *mut mfxFrameData,
) -> mfxStatus {
    MFX_ERR_UNSUPPORTED
}

unsafe extern "C" fn ffi_d3d11_get_hdl(
    pthis: mfxHDL,
    mid: mfxMemId,
    handle: *mut mfxHDL,
) -> mfxStatus {
    if pthis.is_null() || handle.is_null() {
        return MFX_ERR_NULL_PTR;
    }
    let state = &*(pthis as *mut D3d11FrameAllocatorState);
    let Some(tex) = state.textures.get(&(mid as usize)) else {
        return MFX_ERR_INVALID_HANDLE;
    };
    // Intel MediaSDK / oneVPL D3D11 convention: `handle` points to an `mfxHDLPair` struct where
    // `first` = `ID3D11Texture2D*` and `second` = subresource index (`0` for `ArraySize == 1`).
    let pair = handle as *mut mfxHDLPair;
    (*pair).first = tex.as_raw();
    (*pair).second = std::ptr::null_mut();
    MFX_ERR_NONE
}

unsafe extern "C" fn ffi_d3d11_free(
    pthis: mfxHDL,
    response: *mut mfxFrameAllocResponse,
) -> mfxStatus {
    if pthis.is_null() || response.is_null() {
        return MFX_ERR_NULL_PTR;
    }
    let state = &mut *(pthis as *mut D3d11FrameAllocatorState);
    let resp = &mut *response;
    if !resp.mids.is_null() {
        if let Some(mids) = state.batches.remove(&(resp.mids as usize)) {
            for &mid in mids.iter() {
                state.textures.remove(&(mid as usize));
            }
        }
        resp.mids = std::ptr::null_mut();
        resp.NumFrameActual = 0;
    }
    MFX_ERR_NONE
}

/// Fixed-multiplier BRC configuration (`BRCParamMultiplier = 4`, covering `4 kbps .. 262 Mbps`
/// without ever shifting `BRCParamMultiplier` during live `MFXVideoENCODE_Reset`).
///
/// Per Intel oneVPL `MFXVideoENCODE_Reset` specification, `MFX_ERR_INCOMPATIBLE_VIDEO_PARAM (-14)`
/// is returned whenever `Reset` requires allocating a larger CPB bitstream buffer than `Init`
/// (`BufferSizeInKB * BRCParamMultiplier` > initial CPB) or changes `BRCParamMultiplier`.
/// Pre-sizing `BufferSizeInKB` to at least `8_192 KB` (`2048 * 4`) at `Init` and clamping live
/// `Reset` to `<= max_vbv_kb` eliminates `sts=-14` rejections across `1.5 .. 185 Mbps` ABR ramps.
fn fill_rate_control_kbps_fixed_mult(
    info: &mut mfxInfoMFX,
    target_kbps: u32,
    peak_kbps: u32,
    vbv_kb: u32,
    fixed_mult: u16,
    max_vbv_kb: Option<u32>,
) {
    let mult_u32 = u32::from(fixed_mult.max(1));
    let effective_vbv_kb = match max_vbv_kb {
        Some(cap) => vbv_kb.min(cap.max(256)),
        None => vbv_kb.max(8_192),
    };
    let div_ceil = |v: u32| -> u16 { v.div_ceil(mult_u32).clamp(1, u32::from(u16::MAX)) as u16 };
    let target_scaled = div_ceil(target_kbps.max(mult_u32));
    let peak_scaled = div_ceil(peak_kbps.max(target_kbps)).max(target_scaled);
    let vbv_scaled = div_ceil(effective_vbv_kb.max(mult_u32 * 16));
    info.BRCParamMultiplier = fixed_mult.max(1);
    info.TargetKbps = target_scaled;
    info.MaxKbps = peak_scaled;
    info.BufferSizeInKB = vbv_scaled;
    info.InitialDelayInKB = (vbv_scaled / 2).clamp(8, 1024);
}

fn scan_annexb_nals(data: &[u8]) -> Vec<(usize, usize, usize)> {
    // Returns `(start_code_pos, hdr_pos, end_pos)` for each Annex-B NAL unit in `data`.
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i + 3 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            } else if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    let mut out = Vec::with_capacity(starts.len());
    for (idx, &(sc_pos, hdr_pos)) in starts.iter().enumerate() {
        let end_pos = starts.get(idx + 1).map_or(data.len(), |&(next_sc, _)| next_sc);
        if hdr_pos < end_pos {
            out.push((sc_pos, hdr_pos, end_pos));
        }
    }
    out
}

fn wrap_annexb_if_needed(raw: &[u8]) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    if (raw.len() >= 4 && raw[0..4] == [0, 0, 0, 1])
        || (raw.len() >= 3 && raw[0..3] == [0, 0, 1])
    {
        raw.to_vec()
    } else {
        let mut v = Vec::with_capacity(4 + raw.len());
        v.extend_from_slice(&[0, 0, 0, 1]);
        v.extend_from_slice(raw);
        v
    }
}

fn extract_parameter_sets_from_annexb(data: &[u8], codec: VideoCodec) -> Vec<u8> {
    let mut out = Vec::new();
    for (sc_pos, hdr_pos, end_pos) in scan_annexb_nals(data) {
        let hdr = data[hdr_pos];
        let keep = match codec {
            VideoCodec::Hevc => matches!((hdr >> 1) & 0x3F, 32 | 33 | 34),
            VideoCodec::H264 => matches!(hdr & 0x1F, 7 | 8),
            VideoCodec::Av1 => false,
        };
        if keep {
            out.extend_from_slice(&data[sc_pos..end_pos]);
        }
    }
    out
}

#[cfg(test)]
fn ensure_keyframe_parameter_sets(
    bitstream: &mut Vec<u8>,
    cached_headers: &[u8],
    codec: VideoCodec,
) {
    if cached_headers.is_empty() || bitstream.is_empty() {
        return;
    }
    let nals = scan_annexb_nals(bitstream);
    let mut has_vps = codec == VideoCodec::H264;
    let mut has_sps = false;
    let mut has_pps = false;
    let mut first_vcl_sc_pos: Option<usize> = None;

    for &(sc_pos, hdr_pos, _) in &nals {
        let hdr = bitstream[hdr_pos];
        match codec {
            VideoCodec::Hevc => {
                let nal_type = (hdr >> 1) & 0x3F;
                match nal_type {
                    32 => has_vps = true,
                    33 => has_sps = true,
                    34 => has_pps = true,
                    0..=31 if first_vcl_sc_pos.is_none() => first_vcl_sc_pos = Some(sc_pos),
                    _ => {}
                }
            }
            VideoCodec::H264 => {
                let nal_type = hdr & 0x1F;
                match nal_type {
                    7 => has_sps = true,
                    8 => has_pps = true,
                    1..=5 if first_vcl_sc_pos.is_none() => first_vcl_sc_pos = Some(sc_pos),
                    _ => {}
                }
            }
            VideoCodec::Av1 => return,
        }
    }
    if has_vps && has_sps && has_pps {
        return;
    }
    // Insert right before the first VCL slice (preserving any leading AUD NAL 35/9 at byte 0 per
    // ITU-T H.265 §7.4.2.4.4 / H.264 §7.4.1.2.3 so NVDEC/AMF/VPL parsers never split the AU).
    let insert_at = first_vcl_sc_pos.unwrap_or(0);
    let mut merged = Vec::with_capacity(bitstream.len() + cached_headers.len());
    merged.extend_from_slice(&bitstream[..insert_at]);
    merged.extend_from_slice(cached_headers);
    merged.extend_from_slice(&bitstream[insert_at..]);
    *bitstream = merged;
}

fn ensure_keyframe_parameter_sets_prefixed(
    prefixed: &mut Vec<u8>,
    cached_headers: &[u8],
    codec: VideoCodec,
) {
    let hdr = crate::CODEC_HEADER_LEN;
    if cached_headers.is_empty() || prefixed.len() <= hdr {
        return;
    }
    let bs = &prefixed[hdr..];
    let nals = scan_annexb_nals(bs);
    let mut has_vps = codec == VideoCodec::H264;
    let mut has_sps = false;
    let mut has_pps = false;
    let mut first_vcl_sc_pos: Option<usize> = None;

    for &(sc_pos, hdr_pos, _) in &nals {
        let b = bs[hdr_pos];
        match codec {
            VideoCodec::Hevc => {
                let nal_type = (b >> 1) & 0x3F;
                match nal_type {
                    32 => has_vps = true,
                    33 => has_sps = true,
                    34 => has_pps = true,
                    0..=31 if first_vcl_sc_pos.is_none() => first_vcl_sc_pos = Some(sc_pos),
                    _ => {}
                }
            }
            VideoCodec::H264 => {
                let nal_type = b & 0x1F;
                match nal_type {
                    7 => has_sps = true,
                    8 => has_pps = true,
                    1..=5 if first_vcl_sc_pos.is_none() => first_vcl_sc_pos = Some(sc_pos),
                    _ => {}
                }
            }
            VideoCodec::Av1 => return,
        }
    }
    if has_vps && has_sps && has_pps {
        return;
    }
    let insert_at = first_vcl_sc_pos.unwrap_or(0);
    let mut merged = Vec::with_capacity(prefixed.len() + cached_headers.len());
    merged.resize(hdr, 0);
    merged.extend_from_slice(&bs[..insert_at]);
    merged.extend_from_slice(cached_headers);
    merged.extend_from_slice(&bs[insert_at..]);
    *prefixed = merged;
}

fn is_annexb_keyframe(data: &[u8], codec: VideoCodec) -> bool {
    if codec == VideoCodec::Av1 {
        return crate::av1_obu::is_av1_keyframe(data);
    }
    for (_, hdr_pos, _) in scan_annexb_nals(data) {
        let hdr = data[hdr_pos];
        let is_idr = match codec {
            VideoCodec::H264 => (hdr & 0x1F) == 5,
            // Cover all 6 ITU-T H.265 Table 7-1 IRAP NAL types (BLA 16..=18, IDR 19..=20, CRA 21).
            VideoCodec::Hevc => matches!((hdr >> 1) & 0x3F, 16..=21),
            VideoCodec::Av1 => false,
        };
        if is_idr {
            return true;
        }
    }
    false
}

/// Distinguishes discrete dual-engine Intel Arc A/B-series dGPUs (Alchemist DG2 / Battlemage BMG)
/// from single-pipe integrated Intel UHD / Iris Xe / Core Ultra iGPUs.
fn is_intel_arc_discrete(device_id: u32, gpu_name: &str) -> bool {
    if matches!(device_id, 0x5690..=0x56FF | 0xE200..=0xE2FF) {
        return true;
    }
    let lower = gpu_name.to_ascii_lowercase();
    lower.contains("arc(tm) a")
        || lower.contains("arc a")
        || lower.contains("arc(tm) b")
        || lower.contains("arc b")
        || lower.contains("arc pro")
}

/// Pure-Rust Intel oneVPL / MediaSDK hardware encoder (`libmfx64-gen.dll` / `libmfxhw64.dll`)
/// running directly on the capture `ID3D11Device` in GPU VRAM.
pub struct VplEncoder {
    lib: VplLibrary,
    session: mfxSession,
    encoder_open: bool,
    device: ID3D11Device,
    imm_context: ID3D11DeviceContext,
    multithread: Option<ID3D11Multithread>,
    alloc_state: Box<D3d11FrameAllocatorState>,
    _ffi_allocator: Box<mfxFrameAllocator>,
    input_ring: Vec<(ID3D11Texture2D, mfxMemId)>,
    ring_cursor: usize,
    force_vram_ring: bool,
    width: u32,
    height: u32,
    surf_w: u16,
    surf_h: u16,
    required_bind: u32,
    codec: VideoCodec,
    low_power: u16,
    target_usage: u16,
    ext_tier: u8,
    base_params: mfxVideoParam,
    cached_headers: Vec<u8>,
    bitstream_buf: Vec<u8>,
    frame_order: u64,
    epoch: Instant,
    last_pts_90k: u64,
    is_arc_dgpu: bool,
    micro_dirty: bool,
    pending_force_idr: bool,
    qp_cap_released: bool,
    sharpness_boost: bool,
    idr_boost: u32,
    init_brc_mult: u16,
    init_max_vbv_kb: u32,
    live_reset_unsupported: bool,
    applied_kbps: u32,
    applied_fps: u32,
    last_rate_update: Instant,
    label: String,
    device_id: u32,
    gpu_name: String,
    vui_logged: bool,
}

unsafe impl Send for VplEncoder {}

impl Drop for VplEncoder {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                if self.encoder_open {
                    let _ = (self.lib.MFXVideoENCODE_Close)(self.session);
                    self.encoder_open = false;
                }
                let _ = (self.lib.MFXClose)(self.session);
                self.session = std::ptr::null_mut();
            }
        }
    }
}

impl VplEncoder {
    pub fn new_d3d11(
        device: &ID3D11Device,
        imm_context: &ID3D11DeviceContext,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
    ) -> Result<Self, String> {
        let (device_id, dxgi_idx, gpu_name) = inspect_intel_d3d11_device(device)?;
        let is_arc_dgpu = is_intel_arc_discrete(device_id, &gpu_name);
        let lib = VplLibrary::load_for_device(Some(device_id))?;

        unsafe {
            let multithread = device.cast::<ID3D11Multithread>().ok();
            if let Some(ref mt) = multithread {
                let _ = mt.SetMultithreadProtected(BOOL(1));
            }

            let session = lib.create_d3d11_session(dxgi_idx)?;
            let set_hdl_sts = (lib.MFXVideoCORE_SetHandle)(
                session,
                MFX_HANDLE_D3D11_DEVICE,
                device.as_raw(),
            );
            if set_hdl_sts < MFX_ERR_NONE {
                let _ = (lib.MFXClose)(session);
                return Err(format!(
                    "MFXVideoCORE_SetHandle(D3D11) failed: sts={set_hdl_sts}"
                ));
            }

            let mut alloc_state = D3d11FrameAllocatorState::new(device.clone());
            let mut ffi_allocator =
                Box::new(D3d11FrameAllocatorState::build_ffi_allocator(&mut alloc_state));
            let set_alloc_sts =
                (lib.MFXVideoCORE_SetFrameAllocator)(session, &mut *ffi_allocator);
            if set_alloc_sts < MFX_ERR_NONE {
                let _ = (lib.MFXClose)(session);
                return Err(format!(
                    "MFXVideoCORE_SetFrameAllocator failed: sts={set_alloc_sts}"
                ));
            }

            let enc_fps = fps.clamp(15, 120);
            let clamped_kbps = bitrate_kbps.clamp(1_000, 185_000);
            // Intel HEVC VDENC uses 32x32 CTUs on Gen11/Gen12/Xe: align both surface width and
            // height to 32 pixels for HEVC (16 for AVC) while `CropW x CropH` signals exact size.
            let default_surf_w = match codec {
                VideoCodec::Av1 | VideoCodec::Hevc => align32(width),
                VideoCodec::H264 => align16(width),
            };
            let default_surf_h = match codec {
                VideoCodec::Av1 | VideoCodec::Hevc => align32(height),
                VideoCodec::H264 => align16(height),
            };

            // Probe hardware support prioritizing `MFX_TARGETUSAGE_BEST_SPEED (TU7)` across every
            // extension tier first so Intel UHD Graphics never falls into slow multi-pass `TU4`
            // (25-71 ms/frame at 2880x1920) and HEVC always retains `RepeatPPS=ON` + `GPB=OFF`!
            let combos: &[(u16, u16, u8)] = &[
                (MFX_CODINGOPTION_ON, MFX_TARGETUSAGE_BEST_SPEED, 4),
                (MFX_CODINGOPTION_ON, MFX_TARGETUSAGE_BEST_SPEED, 3),
                (MFX_CODINGOPTION_ON, MFX_TARGETUSAGE_BEST_SPEED, 2),
                (MFX_CODINGOPTION_ON, MFX_TARGETUSAGE_BEST_SPEED, 1),
                (MFX_CODINGOPTION_UNKNOWN, MFX_TARGETUSAGE_BEST_SPEED, 4),
                (MFX_CODINGOPTION_UNKNOWN, MFX_TARGETUSAGE_BEST_SPEED, 3),
                (MFX_CODINGOPTION_UNKNOWN, MFX_TARGETUSAGE_BEST_SPEED, 2),
                (MFX_CODINGOPTION_ON, MFX_TARGETUSAGE_BALANCED, 3),
                (MFX_CODINGOPTION_ON, MFX_TARGETUSAGE_BEST_SPEED, 0),
                (MFX_CODINGOPTION_UNKNOWN, MFX_TARGETUSAGE_BEST_SPEED, 0),
                (MFX_CODINGOPTION_ON, MFX_TARGETUSAGE_BALANCED, 0),
                (MFX_CODINGOPTION_UNKNOWN, MFX_TARGETUSAGE_BALANCED, 0),
            ];

            let mut chosen: Option<(mfxVideoParam, u16, u16, u8, u16, u16, u32)> = None;
            let mut last_init_sts = MFX_ERR_UNSUPPORTED;

            let is_high_res = (width as u64) * (height as u64) > 1920 * 1200;
            for &(lp, tu, ext_tier) in combos {
                let mut co1 = Self::build_co1();
                let mut co2 = Self::build_co2(false, false, is_high_res, is_arc_dgpu);
                let mut co3 = Self::build_co3(is_high_res, ext_tier >= 4);
                let mut vsi = mfxExtVideoSignalInfo::default();
                let mut ext_ptrs =
                    Self::collect_ext_ptrs(codec, ext_tier, &mut co1, &mut co2, &mut co3, &mut vsi);

                let mut par = Self::build_video_param(
                    codec,
                    width,
                    height,
                    default_surf_w,
                    default_surf_h,
                    clamped_kbps,
                    enc_fps,
                    lp,
                    tu,
                    6,
                    &mut ext_ptrs,
                );

                let mut iosurf_req = mfxFrameAllocRequest::default();
                let q_sts = (lib.MFXVideoENCODE_QueryIOSurf)(session, &mut par, &mut iosurf_req);
                let mut req_w = default_surf_w;
                let mut req_h = default_surf_h;
                let mut req_bind = D3D11_BIND_DECODER.0 as u32;
                if q_sts >= MFX_ERR_NONE {
                    if iosurf_req.Info.Width >= default_surf_w {
                        req_w = iosurf_req.Info.Width;
                    }
                    if iosurf_req.Info.Height >= default_surf_h {
                        req_h = iosurf_req.Info.Height;
                    }
                    if (iosurf_req.Type & MFX_MEMTYPE_VIDEO_MEMORY_PROCESSOR_TARGET) != 0 {
                        req_bind = D3D11_BIND_RENDER_TARGET.0 as u32;
                    }
                    par.u.mfx.FrameInfo.Width = req_w;
                    par.u.mfx.FrameInfo.Height = req_h;
                }

                let init_sts = (lib.MFXVideoENCODE_Init)(session, &mut par);
                if init_sts >= MFX_ERR_NONE {
                    // Capture canonical driver-normalized post-`Init` parameters (`CodecLevel`,
                    // `NumThread`, `BufferSizeInKB`, `BRCParamMultiplier`, `FrameInfo`, `AllocId`)
                    // via `MFXVideoENCODE_GetVideoParam` (FFmpeg `qsvenc.c:1128`) so subsequent
                    // `MFXVideoENCODE_Reset` mutates the exact state accepted by Intel hardware.
                    let mut queried = par;
                    let mut q_co1 = co1;
                    let mut q_co2 = co2;
                    let mut q_co3 = co3;
                    let mut q_vsi = vsi;
                    let mut q_exts = Self::collect_ext_ptrs(
                        codec,
                        ext_tier,
                        &mut q_co1,
                        &mut q_co2,
                        &mut q_co3,
                        &mut q_vsi,
                    );
                    queried.ExtParam = if q_exts.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        q_exts.as_mut_ptr()
                    };
                    queried.NumExtParam = q_exts.len() as u16;
                    if (lib.MFXVideoENCODE_GetVideoParam)(session, &mut queried) >= MFX_ERR_NONE {
                        par = queried;
                    }
                    par.ExtParam = std::ptr::null_mut();
                    par.NumExtParam = 0;
                    chosen = Some((par, lp, tu, ext_tier, req_w, req_h, req_bind));
                    break;
                }
                last_init_sts = init_sts;
            }

            let Some((base_params, low_power, target_usage, ext_tier, surf_w, surf_h, required_bind)) =
                chosen
            else {
                let _ = (lib.MFXClose)(session);
                return Err(format!(
                    "{} MFXVideoENCODE_Init({} {width}x{height}@{enc_fps}fps) failed: sts={last_init_sts}",
                    lib.dll_label,
                    codec.label()
                ));
            };

            let engine_tag = if low_power == MFX_CODINGOPTION_ON {
                "VDENC"
            } else {
                "QSV"
            };
            let short_gpu = if gpu_name.is_empty() {
                "Intel".to_string()
            } else {
                gpu_name.clone()
            };
            let label = format!(
                "Intel oneVPL Direct ({short_gpu}, VRAM zero-copy, {} {engine_tag} TU{target_usage} B=0 LL=on)",
                codec.label()
            );

            let init_brc_mult = base_params.u.mfx.BRCParamMultiplier.max(1);
            let init_max_vbv_kb = u32::from(base_params.u.mfx.BufferSizeInKB.max(64))
                .saturating_mul(u32::from(init_brc_mult));
            let cached_headers =
                Self::query_stream_headers(&lib, session, codec, &base_params);
            let bs_cap = ((width as usize) * (height as usize) * 3 / 2).clamp(2 * 1024 * 1024, 16 * 1024 * 1024);

            Ok(Self {
                lib,
                session,
                encoder_open: true,
                device: device.clone(),
                imm_context: imm_context.clone(),
                multithread,
                alloc_state,
                _ffi_allocator: ffi_allocator,
                input_ring: Vec::new(),
                ring_cursor: 0,
                force_vram_ring: false,
                width,
                height,
                surf_w,
                surf_h,
                required_bind,
                codec,
                low_power,
                target_usage,
                ext_tier,
                base_params,
                cached_headers,
                bitstream_buf: vec![0u8; bs_cap],
                frame_order: 0,
                epoch: Instant::now(),
                last_pts_90k: 0,
                is_arc_dgpu,
                micro_dirty: false,
                pending_force_idr: true,
                qp_cap_released: false,
                sharpness_boost: false,
                idr_boost: 6,
                init_brc_mult,
                init_max_vbv_kb,
                live_reset_unsupported: false,
                applied_kbps: clamped_kbps,
                applied_fps: enc_fps,
                last_rate_update: Instant::now(),
                label,
                device_id,
                gpu_name: short_gpu,
                vui_logged: false,
            })
        }
    }

    pub fn name(&self) -> &str {
        &self.label
    }

    pub fn request_idr(&mut self) {
        self.pending_force_idr = true;
    }

    pub fn set_idr_boost(&mut self, factor: u32) {
        self.idr_boost = factor.clamp(1, 8);
    }

    pub fn set_qp_cap_released(&mut self, released: bool) {
        // Store QP policy without invoking `MFXVideoENCODE_Reset`: changing `co2.MaxQPI/MaxQPP`
        // via hot `Reset` on Intel LowPower VDENC returns `MFX_ERR_INCOMPATIBLE_VIDEO_PARAM (-14)`.
        self.qp_cap_released = released;
    }

    pub fn set_sharpness_boost(&mut self, active: bool) {
        // Store settle-frame hint without calling `MFXVideoENCODE_Reset` (which previously fired
        // `sts=-14` 350ms after motion stopped and locked ABR for the rest of the session).
        self.sharpness_boost = active;
    }

    pub fn set_micro_dirty(&mut self, active: bool) {
        self.micro_dirty = active;
    }

    /// True on single-pipe integrated Intel GPUs (UHD / Iris Xe / N-series), false on discrete
    /// dual-engine Intel Arc A/B-series dGPUs.
    pub fn is_single_pipe_igpu(&self) -> bool {
        !self.is_arc_dgpu
    }

    pub fn reconfigure_rate(&mut self, bitrate_kbps: u32, fps: u32) -> Result<(), String> {
        let clamped_kbps = bitrate_kbps.clamp(1_000, 185_000);
        let enc_fps = fps.clamp(15, 120);
        self.applied_fps = enc_fps;
        let delta = self.applied_kbps.abs_diff(clamped_kbps);
        let is_reduction = clamped_kbps < self.applied_kbps;

        // Tier-2 seamless cold reopen path when this Intel driver forbids hot VDENC `Reset`:
        // never lock ABR dead! Reopen `MFXVideoENCODE_Init` in-place on the existing `mfxSession`
        // (~4 ms, reusing VRAM `input_ring`) whenever ABR shifts >=30% down or >=40% up.
        if self.live_reset_unsupported {
            let min_cold_interval = if is_reduction {
                Duration::from_millis(650)
            } else {
                Duration::from_millis(1_800)
            };
            let pct_threshold = if is_reduction { 30 } else { 40 };
            if delta * 100 < self.applied_kbps.max(1) * pct_threshold
                || self.last_rate_update.elapsed() < min_cold_interval
            {
                return Ok(());
            }
            return self.cold_reopen_for_bitrate(clamped_kbps);
        }

        let min_interval = if is_reduction {
            Duration::from_millis(450)
        } else {
            Duration::from_millis(1_100)
        };
        if delta * 100 < self.applied_kbps.max(1) * 18
            || self.last_rate_update.elapsed() < min_interval
        {
            return Ok(());
        }
        self.apply_reset_if_supported(clamped_kbps, enc_fps)
    }

    unsafe fn drain_pending_before_reset(&mut self) {
        for _ in 0..4 {
            let mut bs = mfxBitstream::default();
            bs.Data = self.bitstream_buf.as_mut_ptr();
            bs.MaxLength = self.bitstream_buf.len() as u32;
            let mut syncp: mfxSyncPoint = std::ptr::null_mut();
            let sts = (self.lib.MFXVideoENCODE_EncodeFrameAsync)(
                self.session,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut bs,
                &mut syncp,
            );
            if sts == MFX_ERR_MORE_DATA || sts < MFX_ERR_NONE || syncp.is_null() {
                break;
            }
            let _ = (self.lib.MFXVideoCORE_SyncOperation)(self.session, syncp, 15);
        }
    }

    fn cold_reopen_for_bitrate(&mut self, clamped_kbps: u32) -> Result<(), String> {
        unsafe {
            self.drain_pending_before_reset();
            if self.encoder_open {
                let _ = (self.lib.MFXVideoENCODE_Close)(self.session);
                self.encoder_open = false;
            }
            let is_high_res = (self.width as u64) * (self.height as u64) > 1920 * 1200;
            let init_fps = self.base_params.u.mfx.FrameInfo.FrameRateExtN.clamp(15, 120);
            let mut co1 = Self::build_co1();
            let mut co2 =
                Self::build_co2(self.qp_cap_released, false, is_high_res, self.is_arc_dgpu);
            let mut co3 = Self::build_co3(is_high_res, self.ext_tier >= 4);
            let mut vsi = mfxExtVideoSignalInfo::default();
            let mut ext_ptrs = Self::collect_ext_ptrs(
                self.codec,
                self.ext_tier,
                &mut co1,
                &mut co2,
                &mut co3,
                &mut vsi,
            );
            let mut par = Self::build_video_param(
                self.codec,
                self.width,
                self.height,
                self.surf_w,
                self.surf_h,
                clamped_kbps,
                init_fps,
                self.low_power,
                self.target_usage,
                self.idr_boost,
                &mut ext_ptrs,
            );
            let init_sts = (self.lib.MFXVideoENCODE_Init)(self.session, &mut par);
            self.last_rate_update = Instant::now();
            if init_sts < MFX_ERR_NONE {
                return Err(format!(
                    "Intel VPL cold BRC reopen({clamped_kbps} kbps) failed: sts={init_sts}"
                ));
            }
            self.encoder_open = true;
            par.ExtParam = std::ptr::null_mut();
            par.NumExtParam = 0;
            self.base_params = par;
            self.init_brc_mult = self.base_params.u.mfx.BRCParamMultiplier.max(1);
            self.init_max_vbv_kb = u32::from(self.base_params.u.mfx.BufferSizeInKB.max(64))
                .saturating_mul(u32::from(self.init_brc_mult));
            let refreshed =
                Self::query_stream_headers(&self.lib, self.session, self.codec, &self.base_params);
            if !refreshed.is_empty() {
                self.cached_headers = refreshed;
            }
            self.applied_kbps = clamped_kbps;
            self.pending_force_idr = true;
        }
        Ok(())
    }

    fn apply_reset_if_supported(
        &mut self,
        clamped_kbps: u32,
        enc_fps: u32,
    ) -> Result<(), String> {
        self.applied_fps = enc_fps;
        if self.live_reset_unsupported || self.applied_kbps == clamped_kbps {
            return Ok(());
        }
        unsafe {
            // Tier-1 hot `MFXVideoENCODE_Reset` (FFmpeg `qsvenc.c:1688`): drain encoder first and
            // mutate ONLY `mfxInfoMFX` BRC fields (`ExtParam = null`) so driver-normalized Init-only
            // `co1/co2/co3` words never trigger `MFX_ERR_INCOMPATIBLE_VIDEO_PARAM (-14)`.
            self.drain_pending_before_reset();
            let mut par = self.base_params;
            par.ExtParam = std::ptr::null_mut();
            par.NumExtParam = 0;
            let init_fps = par.u.mfx.FrameInfo.FrameRateExtN.max(15);
            let peak_kbps = ((clamped_kbps.saturating_mul(13)) / 10)
                .max(clamped_kbps)
                .min(200_000);
            let frame_kb = (clamped_kbps / init_fps / 8).max(16);
            let vbv_kb =
                (frame_kb.saturating_mul(self.idr_boost.clamp(2, 8) + 4)).clamp(256, 16_000);
            fill_rate_control_kbps_fixed_mult(
                &mut par.u.mfx,
                clamped_kbps,
                peak_kbps,
                vbv_kb,
                self.init_brc_mult,
                Some(self.init_max_vbv_kb),
            );

            let sts = (self.lib.MFXVideoENCODE_Reset)(self.session, &mut par);
            if sts >= MFX_ERR_NONE {
                self.base_params = par;
                let refreshed =
                    Self::query_stream_headers(&self.lib, self.session, self.codec, &self.base_params);
                if !refreshed.is_empty() {
                    self.cached_headers = refreshed;
                }
                self.applied_kbps = clamped_kbps;
                self.last_rate_update = Instant::now();
            } else {
                self.last_rate_update = Instant::now();
                if sts == MFX_ERR_INCOMPATIBLE_VIDEO_PARAM || sts == MFX_ERR_UNSUPPORTED {
                    self.live_reset_unsupported = true;
                    tracing::info!(
                        "Intel VPL hot Reset unsupported (sts={sts}); switching ABR to Tier-2 seamless in-session reopen"
                    );
                    let delta = self.applied_kbps.abs_diff(clamped_kbps);
                    if delta * 100 >= self.applied_kbps.max(1) * 30 {
                        return self.cold_reopen_for_bitrate(clamped_kbps);
                    }
                } else {
                    tracing::debug!(
                        "Intel VPL live Reset({clamped_kbps} kbps) skipped (sts={sts})"
                    );
                }
            }
        }
        Ok(())
    }

    fn build_co1() -> mfxExtCodingOption {
        let mut co1 = mfxExtCodingOption::default();
        // Turn off multi-candidate CABAC Rate-Distortion Optimization (`RDO`) on real-time desktop
        // streams (`qsvenc.c` `-rdo 0`), cutting Intel UHD H.264 VDENC submit latency by ~35%.
        co1.RateDistortionOpt = MFX_CODINGOPTION_OFF;
        co1.MaxDecFrameBuffering = 1;
        co1.NalHrdConformance = MFX_CODINGOPTION_OFF;
        co1.PicTimingSEI = MFX_CODINGOPTION_OFF;
        co1.VuiNalHrdParameters = MFX_CODINGOPTION_OFF;
        co1
    }

    unsafe fn query_stream_headers(
        lib: &VplLibrary,
        session: mfxSession,
        codec: VideoCodec,
        base_params: &mfxVideoParam,
    ) -> Vec<u8> {
        let mut vps_raw = [0u8; 512];
        let mut sps_raw = [0u8; 512];
        let mut pps_raw = [0u8; 512];

        let mut sps_pps = mfxExtCodingOptionSPSPPS::default();
        sps_pps.SPSBuffer = sps_raw.as_mut_ptr();
        sps_pps.SPSBufSize = sps_raw.len() as u16;
        sps_pps.PPSBuffer = pps_raw.as_mut_ptr();
        sps_pps.PPSBufSize = pps_raw.len() as u16;

        let mut vps = mfxExtCodingOptionVPS::default();
        vps.VPSBuffer = vps_raw.as_mut_ptr();
        vps.VPSBufSize = vps_raw.len() as u16;

        let mut ext_ptrs: Vec<*mut mfxExtBuffer> = Vec::with_capacity(2);
        if codec == VideoCodec::Hevc {
            ext_ptrs.push((&mut vps as *mut mfxExtCodingOptionVPS) as *mut mfxExtBuffer);
        }
        ext_ptrs.push((&mut sps_pps as *mut mfxExtCodingOptionSPSPPS) as *mut mfxExtBuffer);

        let mut par = *base_params;
        par.ExtParam = ext_ptrs.as_mut_ptr();
        par.NumExtParam = ext_ptrs.len() as u16;

        let mut out = Vec::new();
        if (lib.MFXVideoENCODE_GetVideoParam)(session, &mut par) >= MFX_ERR_NONE {
            let vlen = (vps.VPSBufSize as usize).min(vps_raw.len());
            let slen = (sps_pps.SPSBufSize as usize).min(sps_raw.len());
            let plen = (sps_pps.PPSBufSize as usize).min(pps_raw.len());
            // For HEVC, only cache out-of-band headers when VPS+SPS+PPS are all present; if a
            // legacy driver omits VPS in `GetVideoParam`, IDR #1's in-band bitstream populates
            // `cached_headers` cleanly without ever injecting SPS+PPS missing VPS.
            if codec == VideoCodec::Hevc {
                if vlen > 0 && slen > 0 && plen > 0 {
                    out.extend_from_slice(&wrap_annexb_if_needed(&vps_raw[..vlen]));
                    out.extend_from_slice(&wrap_annexb_if_needed(&sps_raw[..slen]));
                    out.extend_from_slice(&wrap_annexb_if_needed(&pps_raw[..plen]));
                }
            } else if slen > 0 && plen > 0 {
                out.extend_from_slice(&wrap_annexb_if_needed(&sps_raw[..slen]));
                out.extend_from_slice(&wrap_annexb_if_needed(&pps_raw[..plen]));
            }
        }
        out
    }

    fn build_co2(
        qp_cap_released: bool,
        sharpness_boost: bool,
        is_high_res: bool,
        is_arc_dgpu: bool,
    ) -> mfxExtCodingOption2 {
        let mut co2 = mfxExtCodingOption2::default();
        co2.LookAheadDepth = 0;
        // Explicitly disable Trellis (`MFX_TRELLIS_OFF = 0x01`, NOT `0 = driver default ON`),
        // Macroblock BRC (`MBBRC`), and External HuC BRC (`ExtBRC`) so single-pipe Intel UHD
        // Graphics runs pure single-pass hardware PAK quantization in <13 ms at 2880x1920!
        co2.Trellis = MFX_TRELLIS_OFF;
        co2.MBBRC = MFX_CODINGOPTION_OFF;
        co2.ExtBRC = MFX_CODINGOPTION_OFF;
        co2.RepeatPPS = MFX_CODINGOPTION_ON;
        co2.BitrateLimit = MFX_CODINGOPTION_OFF;
        co2.BRefType = MFX_CODINGOPTION_OFF;
        co2.AdaptiveI = MFX_CODINGOPTION_OFF;
        co2.AdaptiveB = MFX_CODINGOPTION_OFF;
        // Discrete Intel Arc A/B dGPUs and <=1080p streams use crisp 26/28 MaxQP; single-pipe
        // Intel UHD/Iris Xe iGPUs at >1920x1200 use 28/30 (avoiding blurry 32/34 text while
        // staying pure single-pass PAK without re-encode stalls). `MinQPI=19 / MinQPP=21` stops
        // static VBR from spending near-lossless QP 16 bits on background dither.
        let (max_qp_i, max_qp_p) = if sharpness_boost && !qp_cap_released {
            (19u8, 20u8)
        } else if qp_cap_released {
            (35u8, 36u8)
        } else if is_high_res && !is_arc_dgpu {
            (28u8, 30u8)
        } else {
            (26u8, 28u8)
        };
        co2.MinQPI = 19;
        co2.MaxQPI = max_qp_i;
        co2.MinQPP = 21;
        co2.MaxQPP = max_qp_p;
        co2
    }

    fn build_co3(is_high_res: bool, fast_partition_skip: bool) -> mfxExtCodingOption3 {
        let mut co3 = mfxExtCodingOption3::default();
        // Force `PRefType = MFX_P_REF_SIMPLE (1)` + `GPB = OFF` (FFmpeg `qsvenc.c:898` & Intel
        // zero-latency HEVC guide) so Intel HEVC VDENC never enables P-Pyramid (`sps_max_num_reorder_pics = 0`,
        // 1 reference frame), guaranteeing immediate 1-in-1-out hardware decoding across AMD AMF,
        // NVIDIA NVDEC, Intel oneVPL, and DXVA!
        co3.set_p_ref_type(MFX_P_REF_SIMPLE);
        co3.set_gpb(MFX_CODINGOPTION_OFF);
        if fast_partition_skip {
            co3.set_enable_mbqp(MFX_CODINGOPTION_OFF);
            co3.set_repartition_check_enable(MFX_CODINGOPTION_OFF);
        }
        if !is_high_res {
            co3.set_low_delay_brc(MFX_CODINGOPTION_ON);
        }
        co3
    }

    fn collect_ext_ptrs(
        codec: VideoCodec,
        ext_tier: u8,
        co1: &mut mfxExtCodingOption,
        co2: &mut mfxExtCodingOption2,
        co3: &mut mfxExtCodingOption3,
        vsi: &mut mfxExtVideoSignalInfo,
    ) -> Vec<*mut mfxExtBuffer> {
        // Per FFmpeg `libavcodec/qsvenc.c`, `co1` (`MaxDecFrameBuffering`, `PicTimingSEI`,
        // `NalHrdConformance`) is AVC-only — attaching `co1` to `MFX_CODEC_HEVC` causes Intel UHD
        // HEVC VDENC to reject `MFXVideoENCODE_Init`, dropping `co2` (`RepeatPPS=ON`) and `co3`
        // (`GPB=OFF`)! Keep HEVC strictly on `co2 + co3` (plus BT.709 CICP `vsi` at tier 3/4).
        match (codec, ext_tier) {
            (VideoCodec::Hevc, 3 | 4) => vec![
                (co2 as *mut mfxExtCodingOption2) as *mut mfxExtBuffer,
                (co3 as *mut mfxExtCodingOption3) as *mut mfxExtBuffer,
                (vsi as *mut mfxExtVideoSignalInfo) as *mut mfxExtBuffer,
            ],
            (VideoCodec::Hevc, 2) => vec![(co2 as *mut mfxExtCodingOption2) as *mut mfxExtBuffer],
            (VideoCodec::Hevc, 1) => vec![(co3 as *mut mfxExtCodingOption3) as *mut mfxExtBuffer],
            (VideoCodec::H264, 3 | 4) => vec![
                (co1 as *mut mfxExtCodingOption) as *mut mfxExtBuffer,
                (co2 as *mut mfxExtCodingOption2) as *mut mfxExtBuffer,
                (co3 as *mut mfxExtCodingOption3) as *mut mfxExtBuffer,
                (vsi as *mut mfxExtVideoSignalInfo) as *mut mfxExtBuffer,
            ],
            (VideoCodec::H264, 2) => vec![
                (co1 as *mut mfxExtCodingOption) as *mut mfxExtBuffer,
                (co2 as *mut mfxExtCodingOption2) as *mut mfxExtBuffer,
            ],
            (VideoCodec::H264, 1) => vec![(co1 as *mut mfxExtCodingOption) as *mut mfxExtBuffer],
            _ => Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_video_param(
        codec: VideoCodec,
        width: u32,
        height: u32,
        surf_w: u16,
        surf_h: u16,
        target_kbps: u32,
        fps: u32,
        low_power: u16,
        target_usage: u16,
        idr_boost: u32,
        ext_ptrs: &mut Vec<*mut mfxExtBuffer>,
    ) -> mfxVideoParam {
        let mut par = mfxVideoParam::default();
        par.AsyncDepth = 1;
        par.IOPattern = MFX_IOPATTERN_IN_VIDEO_MEMORY;
        if !ext_ptrs.is_empty() {
            par.ExtParam = ext_ptrs.as_mut_ptr();
            par.NumExtParam = ext_ptrs.len() as u16;
        }

        let peak_kbps = ((target_kbps.saturating_mul(13)) / 10)
            .max(target_kbps)
            .min(200_000);
        // Size VBV in kilobytes (1 KB = 8 kbit) with enough headroom for clean IDR keyframes
        // while keeping single-frame low-delay pacing tight.
        let frame_kb = (target_kbps / fps.max(1) / 8).max(16);
        let vbv_kb = (frame_kb.saturating_mul(idr_boost.clamp(2, 8) + 4)).clamp(128, 16_000);

        unsafe {
            let info = &mut par.u.mfx;
            info.LowPower = low_power;
            info.CodecId = match codec {
                VideoCodec::Av1 => MFX_CODEC_AV1,
                VideoCodec::Hevc => MFX_CODEC_HEVC,
                VideoCodec::H264 => MFX_CODEC_AVC,
            };
            info.CodecProfile = match codec {
                VideoCodec::Av1 => MFX_PROFILE_AV1_MAIN,
                VideoCodec::Hevc => MFX_PROFILE_HEVC_MAIN,
                VideoCodec::H264 => MFX_PROFILE_AVC_HIGH,
            };
            info.TargetUsageOrDecodedOrder = target_usage;
            // Use finite 3600-frame GOP (avoiding `0xFFFF` `MFX_GOP_Unspecified` quirk on Intel
            // MediaSDK 1.x HEVC drivers where `IdrInterval` becomes undefined).
            info.GopPicSize = 3600;
            info.GopRefDist = 1; // B-frames strictly disabled (B=0)
            info.GopOptFlag = MFX_GOP_CLOSED | MFX_GOP_STRICT;
            // Per Intel mfxstructures.h: AVC IdrInterval=0 makes every I-frame an IDR;
            // HEVC IdrInterval=1 makes every I-frame an IDR (0 on HEVC only makes frame 0 IDR!).
            info.IdrInterval = match codec {
                VideoCodec::H264 => 0,
                VideoCodec::Hevc | VideoCodec::Av1 => 1,
            };
            info.RateControlMethod = MFX_RATECONTROL_VBR;
            info.NumRefFrame = 1;
            fill_rate_control_kbps_fixed_mult(info, target_kbps, peak_kbps, vbv_kb, 4, None);

            info.FrameInfo.FourCC = MFX_FOURCC_NV12;
            info.FrameInfo.ChromaFormat = MFX_CHROMAFORMAT_YUV420;
            info.FrameInfo.PicStruct = MFX_PICSTRUCT_PROGRESSIVE;
            info.FrameInfo.Width = surf_w;
            info.FrameInfo.Height = surf_h;
            info.FrameInfo.CropX = 0;
            info.FrameInfo.CropY = 0;
            info.FrameInfo.CropW = width as u16;
            info.FrameInfo.CropH = height as u16;
            info.FrameInfo.FrameRateExtN = fps.clamp(15, 120);
            info.FrameInfo.FrameRateExtD = 1;
            info.FrameInfo.AspectRatioW = 1;
            info.FrameInfo.AspectRatioH = 1;
        }
        par
    }

    fn ensure_vram_input_ring(&mut self) -> Result<(), String> {
        if self.input_ring.len() == INPUT_RING_LEN {
            return Ok(());
        }
        self.input_ring.clear();
        let desc = D3D11_TEXTURE2D_DESC {
            Width: u32::from(self.surf_w),
            Height: u32::from(self.surf_h),
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_NV12,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: self.required_bind,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        // Allocate pure GPU-resident NV12 ring surfaces directly in VRAM without allocating or
        // uploading a 12.4 MB CPU `Vec<u8>` across UMA during window resize (`CropW x CropH`
        // strictly bounds the displayed rectangle on every decoder).
        let _ = std::mem::size_of::<D3D11_SUBRESOURCE_DATA>();
        unsafe {
            let _lock = D3d11MtGuard::acquire(self.multithread.as_ref());
            for _ in 0..INPUT_RING_LEN {
                let mut tex: Option<ID3D11Texture2D> = None;
                self.device
                    .CreateTexture2D(&desc, None, Some(&mut tex))
                    .map_err(|e| format!("CreateTexture2D(VPL VRAM ring) failed: {e}"))?;
                let t = tex.ok_or("VPL VRAM ring texture is None")?;
                let mid = self.alloc_state.register_texture(t.clone());
                self.input_ring.push((t, mid));
            }
        }
        Ok(())
    }

    fn copy_to_vram_ring(&mut self, nv12_tex: &ID3D11Texture2D, src_desc: &D3D11_TEXTURE2D_DESC) -> Result<mfxMemId, String> {
        self.ensure_vram_input_ring()?;
        let slot = self.ring_cursor % self.input_ring.len();
        self.ring_cursor = self.ring_cursor.wrapping_add(1);
        let (dst_tex, mid) = self.input_ring[slot].clone();

        unsafe {
            let _lock = D3d11MtGuard::acquire(self.multithread.as_ref());
            let dst_res: ID3D11Resource = dst_tex.cast().map_err(|e| e.to_string())?;
            let src_res: ID3D11Resource = nv12_tex.cast().map_err(|e| e.to_string())?;
            // Always use `CopySubresourceRegion` (even when `src_desc` matches `surf_w x surf_h`,
            // such as 2880x1920 / 2624x1760 / 2560x1440 where height % 32 == 0) so Intel Gen11/12/Xe
            // WDDM resolves VEBOX Render-Target Aux-CCS compression identically to 1600x1080.
            let _ = src_desc;
            // Same-device WDDM FIFO serialization guarantees `CopySubresourceRegion` executes
            // ahead of `EncodeFrameAsync` without a synchronous user->kernel `Flush()` stall.
            self.imm_context
                .CopySubresourceRegion(&dst_res, 0, 0, 0, 0, &src_res, 0, None);
        }
        Ok(mid)
    }

    unsafe fn submit_with_mid(
        &mut self,
        mid: mfxMemId,
        tag_idr: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, mfxStatus> {
        let mut surf = mfxFrameSurface1::default();
        surf.Info = self.base_params.u.mfx.FrameInfo;
        surf.Data.MemId = mid;
        let raw_pts_90k = ((self.epoch.elapsed().as_micros() * 90) / 1_000) as u64;
        let pts_90k = raw_pts_90k.max(self.last_pts_90k.saturating_add(1));
        self.last_pts_90k = pts_90k;
        surf.Data.TimeStamp = pts_90k;
        surf.Data.FrameOrder = self.frame_order as u32;

        let mut ctrl = mfxEncodeCtrl::default();
        let ctrl_ptr = if tag_idr {
            ctrl.FrameType = MFX_FRAMETYPE_I | MFX_FRAMETYPE_REF | MFX_FRAMETYPE_IDR;
            &mut ctrl as *mut mfxEncodeCtrl
        } else {
            std::ptr::null_mut()
        };

        let mut bs = mfxBitstream::default();
        bs.Data = self.bitstream_buf.as_mut_ptr();
        bs.MaxLength = self.bitstream_buf.len() as u32;

        let mut syncp: mfxSyncPoint = std::ptr::null_mut();
        let mut retries = 0u32;
        loop {
            let sts = (self.lib.MFXVideoENCODE_EncodeFrameAsync)(
                self.session,
                ctrl_ptr,
                &mut surf,
                &mut bs,
                &mut syncp,
            );
            if sts == MFX_WRN_DEVICE_BUSY && retries < 15 {
                retries += 1;
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            if sts == MFX_ERR_NOT_ENOUGH_BUFFER && self.bitstream_buf.len() < 32 * 1024 * 1024 {
                self.bitstream_buf.resize(self.bitstream_buf.len() * 2, 0);
                bs.Data = self.bitstream_buf.as_mut_ptr();
                bs.MaxLength = self.bitstream_buf.len() as u32;
                retries += 1;
                continue;
            }
            if sts == MFX_ERR_MORE_DATA && syncp.is_null() {
                return Ok(None);
            }
            if sts < MFX_ERR_NONE {
                return Err(sts);
            }
            if syncp.is_null() {
                return Ok(None);
            }

            let sync_deadline = Instant::now() + Duration::from_millis(1500);
            loop {
                let sync_sts = (self.lib.MFXVideoCORE_SyncOperation)(self.session, syncp, 50);
                if sync_sts == MFX_WRN_IN_EXECUTION {
                    if Instant::now() >= sync_deadline {
                        return Err(MFX_ERR_DEVICE_FAILED);
                    }
                    continue;
                }
                if sync_sts < MFX_ERR_NONE {
                    return Err(sync_sts);
                }
                break;
            }

            let offset = bs.DataOffset as usize;
            let len = bs.DataLength as usize;
            if len == 0 || offset.saturating_add(len) > self.bitstream_buf.len() {
                return Ok(None);
            }
            let mut out = Vec::with_capacity(crate::CODEC_HEADER_LEN + len);
            out.resize(crate::CODEC_HEADER_LEN, 0);
            out.extend_from_slice(&self.bitstream_buf[offset..offset + len]);
            // Trust `MFX_FRAMETYPE_P` to skip full-bitstream Annex-B NAL scanning (which allocates
            // 2 temporary Vecs) on steady-state P-frames; fall back to NAL scan only when the
            // driver leaves FrameType unspecified (0).
            let is_kf = if (bs.FrameType & (MFX_FRAMETYPE_IDR | MFX_FRAMETYPE_I)) != 0 {
                true
            } else if (bs.FrameType & MFX_FRAMETYPE_P) != 0 {
                false
            } else {
                is_annexb_keyframe(&out[crate::CODEC_HEADER_LEN..], self.codec)
            };
            if is_kf {
                let inband_hdrs =
                    extract_parameter_sets_from_annexb(&out[crate::CODEC_HEADER_LEN..], self.codec);
                if self.cached_headers.is_empty() && !inband_hdrs.is_empty() {
                    self.cached_headers = inband_hdrs;
                } else {
                    ensure_keyframe_parameter_sets_prefixed(&mut out, &self.cached_headers, self.codec);
                }
                if !self.vui_logged && self.codec == VideoCodec::Hevc {
                    self.vui_logged = true;
                    log_hevc_vui_telemetry(
                        "Intel",
                        "oneVPL",
                        &self.gpu_name,
                        self.device_id,
                        &out[crate::CODEC_HEADER_LEN..],
                    );
                }
            }
            return Ok(Some((out, is_kf)));
        }
    }

    pub fn encode_dxgi_surface(
        &mut self,
        nv12_tex: &ID3D11Texture2D,
        force_idr: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        self.pending_force_idr |= force_idr;
        let tag_idr = self.pending_force_idr;

        let mut src_desc = D3D11_TEXTURE2D_DESC::default();
        unsafe {
            nv12_tex.GetDesc(&mut src_desc);
        }

        let can_direct_zero_copy = !self.force_vram_ring
            && src_desc.Width >= u32::from(self.surf_w)
            && src_desc.Height >= u32::from(self.surf_h)
            && (src_desc.BindFlags & self.required_bind) == self.required_bind;

        if can_direct_zero_copy {
            {
                let _lock = D3d11MtGuard::acquire(self.multithread.as_ref());
                unsafe {
                    self.imm_context.Flush();
                }
            }
            let direct_mid = self.alloc_state.set_external_direct(nv12_tex.clone());
            let direct_res = unsafe { self.submit_with_mid(direct_mid, tag_idr) };
            self.alloc_state.clear_external_direct();
            match direct_res {
                Ok(pkt) => {
                    self.frame_order = self.frame_order.wrapping_add(1);
                    if pkt.is_some() && tag_idr {
                        self.pending_force_idr = false;
                    }
                    return Ok(pkt);
                }
                Err(sts) => {
                    tracing::debug!(
                        "Intel VPL direct surface bind rejected (sts={sts}); switching to 0.1ms GPU VRAM ring"
                    );
                    self.force_vram_ring = true;
                }
            }
        }

        let ring_mid = self.copy_to_vram_ring(nv12_tex, &src_desc)?;
        match unsafe { self.submit_with_mid(ring_mid, tag_idr) } {
            Ok(pkt) => {
                self.frame_order = self.frame_order.wrapping_add(1);
                if pkt.is_some() && tag_idr {
                    self.pending_force_idr = false;
                }
                Ok(pkt)
            }
            Err(sts) => Err(format!(
                "Intel VPL EncodeFrameAsync({} {}x{}) failed: sts={sts}",
                self.codec.label(),
                self.width,
                self.height
            )),
        }
    }
}

/// Writes one S0 telemetry record for an encoded HEVC IDR's SPS VUI.
fn log_hevc_vui_telemetry(
    vendor: &str,
    encoder: &str,
    gpu: &str,
    device_id: u32,
    annexb: &[u8],
) {
    match crate::hevc_sps::parse_hevc_sps_vui(annexb) {
        Some(vui) => tracing::info!(
            target: "aether_host::telemetry",
            vendor = %vendor,
            encoder = %encoder,
            gpu = %gpu,
            device_id = %format!("0x{device_id:04X}"),
            chroma_format_idc = vui.chroma_format_idc,
            video_full_range_flag = ?vui.video_full_range_flag,
            matrix_coeffs = ?vui.matrix_coeffs,
            "encoded HEVC SPS VUI"
        ),
        None => tracing::warn!(
            target: "aether_host::telemetry",
            vendor = %vendor,
            encoder = %encoder,
            gpu = %gpu,
            device_id = %format!("0x{device_id:04X}"),
            "failed to parse HEVC SPS VUI from first IDR"
        ),
    }
}

/// Result of the one-shot Intel VPL HEVC 4:4:4 encode probe (P1).
///
/// The probe is deliberately telemetry-only. It does not change encoder open parameters or feed
/// the 4:4:4 negotiation path.
#[derive(Debug, Clone)]
pub struct VplHevc444Probe {
    pub device_id: u32,
    pub driver_version: u64,
    pub gpu_name: String,
    pub query_sts: Option<i32>,
    pub init_sts: Option<i32>,
    pub encoded: bool,
    pub supported: bool,
    pub chroma_format_idc: Option<u8>,
    pub video_full_range_flag: Option<bool>,
    pub matrix_coeffs: Option<u8>,
    pub error: Option<String>,
}

impl VplEncoder {
    /// Probes HEVC RExt 4:4:4 encoding with RGB4 input on `device`.
    ///
    /// Sequence: `MFXVideoENCODE_Query` at 256x256 -> `MFXVideoENCODE_Init` -> encode one
    /// synthetic BGRA frame -> parse the emitted SPS and require `chroma_format_idc == 3`.
    /// Results (including failures) are cached per `(DeviceId, WDDM UMD driver version)` so a
    /// physical GPU is probed at most once per driver install, not once per session.
    pub fn probe_hevc_444_on_device(device: &ID3D11Device) -> VplHevc444Probe {
        let (device_id, dxgi_idx, gpu_name) = match inspect_intel_d3d11_device(device) {
            Ok(found) => found,
            Err(err) => {
                return VplHevc444Probe {
                    device_id: 0,
                    driver_version: 0,
                    gpu_name: String::new(),
                    query_sts: None,
                    init_sts: None,
                    encoded: false,
                    supported: false,
                    chroma_format_idc: None,
                    video_full_range_flag: None,
                    matrix_coeffs: None,
                    error: Some(err),
                };
            }
        };
        let driver_version = intel_driver_version_for_device(device);
        let key = (device_id, driver_version);

        static CACHE: OnceLock<Mutex<HashMap<(u32, u64), VplHevc444Probe>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(cached) = cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .cloned()
        {
            return cached;
        }

        let probe = unsafe {
            Self::run_hevc_444_encode_probe(
                device,
                dxgi_idx,
                device_id,
                driver_version,
                gpu_name,
            )
        };
        cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key, probe.clone());

        tracing::info!(
            target: "aether_host::telemetry",
            vendor = %"Intel",
            encoder = %"oneVPL",
            probe = %"hevc_444_encode",
            gpu = %probe.gpu_name,
            device_id = %format!("0x{:04X}", probe.device_id),
            driver_version = probe.driver_version,
            query_sts = ?probe.query_sts,
            init_sts = ?probe.init_sts,
            encoded = probe.encoded,
            supported = probe.supported,
            chroma_format_idc = ?probe.chroma_format_idc,
            video_full_range_flag = ?probe.video_full_range_flag,
            matrix_coeffs = ?probe.matrix_coeffs,
            error = ?probe.error,
            "Intel VPL HEVC 4:4:4 encode capability probe"
        );
        probe
    }

    /// Convenience wrapper for callers that only need a yes/no answer (mirrors
    /// `NvencEncoder::supports_hevc_yuv444_on_device`). Telemetry is still emitted by
    /// [`Self::probe_hevc_444_on_device`].
    #[allow(dead_code)]
    pub fn supports_hevc_444_on_device(device: &ID3D11Device) -> Result<(), String> {
        let probe = Self::probe_hevc_444_on_device(device);
        if probe.supported {
            Ok(())
        } else {
            Err(probe
                .error
                .unwrap_or_else(|| "Intel VPL HEVC 4:4:4 encode probe failed".into()))
        }
    }

    unsafe fn run_hevc_444_encode_probe(
        device: &ID3D11Device,
        dxgi_idx: u32,
        device_id: u32,
        driver_version: u64,
        gpu_name: String,
    ) -> VplHevc444Probe {
        let mut probe = VplHevc444Probe {
            device_id,
            driver_version,
            gpu_name,
            query_sts: None,
            init_sts: None,
            encoded: false,
            supported: false,
            chroma_format_idc: None,
            video_full_range_flag: None,
            matrix_coeffs: None,
            error: None,
        };

        let lib = match VplLibrary::load_for_device(Some(device_id)) {
            Ok(lib) => lib,
            Err(err) => {
                probe.error = Some(err);
                return probe;
            }
        };
        let session = match lib.create_d3d11_session(dxgi_idx) {
            Ok(session) => session,
            Err(err) => {
                probe.error = Some(err);
                return probe;
            }
        };
        let mut encoder_open = false;
        let mut alloc_state = D3d11FrameAllocatorState::new(device.clone());
        let mut ffi_allocator =
            Box::new(D3d11FrameAllocatorState::build_ffi_allocator(&mut alloc_state));

        // The closure keeps every early return ahead of the common session cleanup below.
        (|| {
            if let Ok(mt) = device.cast::<ID3D11Multithread>() {
                let _ = mt.SetMultithreadProtected(BOOL(1));
            }
            let set_hdl =
                (lib.MFXVideoCORE_SetHandle)(session, MFX_HANDLE_D3D11_DEVICE, device.as_raw());
            if set_hdl < MFX_ERR_NONE {
                probe.error = Some(format!(
                    "MFXVideoCORE_SetHandle(D3D11) failed: sts={set_hdl}"
                ));
                return;
            }

            let set_alloc =
                (lib.MFXVideoCORE_SetFrameAllocator)(session, &mut *ffi_allocator);
            if set_alloc < MFX_ERR_NONE {
                probe.error = Some(format!(
                    "MFXVideoCORE_SetFrameAllocator failed: sts={set_alloc}"
                ));
                return;
            }

            let mut vsi = mfxExtVideoSignalInfo::default();
            let mut co2 = mfxExtCodingOption2::default();
            co2.RepeatPPS = MFX_CODINGOPTION_ON;
            let mut ext_ptrs: Vec<*mut mfxExtBuffer> = vec![
                (&mut vsi as *mut mfxExtVideoSignalInfo) as *mut mfxExtBuffer,
                (&mut co2 as *mut mfxExtCodingOption2) as *mut mfxExtBuffer,
            ];
            let mut par = mfxVideoParam::default();
            par.AsyncDepth = 1;
            par.IOPattern = MFX_IOPATTERN_IN_VIDEO_MEMORY;
            par.ExtParam = ext_ptrs.as_mut_ptr();
            par.NumExtParam = ext_ptrs.len() as u16;
            let ext_param = par.ExtParam;
            let ext_count = par.NumExtParam;
            {
                let info = &mut par.u.mfx;
                info.LowPower = MFX_CODINGOPTION_ON; // VDEnc is the only Intel path with 4:4:4.
                info.CodecId = MFX_CODEC_HEVC;
                info.CodecProfile = MFX_PROFILE_HEVC_REXT;
                info.TargetUsageOrDecodedOrder = MFX_TARGETUSAGE_BEST_SPEED;
                info.GopPicSize = 1;
                info.GopRefDist = 1;
                info.GopOptFlag = MFX_GOP_CLOSED | MFX_GOP_STRICT;
                info.IdrInterval = 1;
                info.RateControlMethod = MFX_RATECONTROL_CBR;
                info.NumRefFrame = 1;
                fill_rate_control_kbps_fixed_mult(info, 12_000, 12_000, 1_024, 4, None);
                info.FrameInfo.FourCC = MFX_FOURCC_RGB4;
                info.FrameInfo.ChromaFormat = MFX_CHROMAFORMAT_YUV444;
                info.FrameInfo.PicStruct = MFX_PICSTRUCT_PROGRESSIVE;
                info.FrameInfo.Width = 256;
                info.FrameInfo.Height = 256;
                info.FrameInfo.CropW = 256;
                info.FrameInfo.CropH = 256;
                info.FrameInfo.FrameRateExtN = 60;
                info.FrameInfo.FrameRateExtD = 1;
                info.FrameInfo.AspectRatioW = 1;
                info.FrameInfo.AspectRatioH = 1;
            }

            let mut query_out = par;
            let query_sts =
                (lib.MFXVideoENCODE_Query)(session, &mut par, &mut query_out);
            probe.query_sts = Some(query_sts);
            if query_sts < MFX_ERR_NONE {
                probe.error = Some(format!(
                    "MFXVideoENCODE_Query(HEVC REXT 4:4:4 RGB4) failed: sts={query_sts}"
                ));
                return;
            }
            // Keep our VSI/RepeatPPS buffers attached even if Query normalized other fields
            // into 4:2:0.
            let mut init_par = query_out;
            init_par.ExtParam = ext_param;
            init_par.NumExtParam = ext_count;

            let mut iosurf_req = mfxFrameAllocRequest::default();
            let qios_sts =
                (lib.MFXVideoENCODE_QueryIOSurf)(session, &mut init_par, &mut iosurf_req);
            let bind_flags = if qios_sts >= MFX_ERR_NONE
                && (iosurf_req.Type & MFX_MEMTYPE_VIDEO_MEMORY_PROCESSOR_TARGET) != 0
            {
                D3D11_BIND_RENDER_TARGET.0 as u32
            } else {
                D3D11_BIND_DECODER.0 as u32
            };
            // Match the driver's requested input surface size (normally 256x256) while keeping
            // CropW/CropH at the logical 256x256 probe frame.
            let surf_w = if qios_sts >= MFX_ERR_NONE {
                256u32.max(u32::from(iosurf_req.Info.Width)).min(1024)
            } else {
                256
            };
            let surf_h = if qios_sts >= MFX_ERR_NONE {
                256u32.max(u32::from(iosurf_req.Info.Height)).min(1024)
            } else {
                256
            };
            init_par.u.mfx.FrameInfo.Width = surf_w as u16;
            init_par.u.mfx.FrameInfo.Height = surf_h as u16;

            let init_sts = (lib.MFXVideoENCODE_Init)(session, &mut init_par);
            probe.init_sts = Some(init_sts);
            if init_sts < MFX_ERR_NONE {
                probe.error = Some(format!(
                    "MFXVideoENCODE_Init(HEVC REXT 4:4:4 RGB4 256x256) failed: sts={init_sts}"
                ));
                return;
            }
            encoder_open = true;

            // Read back the driver-normalized frame info so the synthetic surface matches
            // exactly what `MFXVideoENCODE_Init` accepted (same approach as `new_d3d11`).
            let mut actual = init_par;
            let mut actual_vsi = mfxExtVideoSignalInfo::default();
            let mut actual_co2 = mfxExtCodingOption2::default();
            let mut actual_exts: Vec<*mut mfxExtBuffer> = vec![
                (&mut actual_vsi as *mut mfxExtVideoSignalInfo) as *mut mfxExtBuffer,
                (&mut actual_co2 as *mut mfxExtCodingOption2) as *mut mfxExtBuffer,
            ];
            actual.ExtParam = actual_exts.as_mut_ptr();
            actual.NumExtParam = actual_exts.len() as u16;
            let mut surface_info = init_par.u.mfx.FrameInfo;
            if (lib.MFXVideoENCODE_GetVideoParam)(session, &mut actual) >= MFX_ERR_NONE
                && actual.u.mfx.FrameInfo.Width != 0
                && actual.u.mfx.FrameInfo.Height != 0
            {
                surface_info = actual.u.mfx.FrameInfo;
            }

            // Synthetic BGRA gradient. Its content is irrelevant to the SPS check, but it must be
            // a real encodable surface so the driver actually emits an HEVC bitstream.
            let tex_w = u32::from(surface_info.Width).max(256).min(1024);
            let tex_h = u32::from(surface_info.Height).max(256).min(1024);
            let mut bgra = vec![0u8; tex_w as usize * tex_h as usize * 4];
            for y in 0..tex_h as usize {
                for x in 0..tex_w as usize {
                    let i = (y * tex_w as usize + x) * 4;
                    bgra[i] = x as u8;
                    bgra[i + 1] = y as u8;
                    bgra[i + 2] = (x ^ y) as u8;
                    bgra[i + 3] = 0xFF;
                }
            }
            let desc = D3D11_TEXTURE2D_DESC {
                Width: tex_w,
                Height: tex_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: bind_flags,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let initial = D3D11_SUBRESOURCE_DATA {
                pSysMem: bgra.as_ptr() as *const std::ffi::c_void,
                SysMemPitch: tex_w * 4,
                SysMemSlicePitch: 0,
            };
            let mut tex: Option<ID3D11Texture2D> = None;
            if device
                .CreateTexture2D(&desc, Some(&initial), Some(&mut tex))
                .is_err()
            {
                probe.error = Some("CreateTexture2D(BGRA probe surface) failed".into());
                return;
            }
            let Some(tex) = tex else {
                probe.error = Some("CreateTexture2D(BGRA probe surface) returned no texture".into());
                return;
            };
            let mid = alloc_state.register_texture(tex);

            let mut bs_buf = vec![0u8; 2 * 1024 * 1024];
            let mut bs = mfxBitstream::default();
            bs.CodecId = MFX_CODEC_HEVC;
            bs.Data = bs_buf.as_mut_ptr();
            bs.MaxLength = bs_buf.len() as u32;

            let mut surf = mfxFrameSurface1::default();
            surf.Info = surface_info;
            surf.Data.MemId = mid;
            surf.Data.FrameOrder = 0;
            surf.Data.TimeStamp = 0;

            let mut ctrl = mfxEncodeCtrl::default();
            ctrl.FrameType = MFX_FRAMETYPE_I | MFX_FRAMETYPE_REF | MFX_FRAMETYPE_IDR;
            let mut syncp: mfxSyncPoint = std::ptr::null_mut();
            let mut encoded: Option<Vec<u8>> = None;
            let mut last_sts = MFX_ERR_NONE;

            for _ in 0..8 {
                let sts = (lib.MFXVideoENCODE_EncodeFrameAsync)(
                    session,
                    &mut ctrl,
                    &mut surf,
                    &mut bs,
                    &mut syncp,
                );
                if sts == MFX_WRN_DEVICE_BUSY {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                if sts == MFX_ERR_MORE_DATA && syncp.is_null() {
                    last_sts = sts;
                    break;
                }
                if sts < MFX_ERR_NONE {
                    last_sts = sts;
                    probe.error = Some(format!(
                        "MFXVideoENCODE_EncodeFrameAsync failed: sts={sts}"
                    ));
                    break;
                }
                if syncp.is_null() {
                    continue;
                }

                let sync_deadline = Instant::now() + Duration::from_millis(1500);
                let mut sync_failed = false;
                loop {
                    let sync_sts =
                        (lib.MFXVideoCORE_SyncOperation)(session, syncp, 50);
                    if sync_sts == MFX_WRN_IN_EXECUTION {
                        if Instant::now() >= sync_deadline {
                            probe.error = Some("MFXVideoCORE_SyncOperation timed out".into());
                            sync_failed = true;
                            break;
                        }
                        continue;
                    }
                    if sync_sts < MFX_ERR_NONE {
                        last_sts = sync_sts;
                        probe.error = Some(format!(
                            "MFXVideoCORE_SyncOperation failed: sts={sync_sts}"
                        ));
                        sync_failed = true;
                        break;
                    }
                    break;
                }
                if sync_failed {
                    break;
                }

                let offset = bs.DataOffset as usize;
                let len = bs.DataLength as usize;
                if len > 0 && offset.saturating_add(len) <= bs_buf.len() {
                    encoded = Some(bs_buf[offset..offset + len].to_vec());
                    break;
                }
                last_sts = MFX_ERR_MORE_DATA;
            }

            if let Some(bitstream) = encoded {
                probe.encoded = true;
                match crate::hevc_sps::parse_hevc_sps_vui(&bitstream) {
                    Some(vui) => {
                        probe.chroma_format_idc = Some(vui.chroma_format_idc);
                        probe.video_full_range_flag = vui.video_full_range_flag;
                        probe.matrix_coeffs = vui.matrix_coeffs;
                        if vui.chroma_format_idc == 3 {
                            probe.supported = true;
                        } else {
                            probe.error = Some(format!(
                                "encoded SPS chroma_format_idc={} (expected 3 for 4:4:4)",
                                vui.chroma_format_idc
                            ));
                        }
                    }
                    None => {
                        probe.error =
                            Some("encoded bitstream has no parseable HEVC SPS".into());
                    }
                }
            } else if probe.error.is_none() {
                probe.error = Some(format!(
                    "HEVC encoder produced no output (last sts={last_sts})"
                ));
            }
        })();

        if encoder_open {
            let _ = (lib.MFXVideoENCODE_Close)(session);
        }
        let _ = (lib.MFXClose)(session);
        // Close/Free may still touch allocator callbacks, so release allocator state only after
        // the session is gone.
        drop(ffi_allocator);
        drop(alloc_state);
        probe
    }
}

/// Pure-Rust Intel® oneVPL / Media SDK hardware H.265 (HEVC) & H.264 decoder.
///
/// Works out-of-the-box on any Intel iGPU / dGPU (`0x8086`) with standard Windows graphics drivers
/// — does NOT require Microsoft Store "HEVC Video Extensions".
pub struct VplDecoder {
    lib: VplLibrary,
    session: mfxSession,
    _device: ID3D11Device,
    codec: VideoCodec,
    decoder_open: bool,
    surface_pool: Vec<mfxFrameSurface1>,
    surface_storage: Vec<Vec<u8>>,
    surface_luma_bytes: usize,
    surface_total_bytes: usize,
    stream_buf: Vec<u8>,
    init_dims: (u16, u16),
    stream_dims: (u32, u32),
    verified_good_frames: u32,
    label: String,
}

unsafe impl Send for VplDecoder {}

impl Drop for VplDecoder {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                if self.decoder_open {
                    let _ = (self.lib.MFXVideoDECODE_Close)(self.session);
                    self.decoder_open = false;
                }
                let _ = (self.lib.MFXClose)(self.session);
                self.session = std::ptr::null_mut();
            }
        }
    }
}

impl VplDecoder {
    /// Probes whether the local Intel GPU hardware supports HEVC (`MFX_CODEC_HEVC`) decoding.
    pub fn hevc_available() -> bool {
        static AVAIL: OnceLock<bool> = OnceLock::new();
        *AVAIL.get_or_init(|| Self::probe_codec_hardware(VideoCodec::Hevc))
    }

    /// Probes whether the local Intel GPU hardware supports AV1 (`MFX_CODEC_AV1`) decoding.
    pub fn av1_available() -> bool {
        static AVAIL: OnceLock<bool> = OnceLock::new();
        *AVAIL.get_or_init(|| Self::probe_codec_hardware(VideoCodec::Av1))
    }

    /// Telemetry-only probe for HEVC RExt 4:4:4 decoding with AYUV output.
    ///
    /// This calls `MFXVideoDECODE_Query` with `MFX_PROFILE_HEVC_REXT`, `MFX_CHROMAFORMAT_YUV444`
    /// and `MFX_FOURCC_AYUV`. It does not touch `init_from_header`, which intentionally keeps
    /// forcing NV12/4:2:0 until the real 4:4:4 decode path lands (P3). The result is cached once
    /// per process so the query is not repeated for every session.
    #[allow(dead_code)]
    pub fn hevc_444_available() -> bool {
        static AVAIL_444: OnceLock<bool> = OnceLock::new();
        *AVAIL_444.get_or_init(Self::probe_hevc_444_hardware)
    }

    fn probe_hevc_444_hardware() -> bool {
        let Ok(dec) = Self::new(VideoCodec::Hevc) else {
            tracing::info!(
                target: "aether_viewer::telemetry",
                vendor = %"Intel",
                decoder = %"oneVPL",
                probe = %"hevc_444_decode",
                supported = false,
                error = %"Intel VPL decoder unavailable",
                "Intel VPL HEVC 4:4:4 decode capability probe"
            );
            return false;
        };
        let (device_id, _dxgi_idx, gpu_name) =
            inspect_intel_d3d11_device(&dec._device).unwrap_or((0, 0, String::new()));
        let driver_version = intel_driver_version_for_device(&dec._device);
        unsafe {
            let mut query_in = mfxVideoParam::default();
            query_in.AsyncDepth = 1;
            query_in.IOPattern = MFX_IOPATTERN_OUT_SYSTEM_MEMORY;
            query_in.u.mfx.CodecId = MFX_CODEC_HEVC;
            query_in.u.mfx.CodecProfile = MFX_PROFILE_HEVC_REXT;
            query_in.u.mfx.FrameInfo.FourCC = MFX_FOURCC_AYUV;
            query_in.u.mfx.FrameInfo.ChromaFormat = MFX_CHROMAFORMAT_YUV444;
            query_in.u.mfx.FrameInfo.PicStruct = MFX_PICSTRUCT_PROGRESSIVE;
            query_in.u.mfx.FrameInfo.Width = 256;
            query_in.u.mfx.FrameInfo.Height = 256;
            query_in.u.mfx.FrameInfo.CropW = 256;
            query_in.u.mfx.FrameInfo.CropH = 256;
            query_in.u.mfx.FrameInfo.FrameRateExtN = 60;
            query_in.u.mfx.FrameInfo.FrameRateExtD = 1;

            let mut query_out = query_in;
            let sts = (dec.lib.MFXVideoDECODE_Query)(dec.session, &mut query_in, &mut query_out);
            let supported = sts >= MFX_ERR_NONE;
            tracing::info!(
                target: "aether_viewer::telemetry",
                vendor = %"Intel",
                decoder = %"oneVPL",
                probe = %"hevc_444_decode",
                gpu = %gpu_name,
                device_id = %format!("0x{device_id:04X}"),
                driver_version,
                query_sts = sts,
                supported,
                requested_profile = %"HEVC_REXT",
                requested_fourcc = %"AYUV",
                requested_chroma_format_idc = 3,
                "Intel VPL HEVC 4:4:4 decode capability probe"
            );
            supported
        }
    }

    fn probe_codec_hardware(codec: VideoCodec) -> bool {
        let Ok(dec) = Self::new(codec) else {
            return false;
        };
        unsafe {
            let mut query_in = mfxVideoParam::default();
            query_in.AsyncDepth = 1;
            query_in.IOPattern = MFX_IOPATTERN_OUT_SYSTEM_MEMORY;
            query_in.u.mfx.CodecId = match codec {
                VideoCodec::Av1 => MFX_CODEC_AV1,
                VideoCodec::Hevc => MFX_CODEC_HEVC,
                VideoCodec::H264 => MFX_CODEC_AVC,
            };
            query_in.u.mfx.CodecProfile = match codec {
                VideoCodec::Av1 => MFX_PROFILE_AV1_MAIN,
                VideoCodec::Hevc => MFX_PROFILE_HEVC_MAIN,
                VideoCodec::H264 => MFX_PROFILE_AVC_HIGH,
            };
            query_in.u.mfx.FrameInfo.FourCC = MFX_FOURCC_NV12;
            query_in.u.mfx.FrameInfo.ChromaFormat = MFX_CHROMAFORMAT_YUV420;
            query_in.u.mfx.FrameInfo.PicStruct = MFX_PICSTRUCT_PROGRESSIVE;
            query_in.u.mfx.FrameInfo.Width = 1920;
            query_in.u.mfx.FrameInfo.Height = 1088;
            query_in.u.mfx.FrameInfo.CropW = 1920;
            query_in.u.mfx.FrameInfo.CropH = 1080;
            query_in.u.mfx.FrameInfo.FrameRateExtN = 60;
            query_in.u.mfx.FrameInfo.FrameRateExtD = 1;

            let mut query_out = query_in;
            let sts = (dec.lib.MFXVideoDECODE_Query)(dec.session, &mut query_in, &mut query_out);
            sts >= MFX_ERR_NONE
        }
    }

    pub fn new(codec: VideoCodec) -> Result<Self, String> {
        let intel = find_intel_adapter_for_luid(None)?;
        let lib = VplLibrary::load_for_device(Some(intel.device_id))?;

        unsafe {
            let base_adapter: IDXGIAdapter = intel
                .adapter
                .cast()
                .map_err(|e| format!("IDXGIAdapter1->IDXGIAdapter failed: {e}"))?;
            let mut device_opt: Option<ID3D11Device> = None;
            let flags = D3D11_CREATE_DEVICE_FLAG(
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT.0 | D3D11_CREATE_DEVICE_BGRA_SUPPORT.0,
            );
            D3D11CreateDevice(
                Some(&base_adapter),
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                flags,
                Some(&[D3D_FEATURE_LEVEL_11_0]),
                D3D11_SDK_VERSION,
                Some(&mut device_opt),
                None,
                None,
            )
            .map_err(|e| format!("D3D11CreateDevice(Intel VPL decode) failed: {e}"))?;
            let device = device_opt.ok_or("Intel VPL decode D3D11Device is None")?;
            if let Ok(mt) = device.cast::<ID3D11Multithread>() {
                let _ = mt.SetMultithreadProtected(BOOL(1));
            }

            let session = lib.create_d3d11_session(intel.dxgi_index)?;
            let hdl_sts = (lib.MFXVideoCORE_SetHandle)(
                session,
                MFX_HANDLE_D3D11_DEVICE,
                device.as_raw(),
            );
            if hdl_sts < MFX_ERR_NONE {
                let _ = (lib.MFXClose)(session);
                return Err(format!(
                    "VplDecoder MFXVideoCORE_SetHandle(D3D11) failed: sts={hdl_sts}"
                ));
            }

            let short_gpu = if intel.description.is_empty() {
                "Intel".to_string()
            } else {
                intel.description
            };
            let label = format!("Intel oneVPL Direct ({short_gpu}, {} HW)", codec.label());

            Ok(Self {
                lib,
                session,
                _device: device,
                codec,
                decoder_open: false,
                surface_pool: Vec::new(),
                surface_storage: Vec::new(),
                surface_luma_bytes: 0,
                surface_total_bytes: 0,
                stream_buf: Vec::with_capacity(512 * 1024),
                init_dims: (0, 0),
                stream_dims: (0, 0),
                verified_good_frames: 0,
                label,
            })
        }
    }

    pub fn name(&self) -> &str {
        &self.label
    }

    unsafe fn init_from_header(&mut self, req_w: u32, req_h: u32) -> Result<(), String> {
        if self.decoder_open {
            let _ = (self.lib.MFXVideoDECODE_Close)(self.session);
            self.decoder_open = false;
        }

        let codec_id = match self.codec {
            VideoCodec::Av1 => MFX_CODEC_AV1,
            VideoCodec::Hevc => MFX_CODEC_HEVC,
            VideoCodec::H264 => MFX_CODEC_AVC,
        };

        let mut bs = mfxBitstream::default();
        bs.CodecId = codec_id;
        bs.Data = self.stream_buf.as_mut_ptr();
        bs.DataOffset = 0;
        bs.DataLength = self.stream_buf.len() as u32;
        bs.MaxLength = self.stream_buf.len() as u32;
        bs.DataFlag = MFX_BITSTREAM_COMPLETE_FRAME;

        let mut par = mfxVideoParam::default();
        par.u.mfx.CodecId = codec_id;
        par.IOPattern = MFX_IOPATTERN_OUT_SYSTEM_MEMORY;

        let hdr_sts = (self.lib.MFXVideoDECODE_DecodeHeader)(self.session, &mut bs, &mut par);
        if hdr_sts < MFX_ERR_NONE {
            return Err(format!(
                "VplDecoder DecodeHeader({}) failed: sts={hdr_sts}",
                self.codec.label()
            ));
        }

        let min_surf_w = match self.codec {
            VideoCodec::Av1 | VideoCodec::Hevc => align32(req_w.max(16)),
            VideoCodec::H264 => align16(req_w.max(16)),
        };
        let min_surf_h = match self.codec {
            VideoCodec::Av1 | VideoCodec::Hevc => align32(req_h.max(16)),
            VideoCodec::H264 => align16(req_h.max(16)),
        };
        par.AsyncDepth = 1;
        par.IOPattern = MFX_IOPATTERN_OUT_SYSTEM_MEMORY;
        par.u.mfx.FrameInfo.FourCC = MFX_FOURCC_NV12;
        par.u.mfx.FrameInfo.ChromaFormat = MFX_CHROMAFORMAT_YUV420;
        if par.u.mfx.FrameInfo.Width < min_surf_w {
            par.u.mfx.FrameInfo.Width = min_surf_w;
        }
        if par.u.mfx.FrameInfo.Height < min_surf_h {
            par.u.mfx.FrameInfo.Height = min_surf_h;
        }
        if par.u.mfx.FrameInfo.CropW < 2 && req_w >= 2 {
            par.u.mfx.FrameInfo.CropW = req_w as u16;
        }
        if par.u.mfx.FrameInfo.CropH < 2 && req_h >= 2 {
            par.u.mfx.FrameInfo.CropH = req_h as u16;
        }

        // Request immediate 1-in-1-out output (`DecodedOrder = 1` at offset 110, plus
        // `MaxDecFrameBuffering = 1` at `IdrInterval` union offset 118 per Intel `mfxstructures.h`),
        // falling back cleanly in stages if the HEVC driver rejects either hint.
        let saved_max_dec_buf = par.u.mfx.IdrInterval;
        let candidates = [(1u16, 1u16), (0u16, 1u16), (0u16, saved_max_dec_buf)];
        let mut req = mfxFrameAllocRequest::default();
        let mut last_q_sts = MFX_ERR_NONE;
        let mut chosen_idx = candidates.len() - 1;
        for (idx, &(dec_order, max_buf)) in candidates.iter().enumerate() {
            par.u.mfx.TargetUsageOrDecodedOrder = dec_order;
            par.u.mfx.IdrInterval = max_buf;
            last_q_sts = (self.lib.MFXVideoDECODE_QueryIOSurf)(self.session, &mut par, &mut req);
            if last_q_sts >= MFX_ERR_NONE {
                chosen_idx = idx;
                break;
            }
        }
        if last_q_sts < MFX_ERR_NONE {
            return Err(format!("VplDecoder QueryIOSurf failed: sts={last_q_sts}"));
        }

        let mut init_sts = MFX_ERR_NONE;
        for &(dec_order, max_buf) in &candidates[chosen_idx..] {
            par.u.mfx.TargetUsageOrDecodedOrder = dec_order;
            par.u.mfx.IdrInterval = max_buf;
            init_sts = (self.lib.MFXVideoDECODE_Init)(self.session, &mut par);
            if init_sts >= MFX_ERR_NONE {
                break;
            }
        }
        if init_sts < MFX_ERR_NONE {
            return Err(format!("VplDecoder Init failed: sts={init_sts}"));
        }

        let surf_w = par
            .u
            .mfx
            .FrameInfo
            .Width
            .max(req.Info.Width)
            .max(min_surf_w)
            .max(16);
        let surf_h = par
            .u
            .mfx
            .FrameInfo
            .Height
            .max(req.Info.Height)
            .max(min_surf_h)
            .max(16);
        let pitch = ((usize::from(surf_w) + 63) & !63).max(64);
        let luma_bytes = pitch * usize::from(surf_h);
        let total_bytes = luma_bytes + pitch * (usize::from(surf_h) / 2);
        let num_surfaces = (req.NumFrameSuggested.max(req.NumFrameMin).max(6) + 2) as usize;

        let mut surf_info = par.u.mfx.FrameInfo;
        surf_info.Width = surf_w;
        surf_info.Height = surf_h;

        // Hold previous system-memory backing buffers alive until AFTER the new pool is allocated
        // so new heap addresses never alias freed addresses still cached inside Intel `vpl-gpu-rt`
        // `CmCopyWrapper` (`DeviceCopy = MFX_GPUCOPY_ON`, `vpl-gpu-rt` Issue #393).
        let _old_surface_storage = std::mem::take(&mut self.surface_storage);
        self.surface_pool.clear();
        for _ in 0..num_surfaces {
            // Intel `DeviceCopy = MFX_GPUCOPY_ON` / `GPUCopy = MFX_GPUCOPY_ON` requires 64-byte
            // aligned continuous planar system-memory surfaces; unaligned buffers fall back to
            // uncached CPU WC aperture reads (~10-13 ms/frame at 2880x1920).
            let mut buf = vec![0u8; total_bytes + 64];
            let raw_addr = buf.as_mut_ptr() as usize;
            let align_pad = (64 - (raw_addr & 63)) & 63;
            let base_ptr = buf.as_mut_ptr().add(align_pad);
            let mut surf = mfxFrameSurface1::default();
            surf.Info = surf_info;
            surf.Data.Y = base_ptr;
            surf.Data.UV = base_ptr.add(luma_bytes);
            surf.Data.PitchLow = (pitch & 0xFFFF) as u16;
            surf.Data.PitchHigh = ((pitch >> 16) & 0xFFFF) as u16;
            self.surface_storage.push(buf);
            self.surface_pool.push(surf);
        }

        self.surface_luma_bytes = luma_bytes;
        self.surface_total_bytes = total_bytes;
        self.init_dims = (surf_w, surf_h);
        self.stream_dims = (req_w, req_h);
        self.verified_good_frames = 0;
        self.decoder_open = true;
        Ok(())
    }

    fn find_free_surface_idx(&self) -> Option<usize> {
        self.surface_pool.iter().position(|s| s.Data.Locked == 0)
    }

    unsafe fn extract_nv12_planes(
        surf: *const mfxFrameSurface1,
        luma_cap: usize,
        total_cap: usize,
        req_w: u32,
        req_h: u32,
        bt709: bool,
        check_zero_canary: bool,
        reuse: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        if surf.is_null() {
            return Ok(None);
        }
        let s = &*surf;
        if s.Data.Y.is_null() || s.Data.UV.is_null() {
            return Ok(None);
        }
        let pitch = (usize::from(s.Data.PitchHigh) << 16) | usize::from(s.Data.PitchLow);
        let surf_w = usize::from(s.Info.Width);
        let surf_h = usize::from(s.Info.Height);
        // Never read a stale pre-resize surface whose backing allocation is smaller than the stream.
        if (req_w >= 2 && surf_w + 32 < req_w as usize)
            || (req_h >= 2 && surf_h + 32 < req_h as usize)
        {
            return Ok(None);
        }
        let crop_w = if s.Info.CropW >= 2 {
            usize::from(s.Info.CropW)
        } else {
            surf_w
        };
        let crop_h = if s.Info.CropH >= 2 {
            usize::from(s.Info.CropH)
        } else {
            surf_h
        };
        let w = (if req_w >= 2 {
            (req_w as usize).min(crop_w)
        } else {
            crop_w
        } & !1)
            .max(2);
        let h = (if req_h >= 2 {
            (req_h as usize).min(crop_h)
        } else {
            crop_h
        } & !1)
            .max(2);
        if pitch < w {
            return Ok(None);
        }

        let crop_x = usize::from(s.Info.CropX) & !1;
        let crop_y = usize::from(s.Info.CropY) & !1;
        let uv_h = h / 2;

        let y_start = crop_y * pitch + crop_x;
        let uv_start = (crop_y / 2) * pitch + crop_x;
        let y_bytes = (h - 1) * pitch + w;
        let uv_bytes = uv_h.saturating_sub(1) * pitch + w;
        let uv_cap = total_cap.saturating_sub(luma_cap);
        if luma_cap > 0
            && (y_start.saturating_add(y_bytes) > luma_cap
                || uv_start.saturating_add(uv_bytes) > uv_cap)
        {
            return Ok(None);
        }

        let y_slice = std::slice::from_raw_parts(s.Data.Y.add(y_start), y_bytes);
        let uv_slice = std::slice::from_raw_parts(s.Data.UV.add(uv_start), uv_bytes);

        let mut out = reuse.unwrap_or_else(|| DecodedYuvPlanes {
            width: w as u32,
            height: h as u32,
            chroma: ChromaMode::Nv12,
            bt709,
            chroma_siting: ChromaSiting::Unknown,
            y_plane: Vec::new(),
            u_plane: Vec::new(),
            v_plane: Vec::new(),
            gpu_surface: None,
        });
        out.gpu_surface = None;
        out.width = w as u32;
        out.height = h as u32;
        out.chroma = ChromaMode::Nv12;
        out.bt709 = bt709;
        out.v_plane.clear();
        copy_strided_plane_into(y_slice, pitch, w, h, &mut out.y_plane);
        copy_strided_plane_into(uv_slice, pitch, w, uv_h, &mut out.u_plane);
        if check_zero_canary && crate::nv12_layout::is_nv12_zero_poisoned(&out.y_plane, &out.u_plane, w, h) {
            return Err(format!(
                "Intel oneVPL NV12 surface {w}x{h} returned poisoned all-zero YUV"
            ));
        }
        Ok(Some(out))
    }

    pub fn decode_into(
        &mut self,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        if annexb.is_empty() {
            return Ok(None);
        }

        let dims_changed = width >= 2 && height >= 2 && self.stream_dims != (width, height);
        unsafe {
            if !self.decoder_open || dims_changed {
                // Stream resolution changed (e.g. initial 1600x1080 -> 2624x1760 / 2880x1920 / 4K):
                // drop residual bytes from the previous resolution and re-initialize `surface_pool`
                // BEFORE `DecodeFrameAsync` so Intel GPU DMA never writes a >1080p frame into a
                // 1080p system-memory surface!
                self.stream_buf.clear();
                self.stream_buf.extend_from_slice(annexb);
                self.init_from_header(width, height)?;
            } else {
                if self.stream_buf.len() > 8 * 1024 * 1024 {
                    self.stream_buf.clear();
                }
                self.stream_buf.extend_from_slice(annexb);
            }

            let codec_id = match self.codec {
                VideoCodec::Av1 => MFX_CODEC_AV1,
                VideoCodec::Hevc => MFX_CODEC_HEVC,
                VideoCodec::H264 => MFX_CODEC_AVC,
            };
            let mut bs = mfxBitstream::default();
            bs.CodecId = codec_id;
            bs.Data = self.stream_buf.as_mut_ptr();
            bs.DataOffset = 0;
            bs.DataLength = self.stream_buf.len() as u32;
            bs.MaxLength = self.stream_buf.len() as u32;
            bs.DataFlag = MFX_BITSTREAM_COMPLETE_FRAME;

            let mut recycle_slot = recycle;
            let mut latest: Option<DecodedYuvPlanes> = None;
            let mut busy_retries = 0u32;
            let mut reinit_attempted = false;

            loop {
                if bs.DataLength == 0 {
                    break;
                }
                let Some(work_idx) = self.find_free_surface_idx() else {
                    return Err("VplDecoder surface pool exhausted".to_string());
                };
                let work_ptr = &mut self.surface_pool[work_idx] as *mut mfxFrameSurface1;
                let mut out_surf: *mut mfxFrameSurface1 = std::ptr::null_mut();
                let mut syncp: mfxSyncPoint = std::ptr::null_mut();

                let sts = (self.lib.MFXVideoDECODE_DecodeFrameAsync)(
                    self.session,
                    &mut bs,
                    work_ptr,
                    &mut out_surf,
                    &mut syncp,
                );

                match sts {
                    MFX_ERR_NONE | MFX_WRN_VIDEO_PARAM_CHANGED => {
                        if sts == MFX_WRN_VIDEO_PARAM_CHANGED && !reinit_attempted {
                            if let Some(get_par) = self.lib.MFXVideoDECODE_GetVideoParam {
                                let mut cur_par = mfxVideoParam::default();
                                if get_par(self.session, &mut cur_par) >= MFX_ERR_NONE
                                    && (cur_par.u.mfx.FrameInfo.Width > self.init_dims.0
                                        || cur_par.u.mfx.FrameInfo.Height > self.init_dims.1)
                                {
                                    reinit_attempted = true;
                                    let new_w = width.max(u32::from(cur_par.u.mfx.FrameInfo.CropW));
                                    let new_h =
                                        height.max(u32::from(cur_par.u.mfx.FrameInfo.CropH));
                                    self.stream_buf.clear();
                                    self.stream_buf.extend_from_slice(annexb);
                                    self.init_from_header(new_w, new_h)?;
                                    bs.Data = self.stream_buf.as_mut_ptr();
                                    bs.DataOffset = 0;
                                    bs.DataLength = self.stream_buf.len() as u32;
                                    bs.MaxLength = self.stream_buf.len() as u32;
                                    continue;
                                }
                            }
                        }
                        if !syncp.is_null() && !out_surf.is_null() {
                            let sync_deadline = Instant::now() + Duration::from_millis(1500);
                            loop {
                                let s_sts =
                                    (self.lib.MFXVideoCORE_SyncOperation)(self.session, syncp, 35);
                                if s_sts == MFX_WRN_IN_EXECUTION {
                                    if Instant::now() >= sync_deadline {
                                        self.stream_buf.clear();
                                        return Err("VplDecoder SyncOperation timed out (1500ms)".into());
                                    }
                                    continue;
                                }
                                if s_sts < MFX_ERR_NONE {
                                    self.stream_buf.clear();
                                    return Err(format!(
                                        "VplDecoder SyncOperation failed: sts={s_sts}"
                                    ));
                                }
                                break;
                            }
                            let reuse = latest.take().or_else(|| recycle_slot.take());
                            if let Some(planes) = Self::extract_nv12_planes(
                                out_surf,
                                self.surface_luma_bytes,
                                self.surface_total_bytes,
                                width,
                                height,
                                bt709,
                                self.verified_good_frames < 8,
                                reuse,
                            )? {
                                self.verified_good_frames =
                                    self.verified_good_frames.saturating_add(1);
                                latest = Some(planes);
                            }
                        }
                        if sts == MFX_ERR_NONE && bs.DataLength == 0 {
                            break;
                        }
                    }
                    MFX_ERR_MORE_DATA => {
                        break;
                    }
                    MFX_ERR_MORE_SURFACE => {
                        continue;
                    }
                    MFX_WRN_DEVICE_BUSY if busy_retries < 15 => {
                        busy_retries += 1;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    MFX_ERR_INCOMPATIBLE_VIDEO_PARAM if !reinit_attempted => {
                        reinit_attempted = true;
                        let unread_start = bs.DataOffset as usize;
                        let unread_end = (unread_start + bs.DataLength as usize)
                            .min(self.stream_buf.len());
                        if unread_start > 0 && unread_start < unread_end {
                            self.stream_buf.copy_within(unread_start..unread_end, 0);
                            self.stream_buf.truncate(unread_end - unread_start);
                        }
                        self.init_from_header(width, height)?;
                        bs.Data = self.stream_buf.as_mut_ptr();
                        bs.DataOffset = 0;
                        bs.DataLength = self.stream_buf.len() as u32;
                        bs.MaxLength = self.stream_buf.len() as u32;
                    }
                    err if err < MFX_ERR_NONE => {
                        self.stream_buf.clear();
                        return Err(format!(
                            "VplDecoder DecodeFrameAsync({}) failed: sts={err}",
                            self.codec.label()
                        ));
                    }
                    _ => break,
                }
            }

            // On Intel Gen12 HEVC drivers where `DecodedOrder` falls back to `0` and the stream SPS
            // reports `sps_max_num_reorder_pics > 0`, `GetFrameToDisplay_H265(false)` holds single
            // typed-character frames in DPB (`Ok(None)` -> Viewer triggers PLI recovery!). Passing
            // `bs = NULL` invokes `GetFrameToDisplay_H265(true)` (`force = true` in `vpl-gpu-rt`
            // `mfx_h265_dec_decode.cpp:1104`) to emit the ready frame immediately WITHOUT clearing
            // DPB short-term reference surfaces.
            if latest.is_none() {
                for _ in 0..3 {
                    let Some(work_idx) = self.find_free_surface_idx() else {
                        break;
                    };
                    let work_ptr = &mut self.surface_pool[work_idx] as *mut mfxFrameSurface1;
                    let mut out_surf: *mut mfxFrameSurface1 = std::ptr::null_mut();
                    let mut syncp: mfxSyncPoint = std::ptr::null_mut();
                    let f_sts = (self.lib.MFXVideoDECODE_DecodeFrameAsync)(
                        self.session,
                        std::ptr::null_mut(),
                        work_ptr,
                        &mut out_surf,
                        &mut syncp,
                    );
                    match f_sts {
                        MFX_ERR_NONE | MFX_WRN_VIDEO_PARAM_CHANGED => {
                            if !syncp.is_null() && !out_surf.is_null() {
                                let sync_deadline = Instant::now() + Duration::from_millis(1500);
                                loop {
                                    let s_sts = (self.lib.MFXVideoCORE_SyncOperation)(
                                        self.session,
                                        syncp,
                                        35,
                                    );
                                    if s_sts == MFX_WRN_IN_EXECUTION {
                                        if Instant::now() >= sync_deadline {
                                            return Err(
                                                "VplDecoder DPB flush SyncOperation timed out (1500ms)"
                                                    .into(),
                                            );
                                        }
                                        continue;
                                    }
                                    if s_sts >= MFX_ERR_NONE {
                                        let reuse = recycle_slot.take();
                                        latest = Self::extract_nv12_planes(
                                            out_surf,
                                            self.surface_luma_bytes,
                                            self.surface_total_bytes,
                                            width,
                                            height,
                                            bt709,
                                            self.verified_good_frames < 8,
                                            reuse,
                                        )?;
                                        if latest.is_some() {
                                            self.verified_good_frames =
                                                self.verified_good_frames.saturating_add(1);
                                        }
                                    }
                                    break;
                                }
                            }
                            break;
                        }
                        MFX_ERR_MORE_SURFACE => continue,
                        MFX_WRN_DEVICE_BUSY => {
                            std::thread::sleep(Duration::from_millis(1));
                            continue;
                        }
                        _ => break,
                    }
                }
            }

            if bs.DataLength > 0 {
                let start = bs.DataOffset as usize;
                let end = (start + bs.DataLength as usize).min(self.stream_buf.len());
                if start < end {
                    let rem = end - start;
                    if start > 0 {
                        self.stream_buf.copy_within(start..end, 0);
                    }
                    self.stream_buf.truncate(rem);
                } else {
                    self.stream_buf.clear();
                }
            } else {
                self.stream_buf.clear();
            }

            Ok(latest)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hevc_keyframe_headers_inserted_after_aud_before_idr_slice() {
        let cached = vec![
            0, 0, 0, 1, 0x40, 0x01, 0xAA, // VPS (NAL 32)
            0, 0, 0, 1, 0x42, 0x01, 0xBB, // SPS (NAL 33)
            0, 0, 0, 1, 0x44, 0x01, 0xCC, // PPS (NAL 34)
        ];
        // AUD (NAL 35 = 0x46) followed directly by IDR_W_RADL (NAL 19 = 0x26) without headers
        let mut frame = vec![
            0, 0, 0, 1, 0x46, 0x01, 0x50, // AUD_NUT
            0, 0, 0, 1, 0x26, 0x01, 0x99, 0x88, // IDR_W_RADL
        ];
        assert!(is_annexb_keyframe(&frame, VideoCodec::Hevc));
        ensure_keyframe_parameter_sets(&mut frame, &cached, VideoCodec::Hevc);

        let expected = vec![
            0, 0, 0, 1, 0x46, 0x01, 0x50, // AUD stays first
            0, 0, 0, 1, 0x40, 0x01, 0xAA, // VPS
            0, 0, 0, 1, 0x42, 0x01, 0xBB, // SPS
            0, 0, 0, 1, 0x44, 0x01, 0xCC, // PPS
            0, 0, 0, 1, 0x26, 0x01, 0x99, 0x88, // IDR_W_RADL
        ];
        assert_eq!(frame, expected);

        // Calling a second time when VPS/SPS/PPS are already present must be an exact no-op.
        ensure_keyframe_parameter_sets(&mut frame, &cached, VideoCodec::Hevc);
        assert_eq!(frame, expected);
    }
}
