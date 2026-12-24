//! Direct NVIDIA NVDEC (`nvcuda.dll` + `nvcuvid.dll`) hardware H.265/H.264 decoder.
//!
//! Works on any NVIDIA GPU with standard drivers — does NOT require the Microsoft Store
//! "HEVC Video Extensions" package.
//!
//! Implements official NVIDIA Video Codec SDK `NvDecoder::m_bForce_zero_latency` (`pfnDisplayPicture
//! = None` + immediate `CurrPicIdx` harvest inside `on_decode_picture`), eliminating the 2..4-frame
//! SPS DPB reorder delay triggered when decoding AMD AMF VCE/VCN (`Usage=LOW_LATENCY`, e.g. RX 480
//! Polaris through RDNA) streams whose SPS headers omit `max_num_reorder_frames = 0`.

use crate::nv12_layout::is_nv12_zero_poisoned;
use crate::nvdec_ffi::{
    CUarray, CUcontext, CUdevice, CUgraphicsResource, CUvideodecoder, CUvideoparser,
    CUvideoctxlock, CudaRectI16, CuvidPicParamsPrefix, NvdecApi, CUDA_MEMCPY2D, CUDA_SUCCESS,
    CUDA_VIDEO_CHROMA_420, CUDA_VIDEO_CHROMA_444, CUDA_VIDEO_CODEC_AV1, CUDA_VIDEO_CODEC_H264,
    CUDA_VIDEO_CODEC_HEVC, CUDA_VIDEO_CREATE_PREFER_CUVID, CUDA_VIDEO_DEINTERLACE_WEAVE,
    CUDA_VIDEO_SURFACE_NV12, CUDA_VIDEO_SURFACE_YUV444, CUVIDDECODECAPS, CUVIDDECODECREATEINFO,
    CUVIDPARSERDISPINFO, CUVIDPARSERPARAMS, CUVIDPROCPARAMS, CUVIDRECONFIGUREDECODERINFO,
    CUVIDSOURCEDATAPACKET, CUVIDEOFORMAT, CUVID_PKT_ENDOFPICTURE, CU_MEMORYTYPE_ARRAY,
    CU_MEMORYTYPE_DEVICE, CU_MEMORYTYPE_HOST,
};
use crate::{ChromaMode, ChromaSiting, DecodedYuvPlanes, VideoCodec};
use std::ffi::c_void;
use std::sync::{Arc, OnceLock};
use windows::{
    core::Interface,
    Win32::{
        Foundation::LUID,
        Graphics::{
            Direct3D11::{
                ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11ShaderResourceView,
                ID3D11Texture2D, D3D11_BIND_SHADER_RESOURCE, D3D11_TEXTURE2D_DESC,
                D3D11_USAGE_DEFAULT,
            },
            Dxgi::{
                Common::{DXGI_FORMAT_R8G8_UNORM, DXGI_FORMAT_R8_UNORM, DXGI_SAMPLE_DESC},
                IDXGIDevice,
            },
        },
    },
};

const NVIDIA_VENDOR_ID: u32 = 0x10DE;

/// Dual-plane `(R8_UNORM Y, R8G8_UNORM UV)` CUDA-registered D3D11 texture slot.
/// Registering two separate single-plane textures instead of one `DXGI_FORMAT_NV12` resource
/// avoids NVIDIA CUDA's single-subresource `cuGraphicsSubResourceGetMappedArray` limitation on
/// planar NV12 textures while matching our HLSL presenter's 2-SRV layout (`tex_y`, `tex_u`) 1:1.
struct CudaD3d11Slot {
    tex_y: Arc<ID3D11Texture2D>,
    tex_uv: Arc<ID3D11Texture2D>,
    srv_y: ID3D11ShaderResourceView,
    srv_uv: ID3D11ShaderResourceView,
    reg_y: CUgraphicsResource,
    reg_uv: CUgraphicsResource,
    width: u32,
    height: u32,
}

struct CudaD3d11InteropState {
    d3d_device: ID3D11Device,
    d3d_context: ID3D11DeviceContext,
    multithread: Option<ID3D11Multithread>,
    adapter_luid: LUID,
    slots: Vec<CudaD3d11Slot>,
}

impl CudaD3d11InteropState {
    unsafe fn unregister_all(&mut self, api: &'static NvdecApi) {
        if let Some(unreg) = api.cuGraphicsUnregisterResource {
            for slot in self.slots.drain(..) {
                if !slot.reg_y.is_null() {
                    let _ = unreg(slot.reg_y);
                }
                if !slot.reg_uv.is_null() {
                    let _ = unreg(slot.reg_uv);
                }
            }
        } else {
            self.slots.clear();
        }
    }
}

static NVDEC_API: OnceLock<Result<NvdecApi, String>> = OnceLock::new();

fn get_nvdec_api() -> Result<&'static NvdecApi, String> {
    NVDEC_API
        .get_or_init(NvdecApi::load)
        .as_ref()
        .map_err(Clone::clone)
}

struct ParserCallbackState {
    api: &'static NvdecApi,
    ctx_lock: CUvideoctxlock,
    decoder: CUvideodecoder,
    width: u32,
    height: u32,
    coded_height: u32,
    max_width: u32,
    max_height: u32,
    num_surfaces: u32,
    codec_type: i32,
    chroma_format: i32,
    bit_depth_minus8: u32,
    bt709: bool,
    verified_good_frames: u32,
    d3d11_interop: Option<CudaD3d11InteropState>,
    recycle: Option<DecodedYuvPlanes>,
    output: Option<DecodedYuvPlanes>,
    last_error: Option<String>,
}

unsafe extern "system" fn on_video_sequence(
    user_data: *mut c_void,
    fmt: *mut CUVIDEOFORMAT,
) -> i32 {
    let state = &mut *(user_data as *mut ParserCallbackState);
    if fmt.is_null() {
        return 0;
    }
    let f = &*fmt;
    let disp_w = (f.display_area.right - f.display_area.left).max(2) as u32;
    let disp_h = (f.display_area.bottom - f.display_area.top).max(2) as u32;
    // NVDEC post-proc NV12 surfaces require even width/height alignment; align explicitly so
    // `uv_offset = pitch * state.coded_height` never drifts across odd display crops.
    let target_w = ((disp_w + 1) & !1).max(2);
    let target_h = ((disp_h + 1) & !1).max(2);
    let coded_w = f.coded_width.max(target_w);
    let coded_h = f.coded_height.max(target_h);
    let chroma_fmt = if f.chroma_format == 0 {
        CUDA_VIDEO_CHROMA_420
    } else {
        f.chroma_format
    };
    let bit_depth = u32::from(f.bit_depth_luma_minus8);
    let req_surfaces = (u32::from(f.min_num_decode_surfaces).max(6) + 3).min(20);
    let display_area = CudaRectI16 {
        left: f.display_area.left as i16,
        top: f.display_area.top as i16,
        right: f.display_area.right as i16,
        bottom: f.display_area.bottom as i16,
    };
    let target_rect = CudaRectI16 {
        left: 0,
        top: 0,
        right: target_w as i16,
        bottom: target_h as i16,
    };

    // Fast in-place NVDEC resolution switch (<0.3 ms, official NVIDIA `NvDecoder::ReconfigureDecoder`):
    // avoids destroying & recreating the hardware decoder across `1080p <-> 1536x880 <-> 4K` resizes.
    if !state.decoder.is_null()
        && f.codec == state.codec_type
        && chroma_fmt == state.chroma_format
        && bit_depth == state.bit_depth_minus8
        && coded_w <= state.max_width
        && coded_h <= state.max_height
        && req_surfaces <= state.num_surfaces
    {
        if let Some(reconfig_fn) = state.api.cuvidReconfigureDecoder {
            let mut reconfig = CUVIDRECONFIGUREDECODERINFO {
                ulWidth: coded_w,
                ulHeight: coded_h,
                ulTargetWidth: target_w,
                ulTargetHeight: target_h,
                ulNumDecodeSurfaces: state.num_surfaces,
                display_area,
                target_rect,
                ..Default::default()
            };
            if reconfig_fn(state.decoder, &mut reconfig) == CUDA_SUCCESS {
                state.width = target_w;
                state.height = target_h;
                state.coded_height = target_h;
                state.verified_good_frames = 0;
                return state.num_surfaces as i32;
            }
        }
    }

    if !state.decoder.is_null() {
        let _ = (state.api.cuvidDestroyDecoder)(state.decoder);
        state.decoder = std::ptr::null_mut();
    }

    let num_surfaces = req_surfaces.max(8).min(14);
    let (max_w, max_h) = if coded_w <= 1920 && coded_h <= 1088 {
        (1920, 1088)
    } else if coded_w <= 2560 && coded_h <= 1440 {
        (2560, 1440)
    } else {
        (coded_w.max(3840), coded_h.max(2160))
    };
    let out_fmt = if chroma_fmt == CUDA_VIDEO_CHROMA_444 {
        CUDA_VIDEO_SURFACE_YUV444
    } else {
        CUDA_VIDEO_SURFACE_NV12
    };
    let mut create_info = CUVIDDECODECREATEINFO {
        ulWidth: coded_w,
        ulHeight: coded_h,
        ulNumDecodeSurfaces: num_surfaces,
        CodecType: f.codec,
        ChromaFormat: chroma_fmt,
        ulCreationFlags: CUDA_VIDEO_CREATE_PREFER_CUVID,
        bitDepthMinus8: bit_depth,
        ulMaxWidth: max_w,
        ulMaxHeight: max_h,
        display_area,
        OutputFormat: out_fmt,
        DeinterlaceMode: CUDA_VIDEO_DEINTERLACE_WEAVE,
        ulTargetWidth: target_w,
        ulTargetHeight: target_h,
        ulNumOutputSurfaces: 2,
        vidLock: state.ctx_lock,
        target_rect,
        ..Default::default()
    };

    let mut dec: CUvideodecoder = std::ptr::null_mut();
    let rc = (state.api.cuvidCreateDecoder)(&mut dec, &mut create_info);
    if rc != CUDA_SUCCESS || dec.is_null() {
        state.last_error = Some(format!(
            "cuvidCreateDecoder({disp_w}x{disp_h}) failed: CUresult={rc}"
        ));
        return 0;
    }

    state.decoder = dec;
    state.width = target_w;
    state.height = target_h;
    state.coded_height = target_h;
    state.max_width = max_w;
    state.max_height = max_h;
    state.num_surfaces = num_surfaces;
    state.codec_type = f.codec;
    state.chroma_format = chroma_fmt;
    state.bit_depth_minus8 = bit_depth;
    state.verified_good_frames = 0;
    num_surfaces as i32
}

unsafe fn map_and_copy_decoded_frame(
    state: &mut ParserCallbackState,
    info: &CUVIDPARSERDISPINFO,
) -> i32 {
    if state.decoder.is_null() || info.picture_index < 0 {
        state.last_error = Some(format!(
            "invalid NVDEC picture_index={}",
            info.picture_index
        ));
        return 0;
    }
    let mut proc_params = CUVIDPROCPARAMS {
        progressive_frame: info.progressive_frame,
        top_field_first: info.top_field_first,
        ..Default::default()
    };
    let mut dev_ptr: u64 = 0;
    let mut pitch: u32 = 0;
    let rc = (state.api.cuvidMapVideoFrame64)(
        state.decoder,
        info.picture_index,
        &mut dev_ptr,
        &mut pitch,
        &mut proc_params,
    );
    if rc != CUDA_SUCCESS {
        state.last_error = Some(format!("cuvidMapVideoFrame64 failed: CUresult={rc}"));
        return 0;
    }

    let w = state.width as usize;
    let h = state.height as usize;

    if state.chroma_format == CUDA_VIDEO_CHROMA_444 {
        let mut out = state.recycle.take().unwrap_or_else(|| DecodedYuvPlanes {
            width: state.width,
            height: state.height,
            chroma: ChromaMode::Yuv444,
            bt709: true,
            chroma_siting: ChromaSiting::Unknown,
            y_plane: Vec::new(),
            u_plane: Vec::new(),
            v_plane: Vec::new(),
            gpu_surface: None,
        });
        out.gpu_surface = None;
        out.width = state.width;
        out.height = state.height;
        out.chroma = ChromaMode::Yuv444;
        out.bt709 = true;
        out.y_plane.resize(w * h, 0);
        out.u_plane.resize(w * h, 0);
        out.v_plane.resize(w * h, 0);

        let plane_stride = (pitch as u64) * u64::from(state.coded_height);
        let copy_y = CUDA_MEMCPY2D {
            srcMemoryType: CU_MEMORYTYPE_DEVICE,
            srcDevice: dev_ptr,
            srcPitch: pitch as usize,
            dstMemoryType: CU_MEMORYTYPE_HOST,
            dstHost: out.y_plane.as_mut_ptr() as *mut c_void,
            dstPitch: w,
            WidthInBytes: w,
            Height: h,
            ..Default::default()
        };
        let copy_u = CUDA_MEMCPY2D {
            srcMemoryType: CU_MEMORYTYPE_DEVICE,
            srcDevice: dev_ptr + plane_stride,
            srcPitch: pitch as usize,
            dstMemoryType: CU_MEMORYTYPE_HOST,
            dstHost: out.u_plane.as_mut_ptr() as *mut c_void,
            dstPitch: w,
            WidthInBytes: w,
            Height: h,
            ..Default::default()
        };
        let copy_v = CUDA_MEMCPY2D {
            srcMemoryType: CU_MEMORYTYPE_DEVICE,
            srcDevice: dev_ptr + plane_stride * 2,
            srcPitch: pitch as usize,
            dstMemoryType: CU_MEMORYTYPE_HOST,
            dstHost: out.v_plane.as_mut_ptr() as *mut c_void,
            dstPitch: w,
            WidthInBytes: w,
            Height: h,
            ..Default::default()
        };
        let rc_y = (state.api.cuMemcpy2D)(&copy_y);
        let rc_u = (state.api.cuMemcpy2D)(&copy_u);
        let rc_v = (state.api.cuMemcpy2D)(&copy_v);
        let _ = (state.api.cuvidUnmapVideoFrame64)(state.decoder, dev_ptr);

        if rc_y != CUDA_SUCCESS || rc_u != CUDA_SUCCESS || rc_v != CUDA_SUCCESS {
            state.last_error = Some(format!(
                "cuMemcpy2D(YUV444) failed: y={rc_y}, u={rc_u}, v={rc_v}"
            ));
            return 0;
        }
        state.verified_good_frames = state.verified_good_frames.saturating_add(1);
        state.output = Some(out);
        return 1;
    }

    let uv_h = h / 2;
    let uv_offset = (pitch as u64) * u64::from(state.coded_height);

    // Release any recycled zero-copy surface BEFORE checking `Arc::strong_count == 1` on our ring.
    if let Some(prev) = state.recycle.as_mut() {
        prev.gpu_surface = None;
    }

    // True VRAM-to-VRAM CUDA-D3D11 Zero-Copy fast path on NVIDIA GPUs sharing the Viewport
    // `ID3D11Device`: after frame #1 passes the Host canary, copy Y and UV planes directly in VRAM
    // (`CU_MEMORYTYPE_DEVICE -> CU_MEMORYTYPE_ARRAY`) with ZERO PCIe D2H or H2D transfers!
    if state.verified_good_frames >= 1
        && state.d3d11_interop.is_some()
        && crate::gpu_surface::gpu_zero_copy_allowed()
        && crate::gpu_surface::gpu_decoder_zero_copy_ring_allowed()
    {
        if let Some(out) = try_copy_nvdec_to_d3d11_vram(state, dev_ptr, pitch as usize, uv_offset) {
            let _ = (state.api.cuvidUnmapVideoFrame64)(state.decoder, dev_ptr);
            state.verified_good_frames = state.verified_good_frames.saturating_add(1);
            state.output = Some(out);
            return 1;
        }
    }

    let mut out = state.recycle.take().unwrap_or_else(|| DecodedYuvPlanes {
        width: state.width,
        height: state.height,
        chroma: ChromaMode::Nv12,
        bt709: state.bt709,
        chroma_siting: ChromaSiting::Unknown,
        y_plane: Vec::new(),
        u_plane: Vec::new(),
        v_plane: Vec::new(),
        gpu_surface: None,
    });
    out.gpu_surface = None;
    out.width = state.width;
    out.height = state.height;
    out.chroma = ChromaMode::Nv12;
    out.bt709 = state.bt709;
    out.y_plane.resize(w * h, 0);
    out.u_plane.resize(w * uv_h, 0);
    out.v_plane.clear();

    // Copy Y plane (GPU -> Host)
    let copy_y = CUDA_MEMCPY2D {
        srcMemoryType: CU_MEMORYTYPE_DEVICE,
        srcDevice: dev_ptr,
        srcPitch: pitch as usize,
        dstMemoryType: CU_MEMORYTYPE_HOST,
        dstHost: out.y_plane.as_mut_ptr() as *mut c_void,
        dstPitch: w,
        WidthInBytes: w,
        Height: h,
        ..Default::default()
    };
    let rc_y = (state.api.cuMemcpy2D)(&copy_y);

    // Copy UV plane (GPU -> Host, immediately after coded_height rows of pitch)
    let copy_uv = CUDA_MEMCPY2D {
        srcMemoryType: CU_MEMORYTYPE_DEVICE,
        srcDevice: dev_ptr + uv_offset,
        srcPitch: pitch as usize,
        dstMemoryType: CU_MEMORYTYPE_HOST,
        dstHost: out.u_plane.as_mut_ptr() as *mut c_void,
        dstPitch: w,
        WidthInBytes: w,
        Height: uv_h,
        ..Default::default()
    };
    let rc_uv = (state.api.cuMemcpy2D)(&copy_uv);

    let _ = (state.api.cuvidUnmapVideoFrame64)(state.decoder, dev_ptr);

    if rc_y != CUDA_SUCCESS || rc_uv != CUDA_SUCCESS {
        state.last_error = Some(format!("cuMemcpy2D failed: y={rc_y}, uv={rc_uv}"));
        return 0;
    }

    if state.verified_good_frames < 8 && is_nv12_zero_poisoned(&out.y_plane, &out.u_plane, w, h) {
        state.last_error = Some(format!(
            "NVDEC surface {w}x{h} returned poisoned all-zero YUV (driver green-screen guard)"
        ));
        return 0;
    }
    state.verified_good_frames = state.verified_good_frames.saturating_add(1);

    state.output = Some(out);
    1
}

/// Performs pure VRAM-to-VRAM `cuMemcpy2D(DEVICE -> ARRAY)` from an NVDEC decoded frame into a
/// 4-slot `(R8_UNORM Y, R8G8_UNORM UV)` D3D11 texture ring registered with CUDA on the shared
/// Viewport render device. On any interop error, unregisters and disables interop cleanly so the
/// caller falls back transparently to PCIe D2H `CUDA_MEMCPY2D`.
unsafe fn try_copy_nvdec_to_d3d11_vram(
    state: &mut ParserCallbackState,
    dev_ptr: u64,
    pitch: usize,
    uv_offset: u64,
) -> Option<DecodedYuvPlanes> {
    let reg_fn = state.api.cuGraphicsD3D11RegisterResource?;
    let unreg_fn = state.api.cuGraphicsUnregisterResource?;
    let map_fn = state.api.cuGraphicsMapResources?;
    let unmap_fn = state.api.cuGraphicsUnmapResources?;
    let get_arr_fn = state.api.cuGraphicsSubResourceGetMappedArray?;

    let w = state.width;
    let h = state.height;
    let cw = (w / 2).max(1);
    let ch = (h / 2).max(1);

    let interop = state.d3d11_interop.as_mut()?;

    // Prune idle mismatched-resolution slots (unregistering CUDA resources first).
    let mut i = 0usize;
    while i < interop.slots.len() {
        let s = &interop.slots[i];
        let idle = Arc::strong_count(&s.tex_y) == 1 && Arc::strong_count(&s.tex_uv) == 1;
        if idle && (s.width != w || s.height != h) {
            let removed = interop.slots.remove(i);
            if !removed.reg_y.is_null() {
                let _ = unreg_fn(removed.reg_y);
            }
            if !removed.reg_uv.is_null() {
                let _ = unreg_fn(removed.reg_uv);
            }
        } else {
            i += 1;
        }
    }

    let mut chosen = interop.slots.iter().position(|s| {
        s.width == w
            && s.height == h
            && Arc::strong_count(&s.tex_y) == 1
            && Arc::strong_count(&s.tex_uv) == 1
    });

    if chosen.is_none() && interop.slots.len() < 4 {
        let y_desc = D3D11_TEXTURE2D_DESC {
            Width: w,
            Height: h,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_R8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let uv_desc = D3D11_TEXTURE2D_DESC {
            Width: cw,
            Height: ch,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_R8G8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut tex_y_opt: Option<ID3D11Texture2D> = None;
        let mut tex_uv_opt: Option<ID3D11Texture2D> = None;
        if interop
            .d3d_device
            .CreateTexture2D(&y_desc, None, Some(&mut tex_y_opt))
            .is_err()
            || interop
                .d3d_device
                .CreateTexture2D(&uv_desc, None, Some(&mut tex_uv_opt))
                .is_err()
        {
            interop.unregister_all(state.api);
            state.d3d11_interop = None;
            return None;
        }
        let (Some(tex_y), Some(tex_uv)) = (tex_y_opt, tex_uv_opt) else {
            interop.unregister_all(state.api);
            state.d3d11_interop = None;
            return None;
        };
        let Ok(srv_y) =
            crate::gpu_surface::create_plane_srv(&interop.d3d_device, &tex_y, DXGI_FORMAT_R8_UNORM)
        else {
            interop.unregister_all(state.api);
            state.d3d11_interop = None;
            return None;
        };
        let Ok(srv_uv) = crate::gpu_surface::create_plane_srv(
            &interop.d3d_device,
            &tex_uv,
            DXGI_FORMAT_R8G8_UNORM,
        ) else {
            interop.unregister_all(state.api);
            state.d3d11_interop = None;
            return None;
        };
        let mut reg_y: CUgraphicsResource = std::ptr::null_mut();
        let mut reg_uv: CUgraphicsResource = std::ptr::null_mut();
        // `flags = 0` (`CU_GRAPHICS_REGISTER_FLAGS_NONE`) works universally across all NVIDIA drivers.
        let rc_ry = reg_fn(&mut reg_y, tex_y.as_raw(), 0);
        if rc_ry != CUDA_SUCCESS || reg_y.is_null() {
            tracing::warn!(
                "cuGraphicsD3D11RegisterResource(Y) failed (CUresult={rc_ry}); falling back to NVDEC host copy"
            );
            interop.unregister_all(state.api);
            state.d3d11_interop = None;
            return None;
        }
        let rc_ruv = reg_fn(&mut reg_uv, tex_uv.as_raw(), 0);
        if rc_ruv != CUDA_SUCCESS || reg_uv.is_null() {
            let _ = unreg_fn(reg_y);
            tracing::warn!(
                "cuGraphicsD3D11RegisterResource(UV) failed (CUresult={rc_ruv}); falling back to NVDEC host copy"
            );
            interop.unregister_all(state.api);
            state.d3d11_interop = None;
            return None;
        }
        interop.slots.push(CudaD3d11Slot {
            tex_y: Arc::new(tex_y),
            tex_uv: Arc::new(tex_uv),
            srv_y,
            srv_uv,
            reg_y,
            reg_uv,
            width: w,
            height: h,
        });
        chosen = Some(interop.slots.len() - 1);
    }

    let slot_idx = chosen?;
    let slot = &interop.slots[slot_idx];
    let mut resources = [slot.reg_y, slot.reg_uv];
    if map_fn(2, resources.as_mut_ptr(), std::ptr::null_mut()) != CUDA_SUCCESS {
        interop.unregister_all(state.api);
        state.d3d11_interop = None;
        return None;
    }

    let mut arr_y: CUarray = std::ptr::null_mut();
    let mut arr_uv: CUarray = std::ptr::null_mut();
    let ok_arr = get_arr_fn(&mut arr_y, slot.reg_y, 0, 0) == CUDA_SUCCESS
        && get_arr_fn(&mut arr_uv, slot.reg_uv, 0, 0) == CUDA_SUCCESS
        && !arr_y.is_null()
        && !arr_uv.is_null();

    let ok_copy = if ok_arr {
        let copy_y = CUDA_MEMCPY2D {
            srcMemoryType: CU_MEMORYTYPE_DEVICE,
            srcDevice: dev_ptr,
            srcPitch: pitch,
            dstMemoryType: CU_MEMORYTYPE_ARRAY,
            dstArray: arr_y,
            WidthInBytes: w as usize,
            Height: h as usize,
            ..Default::default()
        };
        let copy_uv = CUDA_MEMCPY2D {
            srcMemoryType: CU_MEMORYTYPE_DEVICE,
            srcDevice: dev_ptr + uv_offset,
            srcPitch: pitch,
            dstMemoryType: CU_MEMORYTYPE_ARRAY,
            dstArray: arr_uv,
            WidthInBytes: w as usize,
            Height: ch as usize,
            ..Default::default()
        };
        (state.api.cuMemcpy2D)(&copy_y) == CUDA_SUCCESS
            && (state.api.cuMemcpy2D)(&copy_uv) == CUDA_SUCCESS
    } else {
        false
    };

    let _ = unmap_fn(2, resources.as_mut_ptr(), std::ptr::null_mut());
    if !ok_copy {
        interop.unregister_all(state.api);
        state.d3d11_interop = None;
        return None;
    }

    let surf = crate::gpu_surface::GpuDecodedSurface::from_win_d3d11_gpu_planes(
        interop.d3d_device.clone(),
        interop.d3d_context.clone(),
        interop.multithread.clone(),
        Arc::clone(&slot.tex_y),
        Arc::clone(&slot.tex_uv),
        slot.srv_y.clone(),
        slot.srv_uv.clone(),
        w,
        h,
        w,
        h,
        interop.adapter_luid,
    );
    let mut out = state.recycle.take().unwrap_or_else(|| DecodedYuvPlanes {
        width: w,
        height: h,
        chroma: ChromaMode::Nv12,
        bt709: state.bt709,
        chroma_siting: ChromaSiting::Unknown,
        y_plane: Vec::new(),
        u_plane: Vec::new(),
        v_plane: Vec::new(),
        gpu_surface: None,
    });
    out.width = w;
    out.height = h;
    out.chroma = ChromaMode::Nv12;
    out.bt709 = state.bt709;
    out.y_plane.clear();
    out.u_plane.clear();
    out.v_plane.clear();
    out.gpu_surface = Some(surf);
    Some(out)
}

unsafe extern "system" fn on_decode_picture(
    user_data: *mut c_void,
    pic_params: *mut c_void,
) -> i32 {
    let state = &mut *(user_data as *mut ParserCallbackState);
    if state.decoder.is_null() || pic_params.is_null() {
        return 0;
    }
    let rc = (state.api.cuvidDecodePicture)(state.decoder, pic_params);
    if rc != CUDA_SUCCESS {
        state.last_error = Some(format!("cuvidDecodePicture failed: CUresult={rc}"));
        return 0;
    }
    // Official NVIDIA `NvDecoder::HandlePictureDecode` `m_bForce_zero_latency` path for zero-B-frame
    // live IPPP streams: harvest `CurrPicIdx` immediately upon decode completion instead of waiting
    // 2..4 frames for `pfnDisplayPicture` when AMD VCE/VCN SPS headers omit `num_reorder_frames=0`.
    let pic = &*(pic_params as *const CuvidPicParamsPrefix);
    if pic.field_pic_flag == 0 || pic.second_field != 0 {
        let disp_info = CUVIDPARSERDISPINFO {
            picture_index: pic.CurrPicIdx,
            progressive_frame: i32::from(pic.field_pic_flag == 0),
            top_field_first: i32::from(pic.bottom_field_flag == 0),
            repeat_first_field: 0,
            timestamp: 0,
        };
        return map_and_copy_decoded_frame(state, &disp_info);
    }
    1
}

/// Hardware H.265/H.264 decoder backed by NVIDIA NVDEC (`nvcuvid.dll`).
pub struct NvdecDecoder {
    api: &'static NvdecApi,
    device: CUdevice,
    ctx: CUcontext,
    parser: CUvideoparser,
    state: Box<ParserCallbackState>,
    label: String,
}

unsafe impl Send for NvdecDecoder {}

impl Drop for NvdecDecoder {
    fn drop(&mut self) {
        unsafe {
            let mut prev: CUcontext = std::ptr::null_mut();
            let pushed = (self.api.cuCtxPushCurrent)(self.ctx) == CUDA_SUCCESS;
            if let Some(ref mut interop) = self.state.d3d11_interop {
                interop.unregister_all(self.api);
            }
            self.state.d3d11_interop = None;
            if !self.parser.is_null() {
                let _ = (self.api.cuvidDestroyVideoParser)(self.parser);
            }
            if !self.state.decoder.is_null() {
                let _ = (self.api.cuvidDestroyDecoder)(self.state.decoder);
            }
            if !self.state.ctx_lock.is_null() {
                let _ = (self.api.cuvidCtxLockDestroy)(self.state.ctx_lock);
            }
            if pushed {
                let _ = (self.api.cuCtxPopCurrent)(&mut prev);
            }
            let _ = (self.api.cuDevicePrimaryCtxRelease)(self.device);
        }
    }
}

impl NvdecDecoder {
    /// Returns `true` if `nvcuda.dll` + `nvcuvid.dll` are present and an NVIDIA GPU CUDA context
    /// can be opened (meaning hardware HEVC decoding works without MS Store HEVC Extensions).
    pub fn hevc_available() -> bool {
        static AVAIL: OnceLock<bool> = OnceLock::new();
        *AVAIL.get_or_init(|| Self::new(VideoCodec::Hevc).is_ok())
    }

    pub fn av1_available() -> bool {
        static AVAIL: OnceLock<bool> = OnceLock::new();
        *AVAIL.get_or_init(|| Self::new(VideoCodec::Av1).is_ok())
    }

    /// Returns `true` iff a local NVIDIA GPU natively supports hardware HEVC 4:4:4 (`YUV444`)
    /// decoding with planar `CUDA_VIDEO_SURFACE_YUV444` output via `cuvidGetDecoderCaps`.
    pub fn hevc_444_available() -> bool {
        static AVAIL_444: OnceLock<bool> = OnceLock::new();
        *AVAIL_444.get_or_init(|| {
            let Ok(api) = get_nvdec_api() else {
                return false;
            };
            let Some(get_caps) = api.cuvidGetDecoderCaps else {
                return false;
            };
            unsafe {
                let mut count: i32 = 1;
                if let Some(get_count) = api.cuDeviceGetCount {
                    if get_count(&mut count) != CUDA_SUCCESS || count <= 0 {
                        return false;
                    }
                }
                for idx in 0..count.min(8) {
                    let mut dev: CUdevice = 0;
                    if (api.cuDeviceGet)(&mut dev, idx) != CUDA_SUCCESS {
                        continue;
                    }
                    let mut ctx: CUcontext = std::ptr::null_mut();
                    if (api.cuDevicePrimaryCtxRetain)(&mut ctx, dev) != CUDA_SUCCESS
                        || ctx.is_null()
                    {
                        continue;
                    }
                    let mut prev: CUcontext = std::ptr::null_mut();
                    let supported = if (api.cuCtxPushCurrent)(ctx) == CUDA_SUCCESS {
                        let mut caps = CUVIDDECODECAPS {
                            eCodecType: CUDA_VIDEO_CODEC_HEVC,
                            eChromaFormat: CUDA_VIDEO_CHROMA_444,
                            nBitDepthMinus8: 0,
                            ..Default::default()
                        };
                        let ok = get_caps(&mut caps) == CUDA_SUCCESS
                            && caps.bIsSupported != 0
                            && (caps.nOutputFormatMask & (1u16 << (CUDA_VIDEO_SURFACE_YUV444 as u16)))
                                != 0;
                        let _ = (api.cuCtxPopCurrent)(&mut prev);
                        ok
                    } else {
                        false
                    };
                    let _ = (api.cuDevicePrimaryCtxRelease)(dev);
                    if supported {
                        return true;
                    }
                }
                false
            }
        })
    }

    /// Selects a CUDA GPU that genuinely supports hardware NVDEC decoding for `codec` via
    /// `cuvidGetDecoderCaps` (preventing legacy Kepler / GM107 / GM108 GPUs without HEVC NVDEC
    /// from hijacking `hevc_available()` on hybrid Intel/AMD iGPU + NVIDIA dGPU systems).
    unsafe fn select_capable_cuda_device(
        api: &'static NvdecApi,
        codec: VideoCodec,
    ) -> Result<(CUdevice, CUcontext), String> {
        let cuda_codec = match codec {
            VideoCodec::H264 => CUDA_VIDEO_CODEC_H264,
            VideoCodec::Hevc => CUDA_VIDEO_CODEC_HEVC,
            VideoCodec::Av1 => CUDA_VIDEO_CODEC_AV1,
        };
        let mut count: i32 = 1;
        if let Some(get_count) = api.cuDeviceGetCount {
            let rc = get_count(&mut count);
            if rc != CUDA_SUCCESS || count <= 0 {
                return Err(format!("cuDeviceGetCount failed or 0 devices: CUresult={rc}"));
            }
        }
        let mut fallback_1080p: Option<(CUdevice, CUcontext)> = None;
        let mut last_err = String::from("no NVDEC-capable NVIDIA GPU found");
        for idx in 0..count.min(8) {
            let mut dev: CUdevice = 0;
            let rc = (api.cuDeviceGet)(&mut dev, idx);
            if rc != CUDA_SUCCESS {
                last_err = format!("cuDeviceGet({idx}) failed: CUresult={rc}");
                continue;
            }
            let mut ctx: CUcontext = std::ptr::null_mut();
            let rc = (api.cuDevicePrimaryCtxRetain)(&mut ctx, dev);
            if rc != CUDA_SUCCESS || ctx.is_null() {
                last_err = format!("cuDevicePrimaryCtxRetain({idx}) failed: CUresult={rc}");
                continue;
            }
            if let Some(get_caps) = api.cuvidGetDecoderCaps {
                let mut prev: CUcontext = std::ptr::null_mut();
                if (api.cuCtxPushCurrent)(ctx) != CUDA_SUCCESS {
                    let _ = (api.cuDevicePrimaryCtxRelease)(dev);
                    last_err = format!("cuCtxPushCurrent({idx}) failed");
                    continue;
                }
                let mut caps = CUVIDDECODECAPS {
                    eCodecType: cuda_codec,
                    eChromaFormat: CUDA_VIDEO_CHROMA_420,
                    nBitDepthMinus8: 0,
                    ..Default::default()
                };
                let caps_rc = get_caps(&mut caps);
                let _ = (api.cuCtxPopCurrent)(&mut prev);
                if caps_rc != CUDA_SUCCESS || caps.bIsSupported == 0 {
                    let _ = (api.cuDevicePrimaryCtxRelease)(dev);
                    last_err = format!(
                        "NVIDIA GPU #{idx} lacks hardware {} NVDEC (rc={caps_rc}, supported={})",
                        codec.label(),
                        caps.bIsSupported
                    );
                    continue;
                }
                if caps.nMaxWidth >= 3840 && caps.nMaxHeight >= 2160 {
                    if let Some((old_dev, _)) = fallback_1080p.take() {
                        let _ = (api.cuDevicePrimaryCtxRelease)(old_dev);
                    }
                    return Ok((dev, ctx));
                }
                if fallback_1080p.is_none() {
                    fallback_1080p = Some((dev, ctx));
                } else {
                    let _ = (api.cuDevicePrimaryCtxRelease)(dev);
                }
            } else {
                return Ok((dev, ctx));
            }
        }
        if let Some(pair) = fallback_1080p {
            return Ok(pair);
        }
        Err(last_err)
    }

    /// Attempts to resolve the CUDA device corresponding to the active shared Windows D3D11
    /// render device when the render device is an NVIDIA GPU (`VendorId == 0x10DE`), enabling
    /// true VRAM-to-VRAM CUDA-D3D11 zero-copy NVDEC presentation.
    unsafe fn try_select_shared_d3d11_cuda_device(
        api: &'static NvdecApi,
        codec: VideoCodec,
    ) -> Option<(CUdevice, CUcontext, CudaD3d11InteropState)> {
        let get_d3d11_dev = api.cuD3D11GetDevice?;
        api.cuGraphicsD3D11RegisterResource?;
        api.cuGraphicsUnregisterResource?;
        api.cuGraphicsMapResources?;
        api.cuGraphicsUnmapResources?;
        api.cuGraphicsSubResourceGetMappedArray?;

        let shared = crate::gpu_surface::get_shared_d3d11_render_device()?;
        if shared.vendor_id != NVIDIA_VENDOR_ID {
            return None;
        }
        let dxgi_dev: IDXGIDevice = shared.device.cast().ok()?;
        let adapter = dxgi_dev.GetAdapter().ok()?;
        let mut cu_dev: CUdevice = 0;
        if get_d3d11_dev(&mut cu_dev, adapter.as_raw()) != CUDA_SUCCESS {
            return None;
        }
        let mut ctx: CUcontext = std::ptr::null_mut();
        if (api.cuDevicePrimaryCtxRetain)(&mut ctx, cu_dev) != CUDA_SUCCESS || ctx.is_null() {
            return None;
        }
        if let Some(get_caps) = api.cuvidGetDecoderCaps {
            let cuda_codec = match codec {
                VideoCodec::H264 => CUDA_VIDEO_CODEC_H264,
                VideoCodec::Hevc => CUDA_VIDEO_CODEC_HEVC,
                VideoCodec::Av1 => CUDA_VIDEO_CODEC_AV1,
            };
            let mut prev: CUcontext = std::ptr::null_mut();
            let supported = if (api.cuCtxPushCurrent)(ctx) == CUDA_SUCCESS {
                let mut caps = CUVIDDECODECAPS {
                    eCodecType: cuda_codec,
                    eChromaFormat: CUDA_VIDEO_CHROMA_420,
                    nBitDepthMinus8: 0,
                    ..Default::default()
                };
                let ok = get_caps(&mut caps) == CUDA_SUCCESS && caps.bIsSupported != 0;
                let _ = (api.cuCtxPopCurrent)(&mut prev);
                ok
            } else {
                false
            };
            if !supported {
                let _ = (api.cuDevicePrimaryCtxRelease)(cu_dev);
                return None;
            }
        }
        Some((
            cu_dev,
            ctx,
            CudaD3d11InteropState {
                d3d_device: shared.device,
                d3d_context: shared.context,
                multithread: shared.multithread,
                adapter_luid: shared.adapter_luid,
                slots: Vec::with_capacity(4),
            },
        ))
    }

    pub fn new(codec: VideoCodec) -> Result<Self, String> {
        let api = get_nvdec_api()?;
        unsafe {
            let (device, ctx, d3d11_interop) =
                if let Some((d, c, interop)) = Self::try_select_shared_d3d11_cuda_device(api, codec)
                {
                    tracing::info!(
                        "NVDEC {} bound to shared D3D11 NVIDIA render adapter (VRAM zero-copy ready)",
                        codec.label()
                    );
                    (d, c, Some(interop))
                } else {
                    let (d, c) = Self::select_capable_cuda_device(api, codec)?;
                    (d, c, None)
                };
            let mut prev: CUcontext = std::ptr::null_mut();
            let rc = (api.cuCtxPushCurrent)(ctx);
            if rc != CUDA_SUCCESS {
                let _ = (api.cuDevicePrimaryCtxRelease)(device);
                return Err(format!("cuCtxPushCurrent failed: CUresult={rc}"));
            }

            let mut ctx_lock: CUvideoctxlock = std::ptr::null_mut();
            let rc = (api.cuvidCtxLockCreate)(&mut ctx_lock, ctx);
            if rc != CUDA_SUCCESS {
                let _ = (api.cuCtxPopCurrent)(&mut prev);
                let _ = (api.cuDevicePrimaryCtxRelease)(device);
                return Err(format!("cuvidCtxLockCreate failed: CUresult={rc}"));
            }

            let mut state = Box::new(ParserCallbackState {
                api,
                ctx_lock,
                decoder: std::ptr::null_mut(),
                width: 0,
                height: 0,
                coded_height: 0,
                max_width: 0,
                max_height: 0,
                num_surfaces: 0,
                codec_type: 0,
                chroma_format: 0,
                bit_depth_minus8: 0,
                bt709: true,
                verified_good_frames: 0,
                d3d11_interop,
                recycle: None,
                output: None,
                last_error: None,
            });

            let mut parser_params = CUVIDPARSERPARAMS {
                CodecType: match codec {
                    VideoCodec::H264 => CUDA_VIDEO_CODEC_H264,
                    VideoCodec::Hevc => CUDA_VIDEO_CODEC_HEVC,
                    VideoCodec::Av1 => CUDA_VIDEO_CODEC_AV1,
                },
                ulMaxNumDecodeSurfaces: 20,
                ulClockRate: 10_000_000,
                // Drop corrupted/incomplete macroblock frames instead of displaying torn error-concealed blocks.
                ulErrorThreshold: 0,
                // Zero display delay for ultra-low-latency live desktop streaming (no B-frames).
                ulMaxDisplayDelay: 0,
                pUserData: (&mut *state as *mut ParserCallbackState) as *mut c_void,
                pfnSequenceCallback: Some(on_video_sequence),
                pfnDecodePicture: Some(on_decode_picture),
                // Disabled (`m_bForce_zero_latency = true`): `on_decode_picture` maps `CurrPicIdx`
                // directly so `nvcuvid` never holds IDR #1 or P-frames in a 2..4-frame reorder queue
                // and never fires delayed duplicate display callbacks.
                pfnDisplayPicture: None,
                ..Default::default()
            };

            let mut parser: CUvideoparser = std::ptr::null_mut();
            let rc = (api.cuvidCreateVideoParser)(&mut parser, &mut parser_params);
            let _ = (api.cuCtxPopCurrent)(&mut prev);
            if rc != CUDA_SUCCESS || parser.is_null() {
                let _ = (api.cuvidCtxLockDestroy)(ctx_lock);
                let _ = (api.cuDevicePrimaryCtxRelease)(device);
                return Err(format!(
                    "cuvidCreateVideoParser({}) failed: CUresult={rc}",
                    codec.label()
                ));
            }

            Ok(Self {
                api,
                device,
                ctx,
                parser,
                state,
                label: format!("NVIDIA NVDEC Direct ({} HW)", codec.label()),
            })
        }
    }

    pub fn name(&self) -> &str {
        &self.label
    }

    pub fn decode_into(
        &mut self,
        annexb: &[u8],
        _width: u32,
        _height: u32,
        bt709: bool,
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        if annexb.is_empty() {
            return Ok(None);
        }
        self.state.bt709 = bt709;
        self.state.recycle = recycle;
        self.state.output = None;
        self.state.last_error = None;

        unsafe {
            let mut prev: CUcontext = std::ptr::null_mut();
            let rc = (self.api.cuCtxPushCurrent)(self.ctx);
            if rc != CUDA_SUCCESS {
                return Err(format!("cuCtxPushCurrent failed: CUresult={rc}"));
            }
            let mut pkt = CUVIDSOURCEDATAPACKET {
                flags: CUVID_PKT_ENDOFPICTURE,
                payload_size: annexb.len() as u32,
                payload: annexb.as_ptr(),
                timestamp: 0,
            };
            let parse_rc = (self.api.cuvidParseVideoData)(self.parser, &mut pkt);
            let _ = (self.api.cuCtxPopCurrent)(&mut prev);

            if let Some(err) = self.state.last_error.take() {
                return Err(err);
            }
            if parse_rc != CUDA_SUCCESS {
                return Err(format!("cuvidParseVideoData failed: CUresult={parse_rc}"));
            }
            Ok(self.state.output.take())
        }
    }
}
