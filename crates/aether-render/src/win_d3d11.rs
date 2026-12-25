//! Native Windows D3D11 Swapchain + HLSL SM 5.0 Viewport Presenter (Option B).
//!
//! Shares a single `ID3D11Device` (`VIDEO_SUPPORT | BGRA_SUPPORT`, `SetMultithreadProtected(TRUE)`)
//! directly with Windows hardware decoders (`MF-DXVA`, `AMD AMF`, `NVIDIA NVDEC CUDA-D3D11`) via
//! [`aether_codec::gpu_surface::register_shared_d3d11_render_device`]:
//! - Zero second DX12 driver stack (~80–120 MB RAM saved on every Windows Viewer)
//! - Zero staging textures, zero `Map(READ)`, zero PCIe D2H/H2D round-trips on NV12 hardware video
//! - Zero-latency `DXGI_SWAP_EFFECT_FLIP_DISCARD` + `DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING` present
//! - Full feature parity with `wgpu`: Catmull-Rom upscale, 4-tap area downscale, FidelityFX CAS,
//!   BT.601/BT.709 Studio & YUV444 Full, 1/4-res Frosted Glass Overlay, and Embedded Terminal blit.
//! - Opt-in only: `wgpu` remains the default viewport backend (matching every release before the
//!   Wave-2 rewrite). Set `AETHER_RENDER_BACKEND=d3d11` to select this presenter instead; if it
//!   fails to initialize, the viewport falls back to `wgpu` automatically.

use crate::{overlay, terminal_win, PresentUniforms};
use aether_codec::{ChromaMode, DecodedYuvPlanes, GpuDecodedSurface};
use anyhow::{anyhow, Context};
use bytemuck::{Pod, Zeroable};
use std::{ffi::c_void, sync::Arc, sync::OnceLock};
use windows::{
    core::{Interface, PCSTR, PCWSTR},
    Win32::{
        Foundation::{BOOL, HWND, LUID, RECT},
        Graphics::{
            Direct3D::{
                D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_UNKNOWN, D3D_DRIVER_TYPE_WARP,
                D3D_FEATURE_LEVEL_11_0, D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST,
                D3D_SRV_DIMENSION_TEXTURE2D,
            },
            Direct3D11::{
                D3D11CreateDevice, ID3D11BlendState, ID3D11Buffer, ID3D11Device,
                ID3D11DeviceContext, ID3D11Multithread, ID3D11PixelShader,
                ID3D11RasterizerState, ID3D11RenderTargetView, ID3D11Resource,
                ID3D11SamplerState, ID3D11ShaderResourceView, ID3D11Texture2D,
                ID3D11VertexShader, D3D11_BIND_CONSTANT_BUFFER, D3D11_BIND_RENDER_TARGET,
                D3D11_BIND_SHADER_RESOURCE, D3D11_BLEND_DESC, D3D11_BLEND_INV_SRC_ALPHA,
                D3D11_BLEND_ONE, D3D11_BLEND_OP_ADD, D3D11_BLEND_SRC_ALPHA, D3D11_BUFFER_DESC,
                D3D11_COLOR_WRITE_ENABLE_ALL, D3D11_COMPARISON_NEVER,
                D3D11_CPU_ACCESS_WRITE, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                D3D11_CREATE_DEVICE_FLAG, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_CULL_NONE,
                D3D11_FILL_SOLID, D3D11_FILTER_MIN_MAG_MIP_LINEAR,
                D3D11_FILTER_MIN_MAG_MIP_POINT, D3D11_MAPPED_SUBRESOURCE,
                D3D11_MAP_WRITE_DISCARD, D3D11_RASTERIZER_DESC, D3D11_RENDER_TARGET_BLEND_DESC,
                D3D11_SAMPLER_DESC, D3D11_SDK_VERSION, D3D11_SHADER_RESOURCE_VIEW_DESC,
                D3D11_SHADER_RESOURCE_VIEW_DESC_0, D3D11_SUBRESOURCE_DATA, D3D11_TEX2D_SRV,
                D3D11_TEXTURE2D_DESC, D3D11_TEXTURE_ADDRESS_CLAMP, D3D11_USAGE_DEFAULT,
                D3D11_USAGE_DYNAMIC, D3D11_VIEWPORT,
            },
            Dxgi::{
                Common::{
                    DXGI_ALPHA_MODE_IGNORE, DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM,
                    DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_FORMAT_R8G8_UNORM, DXGI_FORMAT_R8_UNORM,
                    DXGI_FORMAT_UNKNOWN, DXGI_SAMPLE_DESC,
                },
                CreateDXGIFactory1, IDXGIAdapter, IDXGIDevice, IDXGIFactory1, IDXGIFactory2,
                IDXGIFactory5, IDXGISwapChain1, DXGI_ADAPTER_FLAG_SOFTWARE,
                DXGI_FEATURE_PRESENT_ALLOW_TEARING, DXGI_MWA_NO_ALT_ENTER, DXGI_PRESENT,
                DXGI_PRESENT_ALLOW_TEARING, DXGI_SCALING_STRETCH, DXGI_SWAP_CHAIN_DESC1,
                DXGI_SWAP_CHAIN_FLAG, DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING,
                DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT,
            },
        },
        System::LibraryLoader::{GetProcAddress, LoadLibraryW},
    },
};
use winit::window::Window;

/// 64-byte (4 × 16-byte register) HLSL cbuffer matching `PresentUniforms` plus `uv_scale` crop
/// for macroblock-padded hardware NV12 textures (`1920x1080` inside `1920x1088`).
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
pub(crate) struct D3d11PresentCb {
    pub color_mode: u32,
    pub _pad0: u32,
    pub origin_x: f32,
    pub origin_y: f32,
    pub size_x: f32,
    pub size_y: f32,
    pub sharpen: f32,
    pub texels_per_px_x: f32,
    pub texels_per_px_y: f32,
    pub cas_strength: f32,
    pub catmull_upscale: f32,
    pub chroma_offset_x: f32,
    pub uv_scale_x: f32,
    pub uv_scale_y: f32,
    pub video_w: f32,
    pub video_h: f32,
}

const _: () = {
    assert!(std::mem::size_of::<D3d11PresentCb>() == 64);
    assert!(std::mem::size_of::<D3d11PresentCb>() % 16 == 0);
};

impl D3d11PresentCb {
    pub(crate) fn from_present(
        u: &PresentUniforms,
        uv_crop: (f32, f32),
        video_w: u32,
        video_h: u32,
    ) -> Self {
        Self {
            color_mode: u.color_mode,
            _pad0: u._pad0,
            origin_x: u.origin_x,
            origin_y: u.origin_y,
            size_x: u.size_x,
            size_y: u.size_y,
            sharpen: u.sharpen,
            texels_per_px_x: u.texels_per_px_x,
            texels_per_px_y: u.texels_per_px_y,
            cas_strength: u.cas_strength,
            catmull_upscale: u.catmull_upscale,
            chroma_offset_x: u.chroma_offset_x,
            uv_scale_x: uv_crop.0,
            uv_scale_y: uv_crop.1,
            video_w: video_w.max(1) as f32,
            video_h: video_h.max(1) as f32,
        }
    }
}

/// Selects the Windows viewport rendering backend. Defaults to the long-proven cross-platform
/// `wgpu` backend (DX12/Vulkan/GL/WARP) used by every release before the Wave-2 native-D3D11
/// rewrite, since that new `WinD3d11Core` presenter and its paired GPU-to-GPU decode zero-copy
/// rings are not yet field-validated. Set `AETHER_RENDER_BACKEND=d3d11` (or `native`/`win-d3d11`)
/// to opt back into the newer native Direct3D 11 presenter for testing.
pub(crate) fn prefer_wgpu_backend() -> bool {
    !matches!(
        std::env::var("AETHER_RENDER_BACKEND")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "d3d11" | "direct3d11" | "win-d3d11" | "native" | "nativewin" | "win32"
    )
}

type D3DCompileFn = unsafe extern "system" fn(
    p_src_data: *const c_void,
    src_data_size: usize,
    p_source_name: *const i8,
    p_defines: *const c_void,
    p_include: *const c_void,
    p_entrypoint: *const i8,
    p_target: *const i8,
    flags1: u32,
    flags2: u32,
    pp_code: *mut *mut c_void,
    pp_error_msgs: *mut *mut c_void,
) -> i32;

#[repr(C)]
struct RawD3DBlobVtbl {
    query_interface: *const c_void,
    add_ref: *const c_void,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_buffer_pointer: unsafe extern "system" fn(*mut c_void) -> *const c_void,
    get_buffer_size: unsafe extern "system" fn(*mut c_void) -> usize,
}

#[repr(C)]
struct RawD3DBlob {
    vtbl: *const RawD3DBlobVtbl,
}

fn load_d3d_compile() -> Option<D3DCompileFn> {
    static FN: OnceLock<Option<D3DCompileFn>> = OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let dll: Vec<u16> = "d3dcompiler_47.dll\0".encode_utf16().collect();
        let hmod = LoadLibraryW(PCWSTR(dll.as_ptr())).ok()?;
        let proc = GetProcAddress(hmod, PCSTR(b"D3DCompile\0".as_ptr()))?;
        Some(std::mem::transmute(proc))
    })
}

unsafe fn compile_hlsl(src: &str, entry: &[u8], target: &[u8]) -> anyhow::Result<Vec<u8>> {
    let compile_fn =
        load_d3d_compile().ok_or_else(|| anyhow!("d3dcompiler_47.dll unavailable"))?;
    let mut code_blob: *mut c_void = std::ptr::null_mut();
    let mut err_blob: *mut c_void = std::ptr::null_mut();
    const D3DCOMPILE_OPTIMIZATION_LEVEL3: u32 = 1 << 15;
    let hr = compile_fn(
        src.as_ptr() as *const c_void,
        src.len(),
        std::ptr::null(),
        std::ptr::null(),
        std::ptr::null(),
        entry.as_ptr() as *const i8,
        target.as_ptr() as *const i8,
        D3DCOMPILE_OPTIMIZATION_LEVEL3,
        0,
        &mut code_blob,
        &mut err_blob,
    );
    let mut err_text = String::new();
    if !err_blob.is_null() {
        let b = err_blob as *mut RawD3DBlob;
        let ptr = ((*(*b).vtbl).get_buffer_pointer)(err_blob) as *const u8;
        let len = ((*(*b).vtbl).get_buffer_size)(err_blob);
        if !ptr.is_null() && len > 0 {
            err_text = String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned();
        }
        ((*(*b).vtbl).release)(err_blob);
    }
    if hr < 0 || code_blob.is_null() {
        return Err(anyhow!(
            "D3DCompile({:?}) failed hr=0x{:08x}: {}",
            String::from_utf8_lossy(entry),
            hr as u32,
            err_text.trim()
        ));
    }
    let b = code_blob as *mut RawD3DBlob;
    let ptr = ((*(*b).vtbl).get_buffer_pointer)(code_blob) as *const u8;
    let len = ((*(*b).vtbl).get_buffer_size)(code_blob);
    let bytes = if !ptr.is_null() && len > 0 {
        std::slice::from_raw_parts(ptr, len).to_vec()
    } else {
        Vec::new()
    };
    ((*(*b).vtbl).release)(code_blob);
    if bytes.is_empty() {
        Err(anyhow!("D3DCompile returned empty bytecode"))
    } else {
        Ok(bytes)
    }
}

const YUV_PRESENT_HLSL: &str = r#"
cbuffer PresentCb : register(b0) {
    uint  color_mode;
    uint  _pad0;
    float origin_x;
    float origin_y;

    float size_x;
    float size_y;
    float sharpen;
    float texels_per_px_x;

    float texels_per_px_y;
    float cas_strength;
    float catmull_upscale;
    float chroma_offset_x;

    float uv_scale_x;
    float uv_scale_y;
    float video_w;
    float video_h;
};

Texture2D<float>  tex_y : register(t0);
Texture2D<float4> tex_u : register(t1);
Texture2D<float>  tex_v : register(t2);
SamplerState      samp  : register(s0); // point at whole-number scales, linear otherwise
SamplerState      chroma_samp : register(s1); // always linear

struct VsOut {
    float4 clip_pos : SV_Position;
    float2 uv       : TEXCOORD0;
};

VsOut vs_main(uint vid : SV_VertexID) {
    float x = float((vid << 1u) & 2u);
    float y = float(vid & 2u);
    VsOut o;
    o.clip_pos = float4(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    o.uv = (float2(x, y) - float2(origin_x, origin_y)) / float2(size_x, size_y);
    return o;
}

float2 clamp_uv(float2 p, float2 min_uv, float2 max_uv) {
    return clamp(p, min_uv, max_uv);
}

float sample_y_area(float2 uv, float2 foot_uv, float ratio, float2 min_uv, float2 max_uv) {
    if (ratio > 1.05) {
        float sub = (ratio >= 2.0) ? 0.5 : saturate((ratio - 1.0) / ratio * 1.0);
        sub = min(sub, 0.5);
        float dx = 0.25 * sub * foot_uv.x;
        float dy = 0.25 * sub * foot_uv.y;
        float a = tex_y.SampleLevel(samp, clamp_uv(uv + float2(-dx, -dy), min_uv, max_uv), 0.0).r;
        float b = tex_y.SampleLevel(samp, clamp_uv(uv + float2( dx, -dy), min_uv, max_uv), 0.0).r;
        float c = tex_y.SampleLevel(samp, clamp_uv(uv + float2(-dx,  dy), min_uv, max_uv), 0.0).r;
        float d = tex_y.SampleLevel(samp, clamp_uv(uv + float2( dx,  dy), min_uv, max_uv), 0.0).r;
        return (a + b + c + d) * 0.25;
    }
    return tex_y.SampleLevel(samp, clamp_uv(uv, min_uv, max_uv), 0.0).r;
}

float sample_y_catmull(float2 uv, float2 tex_size, float2 min_uv, float2 max_uv) {
    float2 pos = uv * tex_size;
    float2 center = floor(pos - 0.5) + 0.5;
    float2 f = pos - center;
    float2 f2 = f * f;
    float2 f3 = f2 * f;
    float2 w0 = f2 - 0.5 * (f3 + f);
    float2 w1 = 1.5 * f3 - 2.5 * f2 + 1.0;
    float2 w3 = 0.5 * (f3 - f2);
    float2 w2 = 1.0 - w0 - w1 - w3;
    float2 w12 = w1 + w2;
    float2 t0 = clamp_uv((center - 1.0) / tex_size, min_uv, max_uv);
    float2 t3 = clamp_uv((center + 2.0) / tex_size, min_uv, max_uv);
    float2 t12 = clamp_uv((center + w2 / w12) / tex_size, min_uv, max_uv);

    float acc = 0.0;
    acc += tex_y.SampleLevel(samp, float2(t0.x,  t0.y),  0.0).r * (w0.x  * w0.y);
    acc += tex_y.SampleLevel(samp, float2(t12.x, t0.y),  0.0).r * (w12.x * w0.y);
    acc += tex_y.SampleLevel(samp, float2(t3.x,  t0.y),  0.0).r * (w3.x  * w0.y);
    acc += tex_y.SampleLevel(samp, float2(t0.x,  t12.y), 0.0).r * (w0.x  * w12.y);
    acc += tex_y.SampleLevel(samp, float2(t12.x, t12.y), 0.0).r * (w12.x * w12.y);
    acc += tex_y.SampleLevel(samp, float2(t3.x,  t12.y), 0.0).r * (w3.x  * w12.y);
    acc += tex_y.SampleLevel(samp, float2(t0.x,  t3.y),  0.0).r * (w0.x  * w3.y);
    acc += tex_y.SampleLevel(samp, float2(t12.x, t3.y),  0.0).r * (w12.x * w3.y);
    acc += tex_y.SampleLevel(samp, float2(t3.x,  t3.y),  0.0).r * (w3.x  * w3.y);
    return saturate(acc);
}

float nominal_luma(float v) {
    if (color_mode == 2u) {
        return v;
    }
    return saturate((v - (16.0 / 255.0)) * (255.0 / 219.0));
}

float2 sample_uv_raw(float2 p, bool is_nv12, float2 uv_min, float2 uv_max, float2 uv_tex_size) {
    // chroma_offset_x is in chroma texels; 0 for CENTER/UNKNOWN (old peers) so behavior is
    // identical to the previous shader. Clamp keeps the shifted taps inside the valid crop.
    float2 shifted = p + float2(chroma_offset_x / uv_tex_size.x, 0.0);
    float2 cp = clamp_uv(shifted, uv_min, uv_max);
    // The left-siting offset puts every other column of a 1:1 picture exactly on a chroma texel
    // boundary, where point sampling depends on how the GPU rounds, so reconstruct bilinearly then.
    float4 uv_s;
    float v_p;
    if (chroma_offset_x != 0.0) {
        uv_s = tex_u.SampleLevel(chroma_samp, cp, 0.0);
        v_p = tex_v.SampleLevel(chroma_samp, cp, 0.0).r;
    } else {
        uv_s = tex_u.SampleLevel(samp, cp, 0.0);
        v_p = tex_v.SampleLevel(samp, cp, 0.0).r;
    }
    if (is_nv12) {
        return uv_s.rg;
    }
    return float2(uv_s.r, v_p);
}

float2 sample_uv_area(float2 uv, float2 foot_uv, float ratio, bool is_nv12, float2 uv_min, float2 uv_max, float2 uv_tex_size) {
    if (ratio > 1.5) {
        float sub = min(saturate((ratio - 1.0) / ratio), 0.5);
        float dx = 0.25 * sub * foot_uv.x;
        float dy = 0.25 * sub * foot_uv.y;
        float2 a = sample_uv_raw(uv + float2(-dx, -dy), is_nv12, uv_min, uv_max, uv_tex_size);
        float2 b = sample_uv_raw(uv + float2( dx, -dy), is_nv12, uv_min, uv_max, uv_tex_size);
        float2 c = sample_uv_raw(uv + float2(-dx,  dy), is_nv12, uv_min, uv_max, uv_tex_size);
        float2 d = sample_uv_raw(uv + float2( dx,  dy), is_nv12, uv_min, uv_max, uv_tex_size);
        return (a + b + c + d) * 0.25;
    }
    return sample_uv_raw(uv, is_nv12, uv_min, uv_max, uv_tex_size);
}

float4 ps_main(VsOut inp) : SV_Target {
    if (inp.uv.x < 0.0 || inp.uv.x > 1.0 || inp.uv.y < 0.0 || inp.uv.y > 1.0) {
        return float4(0.945, 0.961, 0.976, 1.0);
    }

    uint tw, th;
    tex_y.GetDimensions(tw, th);
    float2 tex_size = max(float2(tw, th), float2(1.0, 1.0));
    uint uw, uh;
    tex_u.GetDimensions(uw, uh);
    float2 uv_tex_size = max(float2(uw, uh), float2(1.0, 1.0));

    float2 uv_scale = float2(uv_scale_x, uv_scale_y);
    float2 s_uv = inp.uv * uv_scale;
    float2 y_min = 0.5 / tex_size;
    float2 y_max = max(uv_scale - y_min, y_min);
    float2 c_min = 0.5 / uv_tex_size;
    float2 c_max = max(uv_scale - c_min, c_min);

    float ratio = max(texels_per_px_x, texels_per_px_y);
    float2 foot_uv = float2(texels_per_px_x, texels_per_px_y) / tex_size;

    float y_base;
    if (catmull_upscale > 0.5 && ratio < 0.99) {
        y_base = sample_y_catmull(s_uv, tex_size, y_min, y_max);
    } else {
        y_base = sample_y_area(s_uv, foot_uv, ratio, y_min, y_max);
    }
    float2 chroma = sample_uv_area(s_uv, foot_uv, ratio, color_mode >= 3u, c_min, c_max, uv_tex_size);
    float u_raw = chroma.x;
    float v_raw = chroma.y;

    float y_val = y_base;
    float cas_amt = 0.0;
    float2 one_texel = 1.0 / tex_size;
    float2 cas_step = one_texel;
    if (ratio > 1.05 && sharpen > 0.001) {
        cas_amt = clamp(sharpen, 0.0, 0.55);
        cas_step = max(foot_uv * 0.38, one_texel);
    } else if (ratio <= 1.05 && cas_strength > 0.001) {
        cas_amt = saturate(cas_strength);
    }
    if (cas_amt > 0.001) {
        float n = tex_y.SampleLevel(samp, clamp_uv(s_uv + float2(0.0, -cas_step.y), y_min, y_max), 0.0).r;
        float s = tex_y.SampleLevel(samp, clamp_uv(s_uv + float2(0.0,  cas_step.y), y_min, y_max), 0.0).r;
        float e = tex_y.SampleLevel(samp, clamp_uv(s_uv + float2( cas_step.x, 0.0), y_min, y_max), 0.0).r;
        float w = tex_y.SampleLevel(samp, clamp_uv(s_uv + float2(-cas_step.x, 0.0), y_min, y_max), 0.0).r;

        float nn = nominal_luma(n);
        float ns = nominal_luma(s);
        float ne = nominal_luma(e);
        float nw = nominal_luma(w);
        float nc = nominal_luma(y_base);
        float mn = min(min(min(nn, ns), min(ne, nw)), nc);
        float mx = max(max(max(nn, ns), max(ne, nw)), nc);
        float amp = sqrt(saturate(min(mn, 1.0 - mx) / max(mx, 1e-4)));
        float peak = -1.0 / lerp(8.0, 4.8, saturate(cas_amt));
        float wgt = amp * peak;
        float sharp = (wgt * (n + s + e + w) + y_base) / (1.0 + 4.0 * wgt);
        float raw_mn = min(min(min(n, s), min(e, w)), y_base);
        float raw_mx = max(max(max(n, s), max(e, w)), y_base);
        y_val = clamp(y_base + clamp(sharp - y_base, -0.11, 0.11), raw_mn, raw_mx);
    }

    if (color_mode == 2u) {
        float cb = u_raw - 0.5;
        float cr = v_raw - 0.5;
        float r = y_val + 1.5748 * cr;
        float g = y_val - 0.1873 * cb - 0.4681 * cr;
        float b = y_val + 1.8556 * cb;
        return float4(saturate(float3(r, g, b)), 1.0);
    }

    float y = (y_val - (16.0 / 255.0)) * (255.0 / 219.0);
    float cb = (u_raw - (128.0 / 255.0)) * (255.0 / 224.0);
    float cr = (v_raw - (128.0 / 255.0)) * (255.0 / 224.0);

    if (color_mode == 1u || color_mode == 4u) {
        float r = y + 1.5748 * cr;
        float g = y - 0.187324 * cb - 0.468124 * cr;
        float b = y + 1.8556 * cb;
        return float4(saturate(float3(r, g, b)), 1.0);
    } else {
        float r = y + 1.402 * cr;
        float g = y - 0.344136 * cb - 0.714136 * cr;
        float b = y + 1.772 * cb;
        return float4(saturate(float3(r, g, b)), 1.0);
    }
}
"#;

const OVERLAY_GLASS_HLSL: &str = r#"
cbuffer GlassCb : register(b0) {
    float4 info;      // xy = surf_size, z = blur_radius_px, w = rect_count
    float4 rects[4];
    float4 radii;
};

Texture2D<float4> overlay_tex  : register(t0);
Texture2D<float4> backdrop_tex : register(t1);
SamplerState      overlay_samp : register(s0);
SamplerState      backdrop_samp: register(s1);

struct VsOut {
    float4 pos : SV_Position;
    float2 uv  : TEXCOORD0;
};

VsOut vs_main(uint vid : SV_VertexID) {
    float x = float((vid << 1u) & 2u);
    float y = float(vid & 2u);
    VsOut o;
    o.pos = float4(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    o.uv = float2(x, y);
    return o;
}

float glass_rrect_cov(float2 p, float4 rect, float radius) {
    float2 center = rect.xy + rect.zw * 0.5;
    float r = min(radius, min(rect.z, rect.w) * 0.5);
    float2 q = abs(p - center) - (rect.zw * 0.5 - float2(r, r));
    float dist = length(max(q, float2(0.0, 0.0))) + min(max(q.x, q.y), 0.0) - r;
    return saturate(0.5 - dist);
}

float3 sample_frosted_backdrop(float2 uv, float2 px_step) {
    float2 r1 = px_step * 0.45;
    float2 r2 = px_step * 0.95;
    float2 d1 = r1 * 0.7071;
    float2 d2 = r2 * 0.7071;
    float3 acc = backdrop_tex.SampleLevel(backdrop_samp, uv, 0.0).rgb * 0.16;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2( r1.x, 0.0)), 0.0).rgb * 0.09;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(-r1.x, 0.0)), 0.0).rgb * 0.09;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(0.0,  r1.y)), 0.0).rgb * 0.09;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(0.0, -r1.y)), 0.0).rgb * 0.09;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2( d1.x,  d1.y)), 0.0).rgb * 0.06;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(-d1.x,  d1.y)), 0.0).rgb * 0.06;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2( d1.x, -d1.y)), 0.0).rgb * 0.06;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(-d1.x, -d1.y)), 0.0).rgb * 0.06;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2( r2.x, 0.0)), 0.0).rgb * 0.035;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(-r2.x, 0.0)), 0.0).rgb * 0.035;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(0.0,  r2.y)), 0.0).rgb * 0.035;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(0.0, -r2.y)), 0.0).rgb * 0.035;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2( d2.x,  d2.y)), 0.0).rgb * 0.025;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(-d2.x,  d2.y)), 0.0).rgb * 0.025;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2( d2.x, -d2.y)), 0.0).rgb * 0.025;
    acc += backdrop_tex.SampleLevel(backdrop_samp, saturate(uv + float2(-d2.x, -d2.y)), 0.0).rgb * 0.025;
    return acc;
}

float4 ps_main(VsOut inp) : SV_Target {
    float4 ov = overlay_tex.SampleLevel(overlay_samp, inp.uv, 0.0);
    float count = info.w;
    if (count < 0.5) {
        return ov;
    }
    float2 p = inp.pos.xy;
    float cov = glass_rrect_cov(p, rects[0], radii.x);
    if (count > 1.5) {
        cov = max(cov, glass_rrect_cov(p, rects[1], radii.y));
    }
    if (count > 2.5) {
        cov = max(cov, glass_rrect_cov(p, rects[2], radii.z));
    }
    if (count > 3.5) {
        cov = max(cov, glass_rrect_cov(p, rects[3], radii.w));
    }
    if (cov <= 0.001) {
        return ov;
    }
    float2 px_step = float2(info.z, info.z) / max(info.xy, float2(1.0, 1.0));
    float3 blurred = sample_frosted_backdrop(inp.uv, px_step);
    float3 frosted_rgb = ov.rgb * ov.a + blurred * (1.0 - ov.a);
    float out_a = cov + ov.a * (1.0 - cov);
    float3 pm = frosted_rgb * cov + (ov.rgb * ov.a) * (1.0 - cov);
    return float4(pm / max(out_a, 0.0001), out_a);
}
"#;

const TERM_BLIT_HLSL: &str = r#"
Texture2D<float4> term_tex : register(t0);
SamplerState      term_smp : register(s0);

struct VsOut {
    float4 pos : SV_Position;
    float2 uv  : TEXCOORD0;
};

VsOut vs_main(uint vid : SV_VertexID) {
    float x = float((vid << 1u) & 2u);
    float y = float(vid & 2u);
    VsOut o;
    o.pos = float4(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    o.uv = float2(x, y);
    return o;
}

float4 ps_main(VsOut inp) : SV_Target {
    return term_tex.SampleLevel(term_smp, inp.uv, 0.0);
}
"#;

struct FallbackYuvTextures {
    width: u32,
    height: u32,
    chroma: ChromaMode,
    tex_y: ID3D11Texture2D,
    srv_y: ID3D11ShaderResourceView,
    tex_u: ID3D11Texture2D,
    srv_u: ID3D11ShaderResourceView,
    tex_v: ID3D11Texture2D,
    srv_v: ID3D11ShaderResourceView,
}

pub(crate) struct WinD3d11Core {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    multithread: Option<ID3D11Multithread>,
    swapchain: IDXGISwapChain1,
    backbuffer_rtv: Option<ID3D11RenderTargetView>,
    allow_tearing: bool,
    vsync: bool,
    pub(crate) surface_width: u32,
    pub(crate) surface_height: u32,

    // Pipelines & states
    yuv_vs: ID3D11VertexShader,
    yuv_ps: ID3D11PixelShader,
    yuv_cb: ID3D11Buffer,
    overlay_vs: ID3D11VertexShader,
    overlay_ps: ID3D11PixelShader,
    glass_cb: ID3D11Buffer,
    term_vs: ID3D11VertexShader,
    term_ps: ID3D11PixelShader,
    sampler_linear: ID3D11SamplerState,
    sampler_point: ID3D11SamplerState,
    blend_alpha: ID3D11BlendState,
    rasterizer_scissor: ID3D11RasterizerState,

    // Video frame backing (either pinned zero-copy VRAM surface OR fallback uploaded textures)
    pinned_gpu_surface: Option<Arc<GpuDecodedSurface>>,
    active_uv_crop: (f32, f32),
    fallback_yuv: FallbackYuvTextures,
    last_uniforms: Option<D3d11PresentCb>,
    zero_copy_frames: u64,
    cpu_upload_frames: u64,

    // Shared pure-CPU overlay rasterizer + D3D11 RGBA/Backdrop textures
    overlay_cpu: overlay::OverlayCpuSurface,
    overlay_tex: ID3D11Texture2D,
    overlay_srv: ID3D11ShaderResourceView,
    overlay_dims: (u32, u32),
    backdrop_tex: ID3D11Texture2D,
    backdrop_rtv: ID3D11RenderTargetView,
    backdrop_srv: ID3D11ShaderResourceView,
    backdrop_dims: (u32, u32),

    // Terminal D3D11 RGBA backing texture (allocated lazily when terminal is active)
    term_tex: Option<ID3D11Texture2D>,
    term_srv: Option<ID3D11ShaderResourceView>,
    term_dims: (u32, u32),
}

impl Drop for WinD3d11Core {
    fn drop(&mut self) {
        aether_codec::gpu_surface::clear_shared_d3d11_render_device_if_same(&self.device);
    }
}

unsafe fn create_2d_tex_with_srv(
    device: &ID3D11Device,
    w: u32,
    h: u32,
    format: DXGI_FORMAT,
    render_target: bool,
) -> anyhow::Result<(
    ID3D11Texture2D,
    ID3D11ShaderResourceView,
    Option<ID3D11RenderTargetView>,
)> {
    let bind_flags = if render_target {
        (D3D11_BIND_SHADER_RESOURCE.0 | D3D11_BIND_RENDER_TARGET.0) as u32
    } else {
        D3D11_BIND_SHADER_RESOURCE.0 as u32
    };
    let desc = D3D11_TEXTURE2D_DESC {
        Width: w.max(1),
        Height: h.max(1),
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
    let mut tex_opt: Option<ID3D11Texture2D> = None;
    device
        .CreateTexture2D(&desc, None, Some(&mut tex_opt))
        .context("D3D11 CreateTexture2D")?;
    let tex = tex_opt.ok_or_else(|| anyhow!("CreateTexture2D returned None"))?;
    let res: ID3D11Resource = tex.cast().context("cast Texture2D to Resource")?;
    let srv_desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
        Format: format,
        ViewDimension: D3D_SRV_DIMENSION_TEXTURE2D,
        Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
            Texture2D: D3D11_TEX2D_SRV {
                MostDetailedMip: 0,
                MipLevels: 1,
            },
        },
    };
    let mut srv_opt: Option<ID3D11ShaderResourceView> = None;
    device
        .CreateShaderResourceView(&res, Some(&srv_desc), Some(&mut srv_opt))
        .context("D3D11 CreateShaderResourceView")?;
    let srv = srv_opt.ok_or_else(|| anyhow!("CreateShaderResourceView returned None"))?;
    let rtv = if render_target {
        let mut rtv_opt: Option<ID3D11RenderTargetView> = None;
        device
            .CreateRenderTargetView(&res, None, Some(&mut rtv_opt))
            .context("D3D11 CreateRenderTargetView")?;
        Some(rtv_opt.ok_or_else(|| anyhow!("CreateRenderTargetView returned None"))?)
    } else {
        None
    };
    Ok((tex, srv, rtv))
}

unsafe fn create_dynamic_cb<T: Copy>(
    device: &ID3D11Device,
    initial: &T,
) -> anyhow::Result<ID3D11Buffer> {
    let desc = D3D11_BUFFER_DESC {
        ByteWidth: std::mem::size_of::<T>() as u32,
        Usage: D3D11_USAGE_DYNAMIC,
        BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
        CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
        MiscFlags: 0,
        StructureByteStride: 0,
    };
    let init = D3D11_SUBRESOURCE_DATA {
        pSysMem: (initial as *const T) as *const c_void,
        SysMemPitch: 0,
        SysMemSlicePitch: 0,
    };
    let mut buf: Option<ID3D11Buffer> = None;
    device
        .CreateBuffer(&desc, Some(&init), Some(&mut buf))
        .context("D3D11 CreateBuffer(cbuffer)")?;
    buf.ok_or_else(|| anyhow!("CreateBuffer returned None"))
}

unsafe fn write_dynamic_cb<T: Copy>(
    context: &ID3D11DeviceContext,
    buf: &ID3D11Buffer,
    value: &T,
) {
    let Ok(res) = buf.cast::<ID3D11Resource>() else {
        return;
    };
    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
    if context
        .Map(&res, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mapped))
        .is_ok()
        && !mapped.pData.is_null()
    {
        *(mapped.pData as *mut T) = *value;
        context.Unmap(&res, 0);
    }
}

unsafe fn create_fallback_yuv(
    device: &ID3D11Device,
    width: u32,
    height: u32,
    chroma: ChromaMode,
) -> anyhow::Result<FallbackYuvTextures> {
    let w = width.max(2);
    let h = height.max(2);
    let (tex_y, srv_y, _) = create_2d_tex_with_srv(device, w, h, DXGI_FORMAT_R8_UNORM, false)?;
    let (tex_u, srv_u, tex_v, srv_v) = match chroma {
        ChromaMode::Nv12 => {
            let (tu, su, _) = create_2d_tex_with_srv(
                device,
                (w / 2).max(1),
                (h / 2).max(1),
                DXGI_FORMAT_R8G8_UNORM,
                false,
            )?;
            let (tv, sv, _) = create_2d_tex_with_srv(device, 1, 1, DXGI_FORMAT_R8_UNORM, false)?;
            (tu, su, tv, sv)
        }
        ChromaMode::I420 => {
            let (tu, su, _) = create_2d_tex_with_srv(
                device,
                (w / 2).max(1),
                (h / 2).max(1),
                DXGI_FORMAT_R8_UNORM,
                false,
            )?;
            let (tv, sv, _) = create_2d_tex_with_srv(
                device,
                (w / 2).max(1),
                (h / 2).max(1),
                DXGI_FORMAT_R8_UNORM,
                false,
            )?;
            (tu, su, tv, sv)
        }
        ChromaMode::Yuv444 => {
            let (tu, su, _) = create_2d_tex_with_srv(device, w, h, DXGI_FORMAT_R8_UNORM, false)?;
            let (tv, sv, _) = create_2d_tex_with_srv(device, w, h, DXGI_FORMAT_R8_UNORM, false)?;
            (tu, su, tv, sv)
        }
    };
    Ok(FallbackYuvTextures {
        width: w,
        height: h,
        chroma,
        tex_y,
        srv_y,
        tex_u,
        srv_u,
        tex_v,
        srv_v,
    })
}

unsafe fn select_d3d11_device(
) -> anyhow::Result<(
    ID3D11Device,
    ID3D11DeviceContext,
    Option<ID3D11Multithread>,
    LUID,
    u32,
    String,
)> {
    let high_perf = matches!(
        std::env::var("AETHER_GPU_HIGH_PERF")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "on" | "true" | "yes"
    );

    let flags = D3D11_CREATE_DEVICE_FLAG(
        D3D11_CREATE_DEVICE_VIDEO_SUPPORT.0 | D3D11_CREATE_DEVICE_BGRA_SUPPORT.0,
    );
    let levels = [D3D_FEATURE_LEVEL_11_0];

    if let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() {
        let mut candidates: Vec<(bool, usize, IDXGIAdapter, LUID, u32, String)> = Vec::new();
        let mut idx = 0u32;
        while let Ok(a1) = factory.EnumAdapters1(idx) {
            idx += 1;
            if let Ok(desc) = a1.GetDesc1() {
                let is_sw = (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0
                    || desc.VendorId == 0x1414;
                if !is_sw {
                    let has_output = a1.EnumOutputs(0).is_ok();
                    let end = desc
                        .Description
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(desc.Description.len());
                    let name = String::from_utf16_lossy(&desc.Description[..end]);
                    if let Ok(base) = a1.cast::<IDXGIAdapter>() {
                        candidates.push((
                            has_output,
                            desc.DedicatedVideoMemory,
                            base,
                            desc.AdapterLuid,
                            desc.VendorId,
                            name,
                        ));
                    }
                }
            }
        }
        // Prefer hardware adapters with attached display outputs. Under default LowPower mode,
        // pick the smaller-VRAM output adapter (iGPU on Optimus laptops -> avoids waking dGPU and
        // matches DXGI scanout); under HighPerformance, pick the largest-VRAM dGPU.
        if high_perf {
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        } else {
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        }

        for (_, _, adapter, luid, vendor_id, name) in candidates {
            let mut dev: Option<ID3D11Device> = None;
            let mut ctx: Option<ID3D11DeviceContext> = None;
            if D3D11CreateDevice(
                Some(&adapter),
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                flags,
                Some(&levels),
                D3D11_SDK_VERSION,
                Some(&mut dev),
                None,
                Some(&mut ctx),
            )
            .is_ok()
            {
                if let (Some(device), Some(context)) = (dev, ctx) {
                    let multithread = device.cast::<ID3D11Multithread>().ok();
                    if let Some(ref mt) = multithread {
                        let _ = mt.SetMultithreadProtected(BOOL(1));
                    }
                    return Ok((device, context, multithread, luid, vendor_id, name));
                }
            }
        }
    }

    // Fallback: default hardware adapter or WARP software rasterizer.
    for drv in [D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP] {
        let mut dev: Option<ID3D11Device> = None;
        let mut ctx: Option<ID3D11DeviceContext> = None;
        if D3D11CreateDevice(
            None,
            drv,
            None,
            flags,
            Some(&levels),
            D3D11_SDK_VERSION,
            Some(&mut dev),
            None,
            Some(&mut ctx),
        )
        .is_ok()
        {
            if let (Some(device), Some(context)) = (dev, ctx) {
                let multithread = device.cast::<ID3D11Multithread>().ok();
                if let Some(ref mt) = multithread {
                    let _ = mt.SetMultithreadProtected(BOOL(1));
                }
                let (luid, vendor_id) = device
                    .cast::<IDXGIDevice>()
                    .ok()
                    .and_then(|d| d.GetAdapter().ok())
                    .and_then(|a| a.cast::<windows::Win32::Graphics::Dxgi::IDXGIAdapter1>().ok())
                    .and_then(|a1| a1.GetDesc1().ok())
                    .map(|d| (d.AdapterLuid, d.VendorId))
                    .unwrap_or((LUID::default(), 0));
                return Ok((
                    device,
                    context,
                    multithread,
                    luid,
                    vendor_id,
                    "Default D3D11".into(),
                ));
            }
        }
    }
    Err(anyhow!("failed to create D3D11 device"))
}

impl WinD3d11Core {
    pub(crate) fn new(
        hwnd_raw: isize,
        width: u32,
        height: u32,
        initial_video_w: u32,
        initial_video_h: u32,
        initial_uniforms: &PresentUniforms,
    ) -> anyhow::Result<Self> {
        let hwnd = HWND(hwnd_raw as *mut c_void);
        let surf_w = width.max(1);
        let surf_h = height.max(1);

        let vsync = matches!(
            std::env::var("AETHER_VSYNC")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        );

        unsafe {
            let (device, context, multithread, adapter_luid, vendor_id, adapter_name) =
                select_d3d11_device()?;

            let dxgi_dev: IDXGIDevice = device.cast().context("cast ID3D11Device -> IDXGIDevice")?;
            let adapter = dxgi_dev.GetAdapter().context("IDXGIDevice::GetAdapter")?;
            let factory2: IDXGIFactory2 = adapter
                .GetParent()
                .context("IDXGIAdapter::GetParent(IDXGIFactory2)")?;

            let mut allow_tearing = false;
            if let Ok(factory5) = factory2.cast::<IDXGIFactory5>() {
                let mut supported = BOOL(0);
                if factory5
                    .CheckFeatureSupport(
                        DXGI_FEATURE_PRESENT_ALLOW_TEARING,
                        (&mut supported as *mut BOOL) as *mut c_void,
                        std::mem::size_of::<BOOL>() as u32,
                    )
                    .is_ok()
                {
                    allow_tearing = supported.as_bool();
                }
            }
            if vsync {
                allow_tearing = false;
            }

            let sc_flags = if allow_tearing {
                DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 as u32
            } else {
                0
            };
            let sc_desc = DXGI_SWAP_CHAIN_DESC1 {
                Width: surf_w,
                Height: surf_h,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                Stereo: BOOL(0),
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                BufferCount: if allow_tearing { 2 } else { 3 },
                Scaling: DXGI_SCALING_STRETCH,
                SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                Flags: sc_flags,
            };
            let swapchain = factory2
                .CreateSwapChainForHwnd(&device, hwnd, &sc_desc, None, None)
                .context("CreateSwapChainForHwnd")?;
            let _ = factory2.MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);

            let backbuf: ID3D11Texture2D = swapchain
                .GetBuffer(0)
                .context("IDXGISwapChain1::GetBuffer(0)")?;
            let backbuf_res: ID3D11Resource = backbuf.cast().context("backbuf -> Resource")?;
            let mut rtv_opt: Option<ID3D11RenderTargetView> = None;
            device
                .CreateRenderTargetView(&backbuf_res, None, Some(&mut rtv_opt))
                .context("CreateRenderTargetView(backbuffer)")?;
            let backbuffer_rtv = rtv_opt.ok_or_else(|| anyhow!("backbuffer RTV is None"))?;

            // Compile minimal SM 5.0 shaders once via system `d3dcompiler_47.dll`.
            let yuv_vs_bc = compile_hlsl(YUV_PRESENT_HLSL, b"vs_main\0", b"vs_5_0\0")?;
            let yuv_ps_bc = compile_hlsl(YUV_PRESENT_HLSL, b"ps_main\0", b"ps_5_0\0")?;
            let ov_vs_bc = compile_hlsl(OVERLAY_GLASS_HLSL, b"vs_main\0", b"vs_5_0\0")?;
            let ov_ps_bc = compile_hlsl(OVERLAY_GLASS_HLSL, b"ps_main\0", b"ps_5_0\0")?;
            let tm_vs_bc = compile_hlsl(TERM_BLIT_HLSL, b"vs_main\0", b"vs_5_0\0")?;
            let tm_ps_bc = compile_hlsl(TERM_BLIT_HLSL, b"ps_main\0", b"ps_5_0\0")?;

            let mut yuv_vs = None;
            let mut yuv_ps = None;
            let mut overlay_vs = None;
            let mut overlay_ps = None;
            let mut term_vs = None;
            let mut term_ps = None;
            device.CreateVertexShader(&yuv_vs_bc, None, Some(&mut yuv_vs))?;
            device.CreatePixelShader(&yuv_ps_bc, None, Some(&mut yuv_ps))?;
            device.CreateVertexShader(&ov_vs_bc, None, Some(&mut overlay_vs))?;
            device.CreatePixelShader(&ov_ps_bc, None, Some(&mut overlay_ps))?;
            device.CreateVertexShader(&tm_vs_bc, None, Some(&mut term_vs))?;
            device.CreatePixelShader(&tm_ps_bc, None, Some(&mut term_ps))?;

            let cb_init =
                D3d11PresentCb::from_present(initial_uniforms, (1.0, 1.0), initial_video_w, initial_video_h);
            let yuv_cb = create_dynamic_cb(&device, &cb_init)?;
            let glass_zero = [0.0f32; 24];
            let glass_cb = create_dynamic_cb(&device, &glass_zero)?;

            let make_sampler = |filter| -> anyhow::Result<ID3D11SamplerState> {
                let sdesc = D3D11_SAMPLER_DESC {
                    Filter: filter,
                    AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
                    AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
                    AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
                    MipLODBias: 0.0,
                    MaxAnisotropy: 1,
                    ComparisonFunc: D3D11_COMPARISON_NEVER,
                    BorderColor: [0.0; 4],
                    MinLOD: 0.0,
                    MaxLOD: f32::MAX,
                };
                let mut smp = None;
                device.CreateSamplerState(&sdesc, Some(&mut smp))?;
                smp.ok_or_else(|| anyhow!("CreateSamplerState returned None"))
            };
            let sampler_linear = make_sampler(D3D11_FILTER_MIN_MAG_MIP_LINEAR)?;
            let sampler_point = make_sampler(D3D11_FILTER_MIN_MAG_MIP_POINT)?;

            let mut blend_desc = D3D11_BLEND_DESC::default();
            blend_desc.RenderTarget[0] = D3D11_RENDER_TARGET_BLEND_DESC {
                BlendEnable: BOOL(1),
                SrcBlend: D3D11_BLEND_SRC_ALPHA,
                DestBlend: D3D11_BLEND_INV_SRC_ALPHA,
                BlendOp: D3D11_BLEND_OP_ADD,
                SrcBlendAlpha: D3D11_BLEND_ONE,
                DestBlendAlpha: D3D11_BLEND_INV_SRC_ALPHA,
                BlendOpAlpha: D3D11_BLEND_OP_ADD,
                RenderTargetWriteMask: D3D11_COLOR_WRITE_ENABLE_ALL.0 as u8,
            };
            let mut blend_alpha = None;
            device.CreateBlendState(&blend_desc, Some(&mut blend_alpha))?;
            let blend_alpha = blend_alpha.ok_or_else(|| anyhow!("CreateBlendState returned None"))?;

            let rast_desc = D3D11_RASTERIZER_DESC {
                FillMode: D3D11_FILL_SOLID,
                CullMode: D3D11_CULL_NONE,
                FrontCounterClockwise: BOOL(0),
                DepthBias: 0,
                DepthBiasClamp: 0.0,
                SlopeScaledDepthBias: 0.0,
                DepthClipEnable: BOOL(1),
                ScissorEnable: BOOL(1),
                MultisampleEnable: BOOL(0),
                AntialiasedLineEnable: BOOL(0),
            };
            let mut rasterizer_scissor = None;
            device.CreateRasterizerState(&rast_desc, Some(&mut rasterizer_scissor))?;
            let rasterizer_scissor =
                rasterizer_scissor.ok_or_else(|| anyhow!("CreateRasterizerState returned None"))?;

            let fallback_yuv =
                create_fallback_yuv(&device, initial_video_w, initial_video_h, ChromaMode::Nv12)?;
            let (overlay_tex, overlay_srv, _) =
                create_2d_tex_with_srv(&device, 16, 16, DXGI_FORMAT_R8G8B8A8_UNORM, false)?;
            let (backdrop_tex, backdrop_srv, backdrop_rtv_opt) =
                create_2d_tex_with_srv(&device, 4, 4, DXGI_FORMAT_B8G8R8A8_UNORM, true)?;
            let backdrop_rtv = backdrop_rtv_opt.ok_or_else(|| anyhow!("backdrop RTV is None"))?;

            // Register this single multithread-protected D3D11 device globally so MF-DXVA, AMD
            // AMF, and NVIDIA NVDEC bind straight onto it for true VRAM-to-VRAM zero-copy!
            aether_codec::gpu_surface::register_shared_d3d11_render_device(
                aether_codec::gpu_surface::SharedRenderD3d11Device {
                    device: device.clone(),
                    context: context.clone(),
                    multithread: multithread.clone(),
                    adapter_luid,
                    vendor_id,
                },
            );

            tracing::info!(
                "Native Windows D3D11 zero-copy viewport active: adapter='{}' (vendor=0x{:04x}, tearing={}, vsync={})",
                adapter_name.trim(),
                vendor_id,
                allow_tearing,
                vsync
            );

            Ok(Self {
                device,
                context,
                multithread,
                swapchain,
                backbuffer_rtv: Some(backbuffer_rtv),
                allow_tearing,
                vsync,
                surface_width: surf_w,
                surface_height: surf_h,
                yuv_vs: yuv_vs.unwrap(),
                yuv_ps: yuv_ps.unwrap(),
                yuv_cb,
                overlay_vs: overlay_vs.unwrap(),
                overlay_ps: overlay_ps.unwrap(),
                glass_cb,
                term_vs: term_vs.unwrap(),
                term_ps: term_ps.unwrap(),
                sampler_linear,
                sampler_point,
                blend_alpha,
                rasterizer_scissor,
                pinned_gpu_surface: None,
                active_uv_crop: (1.0, 1.0),
                fallback_yuv,
                last_uniforms: Some(cb_init),
                zero_copy_frames: 0,
                cpu_upload_frames: 0,
                overlay_cpu: overlay::OverlayCpuSurface::new(),
                overlay_tex,
                overlay_srv,
                overlay_dims: (16, 16),
                backdrop_tex,
                backdrop_rtv,
                backdrop_srv,
                backdrop_dims: (4, 4),
                term_tex: None,
                term_srv: None,
                term_dims: (0, 0),
            })
        }
    }

    pub(crate) fn resize(&mut self, width: u32, height: u32) {
        let w = width.max(1);
        let h = height.max(1);
        if w == self.surface_width && h == self.surface_height && self.backbuffer_rtv.is_some() {
            return;
        }
        unsafe {
            if let Some(ref mt) = self.multithread {
                mt.Enter();
            }
            let no_rtv: [Option<ID3D11RenderTargetView>; 1] = [None];
            self.context.OMSetRenderTargets(Some(&no_rtv), None);
            self.backbuffer_rtv = None;
            self.context.Flush();
            let flags = if self.allow_tearing {
                DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING
            } else {
                DXGI_SWAP_CHAIN_FLAG(0)
            };
            if self
                .swapchain
                .ResizeBuffers(0, w, h, DXGI_FORMAT_UNKNOWN, flags)
                .is_ok()
            {
                self.surface_width = w;
                self.surface_height = h;
                if let Ok(bb) = self.swapchain.GetBuffer::<ID3D11Texture2D>(0) {
                    if let Ok(res) = bb.cast::<ID3D11Resource>() {
                        let mut rtv = None;
                        if self
                            .device
                            .CreateRenderTargetView(&res, None, Some(&mut rtv))
                            .is_ok()
                        {
                            self.backbuffer_rtv = rtv;
                        }
                    }
                }
            }
            if let Some(ref mt) = self.multithread {
                mt.Leave();
            }
        }
    }

    pub(crate) fn update_present_uniforms(
        &mut self,
        uniforms: &PresentUniforms,
        video_w: u32,
        video_h: u32,
    ) {
        let cb = D3d11PresentCb::from_present(uniforms, self.active_uv_crop, video_w, video_h);
        if self
            .last_uniforms
            .is_some_and(|prev| bytemuck::bytes_of(&prev) == bytemuck::bytes_of(&cb))
        {
            return;
        }
        unsafe {
            if let Some(ref mt) = self.multithread {
                mt.Enter();
            }
            write_dynamic_cb(&self.context, &self.yuv_cb, &cb);
            if let Some(ref mt) = self.multithread {
                mt.Leave();
            }
        }
        self.last_uniforms = Some(cb);
    }

    /// Binds a VRAM zero-copy surface directly (0 copy, 0 Map, 0 UpdateSubresource) or uploads
    /// fallback staging/CPU YUV planes into our D3D11 fallback textures.
    pub(crate) fn upload_frame(&mut self, frame: &DecodedYuvPlanes) -> bool {
        if frame.width < 2 || frame.height < 2 || frame.width > 16384 || frame.height > 16384 {
            return false;
        }
        if frame.chroma == ChromaMode::Nv12 {
            if let Some(ref surf) = frame.gpu_surface {
                if let Some(gpu_tex) = surf.win_d3d11_gpu_texture() {
                    if gpu_tex.same_device(&self.device) {
                        self.pinned_gpu_surface = Some(Arc::clone(surf));
                        self.active_uv_crop = gpu_tex.uv_crop_scale();
                        self.zero_copy_frames = self.zero_copy_frames.saturating_add(1);
                        if self.zero_copy_frames == 1 {
                            tracing::info!(
                                "Native D3D11 VRAM zero-copy active ({}x{}, tex={}x{}, crop=({:.4},{:.4}))",
                                frame.width,
                                frame.height,
                                gpu_tex.tex_width(),
                                gpu_tex.tex_height(),
                                self.active_uv_crop.0,
                                self.active_uv_crop.1
                            );
                        }
                        return true;
                    }
                }
            }
        }

        // Fallback path: staging surface or CPU planes -> D3D11 UpdateSubresource.
        self.pinned_gpu_surface = None;
        self.active_uv_crop = (1.0, 1.0);
        unsafe {
            if self.fallback_yuv.width != frame.width
                || self.fallback_yuv.height != frame.height
                || self.fallback_yuv.chroma != frame.chroma
            {
                if let Ok(new_fb) =
                    create_fallback_yuv(&self.device, frame.width, frame.height, frame.chroma)
                {
                    self.fallback_yuv = new_fb;
                } else {
                    return false;
                }
            }

            if frame.chroma == ChromaMode::Nv12 {
                if let Some(ref surf) = frame.gpu_surface {
                    let ok = surf
                        .with_locked_nv12(|view| {
                            if view.width != self.fallback_yuv.width
                                || view.height != self.fallback_yuv.height
                            {
                                return false;
                            }
                            if let Some(ref mt) = self.multithread {
                                mt.Enter();
                            }
                            let uploaded = if let (Ok(ry), Ok(ruv)) = (
                                self.fallback_yuv.tex_y.cast::<ID3D11Resource>(),
                                self.fallback_yuv.tex_u.cast::<ID3D11Resource>(),
                            ) {
                                self.context.UpdateSubresource(
                                    &ry,
                                    0,
                                    None,
                                    view.y_bytes.as_ptr() as *const c_void,
                                    view.y_stride as u32,
                                    0,
                                );
                                self.context.UpdateSubresource(
                                    &ruv,
                                    0,
                                    None,
                                    view.uv_bytes.as_ptr() as *const c_void,
                                    view.uv_stride as u32,
                                    0,
                                );
                                true
                            } else {
                                false
                            };
                            if let Some(ref mt) = self.multithread {
                                mt.Leave();
                            }
                            uploaded
                        })
                        .unwrap_or(false);
                    if ok {
                        self.zero_copy_frames = self.zero_copy_frames.saturating_add(1);
                        return true;
                    }
                }
            }

            // Tight CPU planes upload:
            let w = frame.width as usize;
            let h = frame.height as usize;
            if frame.y_plane.len() < w * h {
                return false;
            }
            if let Some(ref mt) = self.multithread {
                mt.Enter();
            }
            if let Ok(ry) = self.fallback_yuv.tex_y.cast::<ID3D11Resource>() {
                self.context.UpdateSubresource(
                    &ry,
                    0,
                    None,
                    frame.y_plane.as_ptr() as *const c_void,
                    frame.width,
                    0,
                );
            }
            match frame.chroma {
                ChromaMode::Nv12 => {
                    if frame.u_plane.len() >= w * (h / 2) {
                        if let Ok(ruv) = self.fallback_yuv.tex_u.cast::<ID3D11Resource>() {
                            self.context.UpdateSubresource(
                                &ruv,
                                0,
                                None,
                                frame.u_plane.as_ptr() as *const c_void,
                                frame.width,
                                0,
                            );
                        }
                    }
                }
                ChromaMode::I420 => {
                    let cw = frame.width / 2;
                    let need = (cw as usize) * (h / 2);
                    if frame.u_plane.len() >= need && frame.v_plane.len() >= need {
                        if let (Ok(ru), Ok(rv)) = (
                            self.fallback_yuv.tex_u.cast::<ID3D11Resource>(),
                            self.fallback_yuv.tex_v.cast::<ID3D11Resource>(),
                        ) {
                            self.context.UpdateSubresource(
                                &ru,
                                0,
                                None,
                                frame.u_plane.as_ptr() as *const c_void,
                                cw,
                                0,
                            );
                            self.context.UpdateSubresource(
                                &rv,
                                0,
                                None,
                                frame.v_plane.as_ptr() as *const c_void,
                                cw,
                                0,
                            );
                        }
                    }
                }
                ChromaMode::Yuv444 => {
                    if frame.u_plane.len() >= w * h && frame.v_plane.len() >= w * h {
                        if let (Ok(ru), Ok(rv)) = (
                            self.fallback_yuv.tex_u.cast::<ID3D11Resource>(),
                            self.fallback_yuv.tex_v.cast::<ID3D11Resource>(),
                        ) {
                            self.context.UpdateSubresource(
                                &ru,
                                0,
                                None,
                                frame.u_plane.as_ptr() as *const c_void,
                                frame.width,
                                0,
                            );
                            self.context.UpdateSubresource(
                                &rv,
                                0,
                                None,
                                frame.v_plane.as_ptr() as *const c_void,
                                frame.width,
                                0,
                            );
                        }
                    }
                }
            }
            if let Some(ref mt) = self.multithread {
                mt.Leave();
            }
            self.cpu_upload_frames = self.cpu_upload_frames.saturating_add(1);
            false
        }
    }

    pub(crate) fn shrink_for_minimize(&mut self) {
        self.overlay_cpu.shrink_for_minimize();
        self.pinned_gpu_surface = None;
        self.term_tex = None;
        self.term_srv = None;
        self.term_dims = (0, 0);
        unsafe {
            if let Some(ref mt) = self.multithread {
                mt.Enter();
            }
            if self.overlay_dims != (16, 16) {
                if let Ok((t, s, _)) =
                    create_2d_tex_with_srv(&self.device, 16, 16, DXGI_FORMAT_R8G8B8A8_UNORM, false)
                {
                    self.overlay_tex = t;
                    self.overlay_srv = s;
                    self.overlay_dims = (16, 16);
                }
            }
            if self.backdrop_dims != (4, 4) {
                if let Ok((t, s, Some(r))) =
                    create_2d_tex_with_srv(&self.device, 4, 4, DXGI_FORMAT_B8G8R8A8_UNORM, true)
                {
                    self.backdrop_tex = t;
                    self.backdrop_srv = s;
                    self.backdrop_rtv = r;
                    self.backdrop_dims = (4, 4);
                }
            }
            self.context.Flush();
            if let Some(ref mt) = self.multithread {
                mt.Leave();
            }
        }
    }

    pub(crate) fn release_terminal_gpu_tex(&mut self) {
        self.term_tex = None;
        self.term_srv = None;
        self.term_dims = (0, 0);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_frame(
        &mut self,
        window: &Window,
        ui_scale: f32,
        top_px: u32,
        now_fs: bool,
        has_first_frame: bool,
        use_nearest: bool,
        window_focused: bool,
        overlay_state: &mut overlay::OverlayState,
        active_term: Option<(
            &mut terminal_win::TerminalCanvasRenderer,
            &mut terminal_win::EmbeddedTerminal,
        )>,
    ) {
        let Some(ref rtv) = self.backbuffer_rtv else {
            return;
        };
        let tex_w = self.surface_width.max(1);
        let tex_h = self.surface_height.max(1);
        let showing_terminal = active_term.is_some();

        // 1. Prepare terminal RGBA texture if terminal tab is active.
        if let Some((tr, term)) = active_term {
            let canvas_w = tex_w.max(1);
            let canvas_h = tex_h.saturating_sub(top_px).max(1);
            if let Some((pixels, tw, th, _)) =
                tr.prepare_cpu(window, canvas_w, canvas_h, top_px, window_focused, term)
            {
                unsafe {
                    if let Some(ref mt) = self.multithread {
                        mt.Enter();
                    }
                    if self.term_dims != (tw, th) || self.term_tex.is_none() {
                        if let Ok((t, s, _)) = create_2d_tex_with_srv(
                            &self.device,
                            tw,
                            th,
                            DXGI_FORMAT_R8G8B8A8_UNORM,
                            false,
                        ) {
                            self.term_tex = Some(t);
                            self.term_srv = Some(s);
                            self.term_dims = (tw, th);
                        }
                    }
                    if let Some(ref tex) = self.term_tex {
                        if let Ok(res) = tex.cast::<ID3D11Resource>() {
                            self.context.UpdateSubresource(
                                &res,
                                0,
                                None,
                                pixels.as_ptr() as *const c_void,
                                tw * 4,
                                0,
                            );
                        }
                    }
                    if let Some(ref mt) = self.multithread {
                        mt.Leave();
                    }
                }
            }
        }

        // 2. Prepare overlay CPU canvas & upload only when dirty/resized.
        let ov_info = self
            .overlay_cpu
            .prepare(tex_w, tex_h, ui_scale, overlay_state);

        let clear_color: [f32; 4] = if now_fs {
            [0.0, 0.0, 0.0, 1.0]
        } else {
            [0.945, 0.961, 0.976, 1.0]
        };

        // Resolve video SRVs (direct pinned VRAM zero-copy SRVs OR fallback YUV SRVs).
        let (vid_srv_y, vid_srv_u, vid_srv_v) = if let Some(gpu_tex) = self
            .pinned_gpu_surface
            .as_deref()
            .and_then(GpuDecodedSurface::win_d3d11_gpu_texture)
        {
            let (sy, suv) = gpu_tex.srvs();
            (sy.clone(), suv.clone(), self.fallback_yuv.srv_v.clone())
        } else {
            (
                self.fallback_yuv.srv_y.clone(),
                self.fallback_yuv.srv_u.clone(),
                self.fallback_yuv.srv_v.clone(),
            )
        };

        unsafe {
            if let Some(ref mt) = self.multithread {
                mt.Enter();
            }

            if ov_info.resized || self.overlay_dims != (ov_info.tex_w, ov_info.tex_h) {
                if let Ok((t, s, _)) = create_2d_tex_with_srv(
                    &self.device,
                    ov_info.tex_w,
                    ov_info.tex_h,
                    DXGI_FORMAT_R8G8B8A8_UNORM,
                    false,
                ) {
                    self.overlay_tex = t;
                    self.overlay_srv = s;
                    self.overlay_dims = (ov_info.tex_w, ov_info.tex_h);
                }
            }
            if ov_info.needs_backdrop
                && self.backdrop_dims != (ov_info.backdrop_w, ov_info.backdrop_h)
            {
                if let Ok((t, s, Some(r))) = create_2d_tex_with_srv(
                    &self.device,
                    ov_info.backdrop_w,
                    ov_info.backdrop_h,
                    DXGI_FORMAT_B8G8R8A8_UNORM,
                    true,
                ) {
                    self.backdrop_tex = t;
                    self.backdrop_srv = s;
                    self.backdrop_rtv = r;
                    self.backdrop_dims = (ov_info.backdrop_w, ov_info.backdrop_h);
                }
            }
            if ov_info.uploaded {
                if let Ok(res) = self.overlay_tex.cast::<ID3D11Resource>() {
                    self.context.UpdateSubresource(
                        &res,
                        0,
                        None,
                        self.overlay_cpu.pixels().as_ptr() as *const c_void,
                        ov_info.tex_w * 4,
                        0,
                    );
                }
                write_dynamic_cb(&self.context, &self.glass_cb, self.overlay_cpu.glass_words());
            }

            self.context
                .IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            self.context.IASetInputLayout(None);
            self.context.RSSetState(&self.rasterizer_scissor);

            let yuv_srvs = [Some(vid_srv_y), Some(vid_srv_u), Some(vid_srv_v)];
            let no_srvs: [Option<ID3D11ShaderResourceView>; 3] = [None, None, None];
            let no_rtv: [Option<ID3D11RenderTargetView>; 1] = [None];
            let yuv_cbs = [Some(self.yuv_cb.clone())];

            // Pass 1 (on-demand): 1/4-res Frosted Glass Backdrop Pass (ONLY when popovers/modals open).
            if ov_info.needs_backdrop {
                let bd_w = self.backdrop_dims.0.max(1);
                let bd_h = self.backdrop_dims.1.max(1);
                let bd_rtv = [Some(self.backdrop_rtv.clone())];
                self.context.OMSetBlendState(None, None, 0xFFFF_FFFF);
                self.context.OMSetRenderTargets(Some(&bd_rtv), None);
                self.context
                    .ClearRenderTargetView(&self.backdrop_rtv, &clear_color);
                self.context.RSSetScissorRects(Some(&[RECT {
                    left: 0,
                    top: 0,
                    right: bd_w as i32,
                    bottom: bd_h as i32,
                }]));
                if showing_terminal {
                    if let Some(ref term_srv) = self.term_srv {
                        let bd_top = (f64::from(top_px) * f64::from(bd_h) / f64::from(tex_h))
                            .round() as f32;
                        let bd_ch = (bd_h as f32 - bd_top).max(1.0);
                        self.context.RSSetViewports(Some(&[D3D11_VIEWPORT {
                            TopLeftX: 0.0,
                            TopLeftY: bd_top,
                            Width: bd_w as f32,
                            Height: bd_ch,
                            MinDepth: 0.0,
                            MaxDepth: 1.0,
                        }]));
                        self.context.VSSetShader(&self.term_vs, None);
                        self.context.PSSetShader(&self.term_ps, None);
                        self.context
                            .PSSetShaderResources(0, Some(&[Some(term_srv.clone())]));
                        self.context
                            .PSSetSamplers(0, Some(&[Some(self.sampler_point.clone())]));
                        self.context.Draw(3, 0);
                    }
                } else if has_first_frame {
                    self.context.RSSetViewports(Some(&[D3D11_VIEWPORT {
                        TopLeftX: 0.0,
                        TopLeftY: 0.0,
                        Width: bd_w as f32,
                        Height: bd_h as f32,
                        MinDepth: 0.0,
                        MaxDepth: 1.0,
                    }]));
                    self.context.VSSetShader(&self.yuv_vs, None);
                    self.context.PSSetShader(&self.yuv_ps, None);
                    self.context.VSSetConstantBuffers(0, Some(&yuv_cbs));
                    self.context.PSSetConstantBuffers(0, Some(&yuv_cbs));
                    self.context.PSSetShaderResources(0, Some(&yuv_srvs));
                    self.context.PSSetSamplers(
                        0,
                        Some(&[
                            Some(self.sampler_linear.clone()),
                            Some(self.sampler_linear.clone()),
                        ]),
                    );
                    self.context.Draw(3, 0);
                }
                self.context.PSSetShaderResources(0, Some(&no_srvs));
                self.context.OMSetRenderTargets(Some(&no_rtv), None);
            }

            // Pass 2: Main Swapchain Backbuffer Pass (Video/Terminal + Alpha-Blended Overlay).
            let main_rtv = [Some(rtv.clone())];
            self.context.OMSetBlendState(None, None, 0xFFFF_FFFF);
            self.context.OMSetRenderTargets(Some(&main_rtv), None);
            self.context.ClearRenderTargetView(rtv, &clear_color);

            if showing_terminal {
                if let Some(ref term_srv) = self.term_srv {
                    let canvas_h = tex_h.saturating_sub(top_px).max(1);
                    self.context.RSSetViewports(Some(&[D3D11_VIEWPORT {
                        TopLeftX: 0.0,
                        TopLeftY: top_px as f32,
                        Width: tex_w as f32,
                        Height: canvas_h as f32,
                        MinDepth: 0.0,
                        MaxDepth: 1.0,
                    }]));
                    self.context.RSSetScissorRects(Some(&[RECT {
                        left: 0,
                        top: top_px as i32,
                        right: tex_w as i32,
                        bottom: (top_px + canvas_h) as i32,
                    }]));
                    self.context.VSSetShader(&self.term_vs, None);
                    self.context.PSSetShader(&self.term_ps, None);
                    self.context
                        .PSSetShaderResources(0, Some(&[Some(term_srv.clone())]));
                    self.context
                        .PSSetSamplers(0, Some(&[Some(self.sampler_point.clone())]));
                    self.context.Draw(3, 0);
                }
            } else if has_first_frame {
                self.context.RSSetViewports(Some(&[D3D11_VIEWPORT {
                    TopLeftX: 0.0,
                    TopLeftY: 0.0,
                    Width: tex_w as f32,
                    Height: tex_h as f32,
                    MinDepth: 0.0,
                    MaxDepth: 1.0,
                }]));
                self.context.RSSetScissorRects(Some(&[RECT {
                    left: 0,
                    top: top_px as i32,
                    right: tex_w as i32,
                    bottom: tex_h as i32,
                }]));
                self.context.VSSetShader(&self.yuv_vs, None);
                self.context.PSSetShader(&self.yuv_ps, None);
                self.context.VSSetConstantBuffers(0, Some(&yuv_cbs));
                self.context.PSSetConstantBuffers(0, Some(&yuv_cbs));
                self.context.PSSetShaderResources(0, Some(&yuv_srvs));
                let smp = if use_nearest {
                    self.sampler_point.clone()
                } else {
                    self.sampler_linear.clone()
                };
                self.context.PSSetSamplers(
                    0,
                    Some(&[Some(smp), Some(self.sampler_linear.clone())]),
                );
                self.context.Draw(3, 0);
            }

            // Composite local FAB / Top Bar / Frosted Glass Overlay quad with alpha blending.
            let dx = ov_info.draw_x.min(tex_w.saturating_sub(1));
            let dy = ov_info.draw_y.min(tex_h.saturating_sub(1));
            let dw = ov_info.tex_w.min(tex_w.saturating_sub(dx)).max(1);
            let dh = ov_info.tex_h.min(tex_h.saturating_sub(dy)).max(1);
            self.context
                .OMSetBlendState(&self.blend_alpha, None, 0xFFFF_FFFF);
            self.context.RSSetViewports(Some(&[D3D11_VIEWPORT {
                TopLeftX: dx as f32,
                TopLeftY: dy as f32,
                Width: dw as f32,
                Height: dh as f32,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            }]));
            self.context.RSSetScissorRects(Some(&[RECT {
                left: dx as i32,
                top: dy as i32,
                right: (dx + dw) as i32,
                bottom: (dy + dh) as i32,
            }]));
            self.context.VSSetShader(&self.overlay_vs, None);
            self.context.PSSetShader(&self.overlay_ps, None);
            let glass_cbs = [Some(self.glass_cb.clone())];
            self.context.PSSetConstantBuffers(0, Some(&glass_cbs));
            let ov_srvs = [
                Some(self.overlay_srv.clone()),
                Some(self.backdrop_srv.clone()),
            ];
            self.context.PSSetShaderResources(0, Some(&ov_srvs));
            let ov_smps = [
                Some(self.sampler_point.clone()),
                Some(self.sampler_linear.clone()),
            ];
            self.context.PSSetSamplers(0, Some(&ov_smps));
            self.context.Draw(3, 0);

            // Unbind SRVs and RTV so decoder rings and future ResizeBuffers never hit hazards.
            self.context.PSSetShaderResources(0, Some(&no_srvs));
            self.context.OMSetRenderTargets(Some(&no_rtv), None);

            if let Some(ref mt) = self.multithread {
                mt.Leave();
            }

            // Present outside `ID3D11Multithread::Enter()` so any optional VSync wait never
            // blocks hardware decoder `CopySubresourceRegion` commands on the decoder thread!
            let sync = u32::from(self.vsync);
            let flags = if !self.vsync && self.allow_tearing {
                DXGI_PRESENT_ALLOW_TEARING
            } else {
                DXGI_PRESENT(0)
            };
            let _ = self.swapchain.Present(sync, flags);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d3d11_present_cb_layout_matches_hlsl_16_byte_registers() {
        assert_eq!(std::mem::size_of::<D3d11PresentCb>(), 64);
        assert_eq!(std::mem::align_of::<D3d11PresentCb>(), 4);
        let u = PresentUniforms {
            color_mode: 4,
            _pad0: 0,
            origin_x: 0.0,
            origin_y: 0.05,
            size_x: 1.0,
            size_y: 0.95,
            sharpen: 0.34,
            texels_per_px_x: 1.0,
            texels_per_px_y: 1.0,
            cas_strength: 0.4,
            catmull_upscale: 0.0,
            chroma_offset_x: 0.25,
        };
        let cb = D3d11PresentCb::from_present(&u, (1.0, 1080.0 / 1088.0), 1920, 1080);
        assert_eq!(cb.color_mode, 4);
        assert_eq!(cb.chroma_offset_x, 0.25);
        assert_eq!(cb.uv_scale_x, 1.0);
        assert!((cb.uv_scale_y - 1080.0 / 1088.0).abs() < 1e-6);
        assert_eq!(cb.video_w, 1920.0);
        assert_eq!(cb.video_h, 1080.0);
    }
}
