//! GPU color-space conversion and scaling (`BGRA8Unorm -> NV12`) via `ID3D11VideoProcessor`.
//!
//! Runs on the exact `ID3D11Device` that captured the desktop texture so the full-resolution
//! `BGRA` surface never crosses the PCIe bus to CPU memory. Outputs into a 4-surface `NV12`
//! VRAM ring pool (`BT.709` studio range `16..235`) that can be wrapped directly by
//! `MFCreateDXGISurfaceBuffer` and fed to a hardware H.264 encoder MFT on the same adapter.

use std::{collections::HashMap, ffi::c_void, mem::ManuallyDrop, sync::OnceLock};
use windows::{
    core::{Interface, PCSTR, PCWSTR},
    Win32::{
        Foundation::{BOOL, LUID, RECT},
        Graphics::{
            Direct3D::D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST,
            Direct3D11::{
                ID3D11Buffer, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread,
                ID3D11PixelShader, ID3D11RenderTargetView, ID3D11Resource,
                ID3D11ShaderResourceView, ID3D11Texture2D, ID3D11VertexShader,
                ID3D11VideoContext, ID3D11VideoContext1, ID3D11VideoDevice,
                ID3D11VideoProcessor, ID3D11VideoProcessorEnumerator,
                ID3D11VideoProcessorInputView, ID3D11VideoProcessorOutputView,
                D3D11_BIND_CONSTANT_BUFFER, D3D11_BIND_DECODER, D3D11_BIND_RENDER_TARGET,
                D3D11_BIND_SHADER_RESOURCE, D3D11_BIND_VIDEO_ENCODER, D3D11_BUFFER_DESC,
                D3D11_CPU_ACCESS_READ, D3D11_CPU_ACCESS_WRITE, D3D11_MAPPED_SUBRESOURCE,
                D3D11_MAP_READ, D3D11_MAP_WRITE_DISCARD, D3D11_SUBRESOURCE_DATA,
                D3D11_TEX2D_VPIV, D3D11_TEX2D_VPOV, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT,
                D3D11_USAGE_DYNAMIC, D3D11_USAGE_STAGING,
                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE, D3D11_VIDEO_PROCESSOR_COLOR_SPACE,
                D3D11_VIDEO_PROCESSOR_CONTENT_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC,
                D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0, D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC,
                D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0, D3D11_VIDEO_PROCESSOR_STREAM,
                D3D11_VIDEO_USAGE_PLAYBACK_NORMAL, D3D11_VIEWPORT, D3D11_VPIV_DIMENSION_TEXTURE2D,
                D3D11_VPOV_DIMENSION_TEXTURE2D,
            },
            Dxgi::{
                Common::{
                    DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709,
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709, DXGI_FORMAT,
                    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12, DXGI_FORMAT_R16G16B16A16_FLOAT,
                    DXGI_RATIONAL, DXGI_SAMPLE_DESC,
                },
                IDXGIDevice,
            },
        },
        System::LibraryLoader::{GetProcAddress, LoadLibraryW},
    },
};

/// 8-frame NV12 output surface ring (allocated lazily) so async hardware MFTs (Intel QSV / AMD
/// AMF, which hold 2-4 input surfaces in flight) plus `last_d3d11_surface` never collide with
/// `VideoProcessorBlt`, while avoiding unnecessary upfront UMA memory allocation.
const NV12_POOL_LEN: usize = 8;
const INTEL_PCI_VENDOR_ID: u32 = 0x8086;

/// Captured desktop VRAM texture plus the multithread-protected D3D11 device on the same adapter.
#[derive(Clone, Debug)]
pub struct D3d11FrameInput {
    pub device: ID3D11Device,
    pub context: ID3D11DeviceContext,
    pub texture: ID3D11Texture2D,
    pub adapter_luid: LUID,
    pub device_generation: u64,
    pub width: u32,
    pub height: u32,
    /// Active monitor Windows SDR white-level scale (`W = sdr_white_nits / 80.0`, default `1.0`).
    /// Used to normalize `DXGI_FORMAT_R16G16B16A16_FLOAT` HDR desktop captures without highlight
    /// blow-out or SDR washout.
    pub sdr_white_scale: f32,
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

unsafe fn compile_hlsl_bytecode(entry: &[u8], target: &[u8]) -> Result<Vec<u8>, String> {
    let compile_fn = load_d3d_compile().ok_or_else(|| "d3dcompiler_47.dll unavailable".to_string())?;
    let src = crate::colorimetry::HDR_TO_SDR_HLSL.as_bytes();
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
    if !err_blob.is_null() {
        let b = err_blob as *mut RawD3DBlob;
        ((*(*b).vtbl).release)(err_blob);
    }
    if hr < 0 || code_blob.is_null() {
        return Err(format!("D3DCompile failed (hr=0x{:08x})", hr as u32));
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
        Err("D3DCompile returned empty bytecode".into())
    } else {
        Ok(bytes)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HdrTonemapCb {
    sdr_white_scale: f32,
    _pad: [f32; 3],
}

/// Lazily initialized GPU shader pass converting Windows 11 HDR scRGB FP16 desktop captures
/// (`DXGI_FORMAT_R16G16B16A16_FLOAT`) into white-level normalized SDR `B8G8R8A8_UNORM` in VRAM
/// before `VideoProcessorBlt` -> `BT.709 Studio NV12`.
struct HdrTonemapPass {
    vs: ID3D11VertexShader,
    ps: ID3D11PixelShader,
    cb: ID3D11Buffer,
    last_scale: f32,
    sdr_tex: Option<ID3D11Texture2D>,
    sdr_rtv: Option<ID3D11RenderTargetView>,
    sdr_dims: (u32, u32),
    srv_cache: HashMap<usize, (ID3D11Texture2D, ID3D11ShaderResourceView)>,
}

impl HdrTonemapPass {
    unsafe fn new(device: &ID3D11Device) -> Result<Self, String> {
        let vs_bc = compile_hlsl_bytecode(b"vs_main\0", b"vs_5_0\0")?;
        let ps_bc = compile_hlsl_bytecode(b"ps_main\0", b"ps_5_0\0")?;
        let mut vs: Option<ID3D11VertexShader> = None;
        device
            .CreateVertexShader(&vs_bc, None, Some(&mut vs))
            .map_err(|e| format!("CreateVertexShader: {e}"))?;
        let mut ps: Option<ID3D11PixelShader> = None;
        device
            .CreatePixelShader(&ps_bc, None, Some(&mut ps))
            .map_err(|e| format!("CreatePixelShader: {e}"))?;
        let init_cb = HdrTonemapCb {
            sdr_white_scale: 1.0,
            _pad: [0.0; 3],
        };
        let cb_desc = D3D11_BUFFER_DESC {
            ByteWidth: std::mem::size_of::<HdrTonemapCb>() as u32,
            Usage: D3D11_USAGE_DYNAMIC,
            BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
            CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
            MiscFlags: 0,
            StructureByteStride: 0,
        };
        let init_data = D3D11_SUBRESOURCE_DATA {
            pSysMem: (&init_cb as *const HdrTonemapCb) as *const c_void,
            SysMemPitch: 0,
            SysMemSlicePitch: 0,
        };
        let mut cb: Option<ID3D11Buffer> = None;
        device
            .CreateBuffer(&cb_desc, Some(&init_data), Some(&mut cb))
            .map_err(|e| format!("CreateBuffer(HdrTonemapCb): {e}"))?;
        Ok(Self {
            vs: vs.ok_or("CreateVertexShader returned None")?,
            ps: ps.ok_or("CreatePixelShader returned None")?,
            cb: cb.ok_or("CreateBuffer returned None")?,
            last_scale: 1.0,
            sdr_tex: None,
            sdr_rtv: None,
            sdr_dims: (0, 0),
            srv_cache: HashMap::new(),
        })
    }

    unsafe fn run(
        &mut self,
        device: &ID3D11Device,
        context: &ID3D11DeviceContext,
        src_tex: &ID3D11Texture2D,
        width: u32,
        height: u32,
        sdr_white_scale: f32,
    ) -> Result<ID3D11Texture2D, String> {
        if self.sdr_tex.is_none() || self.sdr_dims != (width, height) {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut tex: Option<ID3D11Texture2D> = None;
            device
                .CreateTexture2D(&desc, None, Some(&mut tex))
                .map_err(|e| format!("CreateTexture2D(HDR->SDR): {e}"))?;
            let tex = tex.ok_or("CreateTexture2D(HDR->SDR) returned None")?;
            let tex_res: ID3D11Resource = tex.cast().map_err(|e| format!("cast tex: {e}"))?;
            let mut rtv: Option<ID3D11RenderTargetView> = None;
            device
                .CreateRenderTargetView(&tex_res, None, Some(&mut rtv))
                .map_err(|e| format!("CreateRenderTargetView(HDR->SDR): {e}"))?;
            self.sdr_tex = Some(tex);
            self.sdr_rtv = rtv;
            self.sdr_dims = (width, height);
        }

        let clamped_scale = sdr_white_scale.clamp(1.0, 12.5);
        if (clamped_scale - self.last_scale).abs() > 0.005 {
            let cb_res: ID3D11Resource = self.cb.cast().map_err(|e| format!("cast cb: {e}"))?;
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            if context
                .Map(&cb_res, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mapped))
                .is_ok()
                && !mapped.pData.is_null()
            {
                let dst = mapped.pData as *mut HdrTonemapCb;
                *dst = HdrTonemapCb {
                    sdr_white_scale: clamped_scale,
                    _pad: [0.0; 3],
                };
                context.Unmap(&cb_res, 0);
                self.last_scale = clamped_scale;
            }
        }

        let key = src_tex.as_raw() as usize;
        let srv = if let Some((_, cached)) = self.srv_cache.get(&key) {
            cached.clone()
        } else {
            if self.srv_cache.len() >= 16 {
                self.srv_cache.clear();
            }
            let src_res: ID3D11Resource = src_tex.cast().map_err(|e| format!("cast src: {e}"))?;
            let mut created: Option<ID3D11ShaderResourceView> = None;
            device
                .CreateShaderResourceView(&src_res, None, Some(&mut created))
                .map_err(|e| format!("CreateShaderResourceView(HDR): {e}"))?;
            let srv = created.ok_or("CreateShaderResourceView(HDR) returned None")?;
            self.srv_cache.insert(key, (src_tex.clone(), srv.clone()));
            srv
        };

        let vp = D3D11_VIEWPORT {
            TopLeftX: 0.0,
            TopLeftY: 0.0,
            Width: width as f32,
            Height: height as f32,
            MinDepth: 0.0,
            MaxDepth: 1.0,
        };
        let rtv_slice = [self.sdr_rtv.clone()];
        let srv_slice = [Some(srv)];
        let cb_slice = [Some(self.cb.clone())];
        let no_srv: [Option<ID3D11ShaderResourceView>; 1] = [None];
        let no_rtv: [Option<ID3D11RenderTargetView>; 1] = [None];
        context.OMSetBlendState(None, None, 0xFFFF_FFFF);
        context.RSSetState(None);
        context.OMSetRenderTargets(Some(&rtv_slice), None);
        context.RSSetViewports(Some(&[vp]));
        context.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        context.IASetInputLayout(None);
        context.VSSetShader(&self.vs, None);
        context.PSSetShader(&self.ps, None);
        context.PSSetConstantBuffers(0, Some(&cb_slice));
        context.PSSetShaderResources(0, Some(&srv_slice));
        context.Draw(3, 0);
        // Unbind SRV & RTV immediately to eliminate D3D11 read/write hazard warnings when
        // `VideoProcessorBlt` reads `sdr_tex` right afterward.
        context.PSSetShaderResources(0, Some(&no_srv));
        context.OMSetRenderTargets(Some(&no_rtv), None);

        Ok(self.sdr_tex.as_ref().expect("sdr_tex initialized").clone())
    }
}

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

pub(crate) struct D3d11VideoConverter {
    device_key: usize,
    device_generation: u64,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    multithread: Option<ID3D11Multithread>,
    video_device: ID3D11VideoDevice,
    video_context: ID3D11VideoContext,
    enumerator: ID3D11VideoProcessorEnumerator,
    processor: ID3D11VideoProcessor,
    src_dims: (u32, u32),
    dst_dims: (u32, u32),
    vendor_id: u32,
    preserve_exact_even_dims: bool,
    output_bgra: bool,
    active_src_format: Option<DXGI_FORMAT>,
    nv12_pool: Vec<Option<(ID3D11Texture2D, ID3D11VideoProcessorOutputView)>>,
    pool_cursor: usize,
    last_output: Option<ID3D11Texture2D>,
    nv12_staging: Option<ID3D11Texture2D>,
    input_views: HashMap<usize, (ID3D11Texture2D, ID3D11VideoProcessorInputView, DXGI_FORMAT)>,
    hdr_tonemap: Option<HdrTonemapPass>,
    hdr_tonemap_failed: bool,
}

impl D3d11VideoConverter {
    fn align_dst_dims(
        vendor_id: u32,
        preserve_exact_even_dims: bool,
        output_bgra: bool,
        dst_w: u32,
        dst_h: u32,
    ) -> (u32, u32) {
        if preserve_exact_even_dims || output_bgra {
            return ((dst_w & !1).max(16), (dst_h & !1).max(16));
        }
        let w = (dst_w & !15).max(16);
        // Intel WDDM NV12 staging & QSV MFT surfaces pad vertical luma rows to 16-pixel macroblock
        // boundaries (1080 -> 1088), shifting UV plane offsets by 8 rows (purple/green tint) if
        // Height is left at 1080. Always enforce strict 16-row height alignment on Intel MFT fallback.
        let h = if vendor_id != INTEL_PCI_VENDOR_ID && dst_h == 1080 {
            1080
        } else {
            (dst_h & !15).max(16)
        };
        (w, h)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        device: &ID3D11Device,
        context: &ID3D11DeviceContext,
        device_generation: u64,
        src_w: u32,
        src_h: u32,
        dst_w: u32,
        dst_h: u32,
        preserve_exact_even_dims: bool,
        output_bgra: bool,
    ) -> Result<Self, String> {
        unsafe {
            let multithread = device.cast::<ID3D11Multithread>().ok();
            if let Some(ref mt) = multithread {
                let _ = mt.SetMultithreadProtected(BOOL(1));
            }
            let _lock = D3d11LockGuard::acquire(multithread.as_ref());

            let vendor_id = device
                .cast::<IDXGIDevice>()
                .ok()
                .and_then(|d| d.GetAdapter().ok())
                .and_then(|a| a.GetDesc().ok())
                .map(|desc| desc.VendorId)
                .unwrap_or(0);
            let (dst_w, dst_h) = Self::align_dst_dims(
                vendor_id,
                preserve_exact_even_dims,
                output_bgra,
                dst_w,
                dst_h,
            );

            let video_device: ID3D11VideoDevice = device
                .cast()
                .map_err(|e| format!("ID3D11Device -> ID3D11VideoDevice: {e}"))?;
            let video_context: ID3D11VideoContext = context
                .cast()
                .map_err(|e| format!("ID3D11DeviceContext -> ID3D11VideoContext: {e}"))?;

            let content_desc = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                InputFrameRate: DXGI_RATIONAL {
                    Numerator: 60,
                    Denominator: 1,
                },
                InputWidth: src_w,
                InputHeight: src_h,
                OutputFrameRate: DXGI_RATIONAL {
                    Numerator: 60,
                    Denominator: 1,
                },
                OutputWidth: dst_w,
                OutputHeight: dst_h,
                Usage: D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
            };

            let enumerator = video_device
                .CreateVideoProcessorEnumerator(&content_desc)
                .map_err(|e| format!("CreateVideoProcessorEnumerator: {e}"))?;
            let processor = video_device
                .CreateVideoProcessor(&enumerator, 0)
                .map_err(|e| format!("CreateVideoProcessor: {e}"))?;

            // Disable driver video post-processing filters (denoise / skin-tone / edge ringing)
            // so desktop text remains sharp.
            video_context.VideoProcessorSetStreamAutoProcessingMode(&processor, 0, false);
            video_context.VideoProcessorSetStreamFrameFormat(
                &processor,
                0,
                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            );

            // Legacy bitfield: RGB Full (0..255) -> YCbCr BT.709 Studio (16..235), or RGB Full for 4:4:4.
            let in_cs = D3D11_VIDEO_PROCESSOR_COLOR_SPACE {
                _bitfield: 2 << 4,
            };
            let out_cs = D3D11_VIDEO_PROCESSOR_COLOR_SPACE {
                _bitfield: if output_bgra {
                    2 << 4
                } else {
                    (1 << 2) | (1 << 4)
                },
            };
            video_context.VideoProcessorSetStreamColorSpace(&processor, 0, &in_cs);
            video_context.VideoProcessorSetOutputColorSpace(&processor, &out_cs);

            if let Ok(vc1) = video_context.cast::<ID3D11VideoContext1>() {
                vc1.VideoProcessorSetStreamColorSpace1(
                    &processor,
                    0,
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                );
                vc1.VideoProcessorSetOutputColorSpace1(
                    &processor,
                    if output_bgra {
                        DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709
                    } else {
                        DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709
                    },
                );
            }

            let src_rect = RECT {
                left: 0,
                top: 0,
                right: src_w as i32,
                bottom: src_h as i32,
            };
            let dst_rect = RECT {
                left: 0,
                top: 0,
                right: dst_w as i32,
                bottom: dst_h as i32,
            };
            video_context.VideoProcessorSetStreamSourceRect(
                &processor,
                0,
                true,
                Some(&src_rect),
            );
            video_context.VideoProcessorSetStreamDestRect(
                &processor,
                0,
                true,
                Some(&dst_rect),
            );
            video_context.VideoProcessorSetOutputTargetRect(&processor, true, Some(&dst_rect));

            let mut nv12_pool = Vec::with_capacity(NV12_POOL_LEN);
            nv12_pool.resize_with(NV12_POOL_LEN, || None);
            // Pre-allocate 3 surfaces at init so triple-buffered async CSC + hardware encode never
            // hits a mid-scroll CreateTexture2D allocation stall; remaining ring slots grow lazily.
            for slot in nv12_pool.iter_mut().take(3) {
                let (tex, out_view) = Self::create_nv12_surface_and_view(
                    device,
                    &video_device,
                    &enumerator,
                    dst_w,
                    dst_h,
                    vendor_id,
                    output_bgra,
                )?;
                *slot = Some((tex, out_view));
            }
            drop(_lock);

            Ok(Self {
                device_key: device.as_raw() as usize,
                device_generation,
                device: device.clone(),
                context: context.clone(),
                multithread,
                video_device,
                video_context,
                enumerator,
                processor,
                src_dims: (src_w, src_h),
                dst_dims: (dst_w, dst_h),
                vendor_id,
                preserve_exact_even_dims,
                output_bgra,
                active_src_format: None,
                nv12_pool,
                pool_cursor: 0,
                last_output: None,
                nv12_staging: None,
                input_views: HashMap::new(),
                hdr_tonemap: None,
                hdr_tonemap_failed: false,
            })
        }
    }

    pub fn last_output(&self) -> Option<ID3D11Texture2D> {
        self.last_output.clone()
    }

    pub fn dst_dims(&self) -> (u32, u32) {
        self.dst_dims
    }

    #[allow(clippy::too_many_arguments)]
    pub fn matches(
        &self,
        device: &ID3D11Device,
        device_generation: u64,
        src_w: u32,
        src_h: u32,
        dst_w: u32,
        dst_h: u32,
        preserve_exact_even_dims: bool,
        output_bgra: bool,
    ) -> bool {
        let (aligned_w, aligned_h) = Self::align_dst_dims(
            self.vendor_id,
            preserve_exact_even_dims,
            output_bgra,
            dst_w,
            dst_h,
        );
        self.preserve_exact_even_dims == preserve_exact_even_dims
            && self.output_bgra == output_bgra
            && self.device_generation == device_generation
            && self.device_key == (device.as_raw() as usize)
            && self.src_dims == (src_w, src_h)
            && self.dst_dims == (aligned_w, aligned_h)
    }

    unsafe fn create_nv12_surface_and_view(
        device: &ID3D11Device,
        video_device: &ID3D11VideoDevice,
        enumerator: &ID3D11VideoProcessorEnumerator,
        width: u32,
        height: u32,
        vendor_id: u32,
        output_bgra: bool,
    ) -> Result<(ID3D11Texture2D, ID3D11VideoProcessorOutputView), String> {
        let (alloc_w, alloc_h) = if !output_bgra && vendor_id == INTEL_PCI_VENDOR_ID {
            (((width + 31) & !31).max(32), ((height + 31) & !31).max(32))
        } else {
            (width, height)
        };
        let rt_sr_dec = (D3D11_BIND_RENDER_TARGET.0
            | D3D11_BIND_SHADER_RESOURCE.0
            | D3D11_BIND_DECODER.0) as u32;
        let rt_dec = (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_DECODER.0) as u32;
        let rt_sr = (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32;
        let rt_ve = (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_VIDEO_ENCODER.0) as u32;
        let intel_candidates = [
            rt_sr_dec,
            rt_dec,
            rt_sr,
            rt_ve,
            D3D11_BIND_RENDER_TARGET.0 as u32,
        ];
        let generic_candidates = [rt_sr, rt_ve, D3D11_BIND_RENDER_TARGET.0 as u32];
        let bind_candidates: &[u32] = if !output_bgra && vendor_id == INTEL_PCI_VENDOR_ID {
            &intel_candidates
        } else {
            &generic_candidates
        };

        let out_desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
            ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
            },
        };

        let out_format = if output_bgra {
            DXGI_FORMAT_B8G8R8A8_UNORM
        } else {
            DXGI_FORMAT_NV12
        };

        for &bind_flags in bind_candidates {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: alloc_w,
                Height: alloc_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: out_format,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: bind_flags,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
                let mut tex: Option<ID3D11Texture2D> = None;
                if device.CreateTexture2D(&desc, None, Some(&mut tex)).is_ok() {
                    if let Some(t) = tex {
                        let mut out_view: Option<ID3D11VideoProcessorOutputView> = None;
                        if video_device
                            .CreateVideoProcessorOutputView(&t, enumerator, &out_desc, Some(&mut out_view))
                            .is_ok()
                        {
                            if let Some(v) = out_view {
                                return Ok((t, v));
                            }
                        }
                    }
                }
            }
        Err(format!(
            "CreateTexture2D + VideoProcessorOutputView(NV12 {width}x{height}) failed"
        ))
    }

    /// Converts and scales `src_tex` (`BGRA` or Windows 11 HDR `R16G16B16A16_FLOAT`) into the
    /// next `NV12` (or `BGRA`) surface in the VRAM ring.
    pub fn convert(
        &mut self,
        src_tex: &ID3D11Texture2D,
        sdr_white_scale: f32,
    ) -> Result<ID3D11Texture2D, String> {
        let slot_idx = self.pool_cursor % self.nv12_pool.len();
        self.pool_cursor = self.pool_cursor.wrapping_add(1);

        let out_tex = unsafe {
            let _lock = D3d11LockGuard::acquire(self.multithread.as_ref());
            if self.nv12_pool[slot_idx].is_none() {
                let pair = Self::create_nv12_surface_and_view(
                    &self.device,
                    &self.video_device,
                    &self.enumerator,
                    self.dst_dims.0,
                    self.dst_dims.1,
                    self.vendor_id,
                    self.output_bgra,
                )?;
                self.nv12_pool[slot_idx] = Some(pair);
            }
            let (out_tex, out_view) = self.nv12_pool[slot_idx]
                .as_ref()
                .expect("nv12 pool slot initialized");
            let out_tex = out_tex.clone();
            let out_view = out_view.clone();

            let mut src_desc = D3D11_TEXTURE2D_DESC::default();
            src_tex.GetDesc(&mut src_desc);

            // When Windows HDR outputs scRGB linear FP16, run our GPU white-level tonemap pass
            // (`R16G16B16A16_FLOAT` -> `B8G8R8A8_UNORM` sRGB) before `VideoProcessorBlt` so
            // 200-400 nit SDR desktop sliders never clip highlights or dim gray UI.
            let tonemapped_tex = if src_desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT
                && !self.hdr_tonemap_failed
            {
                if self.hdr_tonemap.is_none() {
                    match HdrTonemapPass::new(&self.device) {
                        Ok(pass) => {
                            tracing::info!(
                                "GPU HDR->SDR white-level tonemap shader active (SDR white scale={:.2}x / {:.0} nits)",
                                sdr_white_scale.clamp(1.0, 12.5),
                                sdr_white_scale.clamp(1.0, 12.5) * 80.0
                            );
                            self.hdr_tonemap = Some(pass);
                        }
                        Err(err) => {
                            tracing::warn!(
                                "GPU HDR->SDR shader unavailable ({err}); falling back to D3D11VideoProcessor scRGB"
                            );
                            self.hdr_tonemap_failed = true;
                        }
                    }
                }
                if let Some(pass) = self.hdr_tonemap.as_mut() {
                    match pass.run(
                        &self.device,
                        &self.context,
                        src_tex,
                        src_desc.Width,
                        src_desc.Height,
                        sdr_white_scale,
                    ) {
                        Ok(sdr_tex) => Some(sdr_tex),
                        Err(err) => {
                            tracing::warn!("GPU HDR->SDR pass failed ({err}); falling back");
                            self.hdr_tonemap = None;
                            self.hdr_tonemap_failed = true;
                            None
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let vp_src_tex = tonemapped_tex.as_ref().unwrap_or(src_tex);
            let vp_src_fmt = if tonemapped_tex.is_some() {
                DXGI_FORMAT_B8G8R8A8_UNORM
            } else {
                src_desc.Format
            };
            let src_key = vp_src_tex.as_raw() as usize;

            let (in_view, src_fmt) = if let Some((_, cached, fmt)) = self
                .input_views
                .get(&src_key)
                .filter(|(_, _, fmt)| *fmt == vp_src_fmt)
            {
                (cached.clone(), *fmt)
            } else {
                if self.input_views.len() >= 16 {
                    self.input_views.clear();
                }
                let in_desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                    FourCC: 0,
                    ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                    Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                        Texture2D: D3D11_TEX2D_VPIV {
                            MipSlice: 0,
                            ArraySlice: 0,
                        },
                    },
                };
                let mut created: Option<ID3D11VideoProcessorInputView> = None;
                self.video_device
                    .CreateVideoProcessorInputView(
                        vp_src_tex,
                        &self.enumerator,
                        &in_desc,
                        Some(&mut created),
                    )
                    .map_err(|e| format!("CreateVideoProcessorInputView: {e}"))?;
                let view = created.ok_or("VideoProcessorInputView is None")?;
                self.input_views
                    .insert(src_key, (vp_src_tex.clone(), view.clone(), vp_src_fmt));
                (view, vp_src_fmt)
            };

            if self.active_src_format != Some(src_fmt) {
                self.active_src_format = Some(src_fmt);
                if let Ok(vc1) = self.video_context.cast::<ID3D11VideoContext1>() {
                    // Windows 11 HDR desktop duplication outputs scRGB linear FP16 (`R16G16B16A16_FLOAT`);
                    // tagging it `G10_NONE_P709` lets the GPU tone-map cleanly to BT.709 Studio NV12.
                    let in_space = if src_fmt == DXGI_FORMAT_R16G16B16A16_FLOAT {
                        DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709
                    } else {
                        DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709
                    };
                    vc1.VideoProcessorSetStreamColorSpace1(&self.processor, 0, in_space);
                }
            }

            let mut streams = [D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: BOOL(1),
                pInputSurface: ManuallyDrop::new(Some(in_view)),
                ..Default::default()
            }];
            let blt_res =
                self.video_context
                    .VideoProcessorBlt(&self.processor, &out_view, 0, &streams);
            let _ = ManuallyDrop::take(&mut streams[0].pInputSurface);
            blt_res.map_err(|e| format!("VideoProcessorBlt: {e}"))?;

            // All hardware encoders (Direct NVENC, Direct AMD AMF, Direct oneVPL, and MFT) run on
            // this exact `ID3D11DeviceContext`, so WDDM executes `CopyResource -> VideoProcessorBlt
            // -> Encode` in a single coalesced GPU command submission without an extra mid-frame
            // kernel `Flush()` stall on Intel UMA iGPUs.
            out_tex
        };
        self.last_output = Some(out_tex.clone());
        Ok(out_tex)
    }

    /// Reads a GPU-converted `NV12` texture back into a tightly packed CPU buffer (`w * h * 3 / 2`).
    /// Used for Intel UMA NV12 MFT input (hardware-decompressing Gen12 VEBOX MMC via GPU CopyEngine)
    /// and hybrid-GPU laptops where the encoder runs on a different adapter.
    pub fn read_nv12_to_cpu(&mut self, nv12_tex: &ID3D11Texture2D, dst: &mut Vec<u8>) -> Result<(), String> {
        let (w, h) = (self.dst_dims.0 as usize, self.dst_dims.1 as usize);
        let y_bytes = w * h;
        let uv_bytes = w * (h / 2);
        dst.resize(y_bytes + uv_bytes, 0);

        unsafe {
            let _lock = D3d11LockGuard::acquire(self.multithread.as_ref());
            if self.nv12_staging.is_none() {
                let desc = D3D11_TEXTURE2D_DESC {
                    Width: self.dst_dims.0,
                    Height: self.dst_dims.1,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_NV12,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                };
                let mut tex: Option<ID3D11Texture2D> = None;
                self.device
                    .CreateTexture2D(&desc, None, Some(&mut tex))
                    .map_err(|e| format!("CreateTexture2D(NV12 staging): {e}"))?;
                self.nv12_staging = tex;
            }
            let staging = self
                .nv12_staging
                .as_ref()
                .ok_or("NV12 staging surface missing")?;
            let dst_res: ID3D11Resource = staging.cast().map_err(|e| e.to_string())?;
            let src_res: ID3D11Resource = nv12_tex.cast().map_err(|e| e.to_string())?;
            self.context.CopyResource(&dst_res, &src_res);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| format!("Map(NV12 staging): {e}"))?;
            let pitch = mapped.RowPitch as usize;
            let base = mapped.pData as *const u8;
            let uv_base = base.add(pitch * h);

            if pitch == w {
                dst[..y_bytes].copy_from_slice(std::slice::from_raw_parts(base, y_bytes));
                dst[y_bytes..].copy_from_slice(std::slice::from_raw_parts(uv_base, uv_bytes));
            } else {
                for row in 0..h {
                    let src_row = std::slice::from_raw_parts(base.add(row * pitch), w);
                    dst[row * w..(row + 1) * w].copy_from_slice(src_row);
                }
                for row in 0..(h / 2) {
                    let src_row = std::slice::from_raw_parts(uv_base.add(row * pitch), w);
                    dst[y_bytes + row * w..y_bytes + (row + 1) * w].copy_from_slice(src_row);
                }
            }

            self.context.Unmap(&dst_res, 0);
        }
        Ok(())
    }
}
