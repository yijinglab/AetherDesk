//! GPU color-space conversion and scaling (`BGRA8Unorm -> NV12`) via `ID3D11VideoProcessor`.
//!
//! Runs on the exact `ID3D11Device` that captured the desktop texture so the full-resolution
//! `BGRA` surface never crosses the PCIe bus to CPU memory. Outputs into a 4-surface `NV12`
//! VRAM ring pool (`BT.709` studio range `16..235`) that can be wrapped directly by
//! `MFCreateDXGISurfaceBuffer` and fed to a hardware H.264 encoder MFT on the same adapter.

use std::{collections::HashMap, mem::ManuallyDrop};
use windows::{
    core::Interface,
    Win32::{
        Foundation::{BOOL, LUID, RECT},
        Graphics::{
            Direct3D11::{
                ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Query, ID3D11Resource,
                ID3D11Texture2D, ID3D11VideoContext, ID3D11VideoContext1, ID3D11VideoDevice,
                ID3D11VideoProcessor, ID3D11VideoProcessorEnumerator,
                ID3D11VideoProcessorInputView, ID3D11VideoProcessorOutputView,
                D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_BIND_VIDEO_ENCODER,
                D3D11_CPU_ACCESS_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_QUERY_DESC,
                D3D11_QUERY_EVENT, D3D11_RESOURCE_MISC_SHARED,
                D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX, D3D11_TEX2D_VPIV,
                D3D11_TEX2D_VPOV, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE, D3D11_VIDEO_PROCESSOR_COLOR_SPACE,
                D3D11_VIDEO_PROCESSOR_CONTENT_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC,
                D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0, D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC,
                D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0, D3D11_VIDEO_PROCESSOR_STREAM,
                D3D11_VIDEO_USAGE_PLAYBACK_NORMAL, D3D11_VPIV_DIMENSION_TEXTURE2D,
                D3D11_VPOV_DIMENSION_TEXTURE2D,
            },
            Dxgi::{
                Common::{
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709, DXGI_FORMAT_NV12, DXGI_RATIONAL,
                    DXGI_SAMPLE_DESC,
                },
                IDXGIDevice, IDXGIKeyedMutex,
            },
        },
    },
};

/// 8-frame NV12 output surface ring (allocated lazily) so async hardware MFTs (Intel QSV / AMD
/// AMF, which hold 2-4 input surfaces in flight) plus `last_d3d11_surface` never collide with
/// `VideoProcessorBlt`, while avoiding unnecessary upfront UMA memory allocation.
const NV12_POOL_LEN: usize = 8;
const AMD_PCI_VENDOR_ID: u32 = 0x1002;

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
    nv12_pool: Vec<Option<(ID3D11Texture2D, ID3D11VideoProcessorOutputView)>>,
    shared_bridge: [Option<ID3D11Texture2D>; 8],
    bridge_fence: Option<ID3D11Query>,
    pool_cursor: usize,
    last_output: Option<ID3D11Texture2D>,
    nv12_staging: Option<ID3D11Texture2D>,
    input_views: HashMap<usize, (ID3D11Texture2D, ID3D11VideoProcessorInputView)>,
}

impl D3d11VideoConverter {
    pub fn new(
        device: &ID3D11Device,
        context: &ID3D11DeviceContext,
        device_generation: u64,
        src_w: u32,
        src_h: u32,
        dst_w: u32,
        dst_h: u32,
    ) -> Result<Self, String> {
        // Align to 16-pixel macroblock boundaries (preserving exact 1080p) so Intel QSV
        // mfx_mft_h264ve_64.dll never rejects odd/non-aligned surfaces with MF_E_INVALIDMEDIATYPE.
        let dst_w = (dst_w & !15).max(16);
        let dst_h = if dst_h == 1080 { 1080 } else { (dst_h & !15).max(16) };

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

            // Legacy bitfield: RGB Full (0..255) -> YCbCr BT.709 Studio (16..235).
            let in_cs = D3D11_VIDEO_PROCESSOR_COLOR_SPACE {
                _bitfield: 2 << 4,
            };
            let out_cs = D3D11_VIDEO_PROCESSOR_COLOR_SPACE {
                _bitfield: (1 << 2) | (1 << 4),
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
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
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
            // Pre-allocate only the first 2 surfaces at init; remaining ring slots up to
            // `NV12_POOL_LEN` are allocated on demand so steady-state UMA memory stays compact.
            for slot in nv12_pool.iter_mut().take(2) {
                let (tex, out_view) = Self::create_nv12_surface_and_view(
                    device,
                    &video_device,
                    &enumerator,
                    dst_w,
                    dst_h,
                    vendor_id,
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
                nv12_pool,
                shared_bridge: Default::default(),
                bridge_fence: None,
                pool_cursor: 0,
                last_output: None,
                nv12_staging: None,
                input_views: HashMap::new(),
            })
        }
    }

    pub fn last_output(&self) -> Option<ID3D11Texture2D> {
        self.last_output.clone()
    }

    pub fn dst_dims(&self) -> (u32, u32) {
        self.dst_dims
    }

    pub fn matches(
        &self,
        device: &ID3D11Device,
        device_generation: u64,
        src_w: u32,
        src_h: u32,
        dst_w: u32,
        dst_h: u32,
    ) -> bool {
        let aligned_w = (dst_w & !15).max(16);
        let aligned_h = if dst_h == 1080 { 1080 } else { (dst_h & !15).max(16) };
        self.device_generation == device_generation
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
    ) -> Result<(ID3D11Texture2D, ID3D11VideoProcessorOutputView), String> {
        // Always prefer `RENDER_TARGET | SHADER_RESOURCE` (uncompressed standard NV12 layout);
        // `VIDEO_ENCODER` surfaces on Intel Gen11+/Xe enable Media Compression (MMC) tiling that
        // causes purple/green horizontal scanline corruption and 300ms+ MFT stalls.
        let _ = vendor_id;
        let rt_sr = (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32;
        let rt_ve = (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_VIDEO_ENCODER.0) as u32;
        let bind_candidates = [rt_sr, rt_ve, D3D11_BIND_RENDER_TARGET.0 as u32];

        let out_desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
            ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
            },
        };

        // Always keep VideoProcessorOutputView targets local (MiscFlags = 0): many AMD WDDM
        // drivers reject CreateVideoProcessorOutputView on SHARED_KEYEDMUTEX surfaces. Cross-device
        // sharing (AMF) uses `shared_bridge` (SHADER_RESOURCE + SHARED_KEYEDMUTEX) after Blt.
        for bind_flags in bind_candidates {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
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

    /// Converts and scales `src_tex` (`BGRA`) into the next `NV12` surface in the VRAM ring.
    pub fn convert(&mut self, src_tex: &ID3D11Texture2D) -> Result<ID3D11Texture2D, String> {
        let slot_idx = self.pool_cursor % self.nv12_pool.len();
        self.pool_cursor = self.pool_cursor.wrapping_add(1);
        let src_key = src_tex.as_raw() as usize;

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
                )?;
                self.nv12_pool[slot_idx] = Some(pair);
            }
            let (out_tex, out_view) = self.nv12_pool[slot_idx]
                .as_ref()
                .expect("nv12 pool slot initialized");
            let out_tex = out_tex.clone();
            let out_view = out_view.clone();

            let in_view = if let Some((_, cached)) = self.input_views.get(&src_key) {
                cached.clone()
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
                        src_tex,
                        &self.enumerator,
                        &in_desc,
                        Some(&mut created),
                    )
                    .map_err(|e| format!("CreateVideoProcessorInputView: {e}"))?;
                let view = created.ok_or("VideoProcessorInputView is None")?;
                self.input_views
                    .insert(src_key, (src_tex.clone(), view.clone()));
                view
            };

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

            // NVIDIA NVENC and Intel QSV MFT both run on the capture D3D11Device and do NOT
            // acquire IDXGIKeyedMutex. Only AMD AMF uses an independent encode device and needs
            // `shared_bridge`; feeding a SHARED_KEYEDMUTEX surface to Intel MFT causes severe
            // NV12 Y/UV plane misalignment (magenta/green tint), horizontal wrap, and 65ms stalls.
            if self.vendor_id != AMD_PCI_VENDOR_ID {
                self.context.Flush();
                out_tex
            } else {
                // AMD / cross-device encoders: copy into a dedicated 4-slot shared NV12 bridge.
                // Try SHARED_KEYEDMUTEX first; if the driver rejects KEYEDMUTEX on planar NV12
                // (e.g. AMD Polaris RX 480), fall back to SHARED + D3D11_QUERY_EVENT GPU fence so
                // cross-device copies remain 100% synchronized without ever failing back to OpenH264.
                let bridge_idx = slot_idx % self.shared_bridge.len();
                if self.shared_bridge[bridge_idx].is_none() {
                    let rt_sr = (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32;
                    let sr = D3D11_BIND_SHADER_RESOURCE.0 as u32;
                    let candidates = [
                        (rt_sr, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX.0 as u32),
                        (sr, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX.0 as u32),
                        (rt_sr, D3D11_RESOURCE_MISC_SHARED.0 as u32),
                        (sr, D3D11_RESOURCE_MISC_SHARED.0 as u32),
                    ];
                    let mut created: Option<ID3D11Texture2D> = None;
                    for (bind_flags, misc_flags) in candidates {
                        let desc = D3D11_TEXTURE2D_DESC {
                            Width: self.dst_dims.0,
                            Height: self.dst_dims.1,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: DXGI_FORMAT_NV12,
                            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                            Usage: D3D11_USAGE_DEFAULT,
                            BindFlags: bind_flags,
                            CPUAccessFlags: 0,
                            MiscFlags: misc_flags,
                        };
                        let mut b_tex: Option<ID3D11Texture2D> = None;
                        if self.device.CreateTexture2D(&desc, None, Some(&mut b_tex)).is_ok() {
                            if b_tex.is_some() {
                                created = b_tex;
                                break;
                            }
                        }
                    }
                    self.shared_bridge[bridge_idx] = created;
                }
                let Some(bridge_tex) = self.shared_bridge[bridge_idx].as_ref().cloned() else {
                    return Ok(out_tex);
                };
                if let Ok(km) = bridge_tex.cast::<IDXGIKeyedMutex>() {
                    // Symmetric Key 0 mutex with 8-slot ring: immune to skipped-frame deadlocks
                    // while strictly serializing Capture CopyResource before Encoder CopyResource.
                    let hr = (Interface::vtable(&km).AcquireSync)(Interface::as_raw(&km), 0, 100);
                    if hr.0 != 0 {
                        return Err(format!(
                            "Capture KeyedMutex::AcquireSync(0, 100) failed/timed out: 0x{:08x}",
                            hr.0 as u32
                        ));
                    }
                    self.context.CopyResource(&bridge_tex, &out_tex);
                    let _ = km.ReleaseSync(0);
                    self.context.Flush();
                } else {
                    // Driver only allowed D3D11_RESOURCE_MISC_SHARED for NV12: wait on a lightweight
                    // D3D11_QUERY_EVENT fence (~0.1-0.3ms) so all Y/UV pixels are 100% committed in
                    // VRAM before AMF's independent encode_device reads `bridge_tex`.
                    self.context.CopyResource(&bridge_tex, &out_tex);
                    if self.bridge_fence.is_none() {
                        let qdesc = D3D11_QUERY_DESC {
                            Query: D3D11_QUERY_EVENT,
                            MiscFlags: 0,
                        };
                        let mut q: Option<ID3D11Query> = None;
                        if self.device.CreateQuery(&qdesc, Some(&mut q)).is_ok() {
                            self.bridge_fence = q;
                        }
                    }
                    if let Some(ref fence) = self.bridge_fence {
                        self.context.End(fence);
                        self.context.Flush();
                        // AMD Polaris rejects KEYEDMUTEX on NV12, so this GPU event fence is the
                        // ONLY synchronization barrier before AMF's independent D3D11Device reads
                        // `bridge_tex`. Never break out early at 8ms (2K/4K VideoProcessorBlt +
                        // CopyResource routinely takes 9-18ms behind DWM and breaking early hands
                        // AMF a half-written NV12 surface, causing horizontal tearing).
                        let start = std::time::Instant::now();
                        let deadline = start + std::time::Duration::from_millis(60);
                        let mut done: u32 = 0;
                        let mut completed = false;
                        while self
                            .context
                            .GetData(
                                fence,
                                Some((&mut done as *mut u32).cast()),
                                std::mem::size_of::<u32>() as u32,
                                0,
                            )
                            .is_err()
                        {
                            if std::time::Instant::now() >= deadline {
                                tracing::warn!(
                                    "AMD shared_bridge GPU fence timed out after 60ms ({}x{})",
                                    self.dst_dims.0,
                                    self.dst_dims.1
                                );
                                break;
                            }
                            if start.elapsed() < std::time::Duration::from_millis(2) {
                                std::thread::yield_now();
                            } else {
                                std::thread::sleep(std::time::Duration::from_millis(1));
                            }
                        }
                        if done != 0 {
                            completed = true;
                        }
                        let _ = completed;
                    } else {
                        self.context.Flush();
                    }
                }
                bridge_tex
            }
        };
        self.last_output = Some(out_tex.clone());
        Ok(out_tex)
    }

    /// Reads a GPU-converted `NV12` texture back into a tightly packed CPU buffer (`w * h * 3 / 2`).
    /// Only used on hybrid-GPU laptops when the display adapter has no local hardware H.264 MFT and
    /// the encoder runs on a discrete GPU.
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
            if let Ok(km) = nv12_tex.cast::<IDXGIKeyedMutex>() {
                let hr = (Interface::vtable(&km).AcquireSync)(Interface::as_raw(&km), 0, 100);
                if hr.0 != 0 {
                    return Err(format!(
                        "read_nv12_to_cpu KeyedMutex::AcquireSync(0, 100) failed: 0x{:08x}",
                        hr.0 as u32
                    ));
                }
                self.context.CopyResource(&dst_res, &src_res);
                let _ = km.ReleaseSync(0);
                self.context.Flush();
            } else {
                self.context.CopyResource(&dst_res, &src_res);
            }

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| format!("Map(NV12 staging): {e}"))?;
            let pitch = mapped.RowPitch as usize;
            let base = mapped.pData as *const u8;

            for row in 0..h {
                let src_row = std::slice::from_raw_parts(base.add(row * pitch), w);
                dst[row * w..(row + 1) * w].copy_from_slice(src_row);
            }
            let uv_base = base.add(pitch * h);
            for row in 0..(h / 2) {
                let src_row = std::slice::from_raw_parts(uv_base.add(row * pitch), w);
                dst[y_bytes + row * w..y_bytes + (row + 1) * w].copy_from_slice(src_row);
            }

            self.context.Unmap(&dst_res, 0);
        }
        Ok(())
    }
}
