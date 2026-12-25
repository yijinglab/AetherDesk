//! Cross-platform Viewer GPU zero-copy surface carriers:
//! - macOS: retained `CVPixelBuffer` / `IOSurface` (imported directly into Metal `MTLTexture`s)
//! - Windows: same-device VRAM `ID3D11Texture2D` + cached SRVs (`DXGI_FORMAT_NV12` from MF-DXVA /
//!   AMD AMF, or dual `(R8_UNORM, R8G8_UNORM)` from NVIDIA CUDA-D3D11 NVDEC interop) + staging
//!   fallback ring
//! - Linux: zero-copy `DMA-BUF` `OwnedFd` (imported directly into Vulkan `VkImage`s via
//!   `VK_EXT_external_memory_dma_buf` + `VK_EXT_image_drm_format_modifier`, with `mmap` fallback)
//! - Cross-platform 256-byte-aligned strided NV12 buffers.
//!
//! Hardware decoders hand a retained [`GpuDecodedSurface`] inside [`crate::DecodedYuvPlanes`]
//! without allocating or copying multi-megabyte `Vec<u8>` plane buffers on the decoder thread.
//! `aether-render` then locks the native surface directly for strided DMA upload into wgpu
//! (`MTLTexture::replaceRegion` on macOS unified memory, direct `RowPitch` upload on DX12/Vulkan),
//! eliminating redundant CPU-to-CPU frame copies at 4K60.

use std::sync::Arc;

/// Alignment matching WebGPU / DX12 / Metal / Vulkan `COPY_BYTES_PER_ROW_ALIGNMENT` (256 bytes).
pub const GPU_ROW_ALIGNMENT: usize = 256;

/// Returns whether Viewer GPU zero-copy surface handoff is enabled (`AETHER_GPU_ZERO_COPY != 0`).
pub fn gpu_zero_copy_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        !matches!(
            std::env::var("AETHER_GPU_ZERO_COPY")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

/// Returns whether the newer decoder-side GPU-to-GPU "copy ring" fast path (added for AMD AMF,
/// NVIDIA NVDEC, and generic Media Foundation DXVA decode in the Wave-2 true-zero-copy rewrite,
/// plus Linux DMA-BUF export) is enabled. Unlike [`gpu_zero_copy_allowed`] — which also gates the long-proven
/// staging-texture-direct-bind / `IOSurface` zero-copy shipped since early releases — this extra
/// ring is OFF by default because it is new and has not been field-validated: every hardware
/// decoder falls back automatically to the exact pre-existing staging CPU-readback path (used by
/// every release before this one) when it is disabled. Set `AETHER_GPU_DECODE_RING=1` to opt
/// back in once it has been verified stable on a given GPU/driver.
pub fn gpu_decoder_zero_copy_ring_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        matches!(
            std::env::var("AETHER_GPU_DECODE_RING")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        )
    })
}

/// Rounds `bytes` up to the next multiple of [`GPU_ROW_ALIGNMENT`] (256 bytes).
#[inline]
pub const fn align_gpu_row_bytes(bytes: usize) -> usize {
    (bytes + (GPU_ROW_ALIGNMENT - 1)) & !(GPU_ROW_ALIGNMENT - 1)
}

/// Computes normalized `(uv_scale_x, uv_scale_y)` crop ratios for macroblock-padded GPU textures
/// (e.g. `1920x1080` display region inside a `1920x1088` DXVA/AMF NV12 texture) so fragment
/// shaders crop exact display bounds without green padding bars and without allocating
/// non-matching planar NV12 copy destinations (which fault on Win11 24H2 `d3d11.dll`).
#[inline]
pub fn compute_uv_crop_scale(
    width: u32,
    height: u32,
    tex_width: u32,
    tex_height: u32,
) -> (f32, f32) {
    let sx = if tex_width > 0 && width > 0 && width < tex_width {
        (width as f32 / tex_width as f32).clamp(0.01, 1.0)
    } else {
        1.0
    };
    let sy = if tex_height > 0 && height > 0 && height < tex_height {
        (height as f32 / tex_height as f32).clamp(0.01, 1.0)
    } else {
        1.0
    };
    (sx, sy)
}

/// Validates and clamps `(y_end, uv_end)` strictly inside `mapped_limit` for a mapped NV12 surface.
///
/// Crucially, the last row of a planar NV12 surface only guarantees `width` valid bytes (not full
/// `pitch` bytes), so clamping `y_end` and `uv_end` to `mapped_limit` prevents reading trailing
/// padding bytes across a 4 KiB virtual memory guard page (`0xC0000005`).
#[inline]
pub fn compute_safe_nv12_mapped_ranges(
    width: usize,
    height: usize,
    pitch: usize,
    uv_base: usize,
    mapped_limit: usize,
) -> Option<(usize, usize)> {
    let ch = height / 2;
    if width < 2 || height < 2 || ch == 0 || pitch < width {
        return None;
    }
    let y_min = height.checked_sub(1)?.checked_mul(pitch)?.checked_add(width)?;
    let uv_min = ch.checked_sub(1)?.checked_mul(pitch)?.checked_add(width)?;
    let uv_min_end = uv_base.checked_add(uv_min)?;
    if mapped_limit < y_min || mapped_limit < uv_min_end {
        return None;
    }
    let y_end = pitch
        .checked_mul(height)
        .map_or(y_min, |full| full.min(mapped_limit));
    let uv_end = pitch
        .checked_mul(ch)
        .and_then(|full| uv_base.checked_add(full))
        .map_or(uv_min_end, |full_end| full_end.min(mapped_limit));
    if y_end < y_min || uv_end < uv_min_end {
        return None;
    }
    Some((y_end, uv_end))
}

/// Borrowed view over a locked hardware NV12 surface (Y plane + interleaved UV plane with
/// native hardware row strides, zero intermediate CPU copy).
pub struct LockedNv12View<'a> {
    pub width: u32,
    pub height: u32,
    pub y_bytes: &'a [u8],
    pub y_stride: usize,
    pub uv_bytes: &'a [u8],
    pub uv_stride: usize,
}

/// Cross-platform 256-byte-aligned strided NV12 buffer suitable for direct GPU texture uploads
/// and headless regression tests.
#[derive(Debug)]
pub struct StridedNv12Buffer {
    pub width: u32,
    pub height: u32,
    pub y_stride: usize,
    pub uv_stride: usize,
    pub y_bytes: Vec<u8>,
    pub uv_bytes: Vec<u8>,
}

impl StridedNv12Buffer {
    /// Packs tightly laid-out NV12 planes into 256-byte GPU-aligned strided backing storage.
    pub fn from_tight(width: u32, height: u32, y_tight: &[u8], uv_tight: &[u8]) -> Option<Self> {
        let w = (width & !1) as usize;
        let h = (height & !1) as usize;
        let ch = h / 2;
        if w < 2 || h < 2 || y_tight.len() < w * h || uv_tight.len() < w * ch {
            return None;
        }
        let y_stride = align_gpu_row_bytes(w);
        let uv_stride = align_gpu_row_bytes(w);
        let mut y_bytes = vec![0u8; y_stride * h];
        let mut uv_bytes = vec![0u8; uv_stride * ch];
        for row in 0..h {
            y_bytes[row * y_stride..row * y_stride + w]
                .copy_from_slice(&y_tight[row * w..(row + 1) * w]);
        }
        for row in 0..ch {
            uv_bytes[row * uv_stride..row * uv_stride + w]
                .copy_from_slice(&uv_tight[row * w..(row + 1) * w]);
        }
        Some(Self {
            width: w as u32,
            height: h as u32,
            y_stride,
            uv_stride,
            y_bytes,
            uv_bytes,
        })
    }
}

#[cfg(target_os = "macos")]
mod macos_surface {
    use super::LockedNv12View;
    use core::ffi::c_void;

    type CVPixelBufferRef = *mut c_void;
    const K_CV_PIXEL_BUFFER_LOCK_READ_ONLY: u64 = 0x0000_0001;

    #[link(name = "CoreVideo", kind = "framework")]
    extern "C" {
        fn CVPixelBufferRetain(pb: CVPixelBufferRef) -> CVPixelBufferRef;
        fn CVPixelBufferRelease(pb: CVPixelBufferRef);
        fn CVPixelBufferLockBaseAddress(pb: CVPixelBufferRef, lock_flags: u64) -> i32;
        fn CVPixelBufferUnlockBaseAddress(pb: CVPixelBufferRef, unlock_flags: u64) -> i32;
        fn CVPixelBufferGetPlaneCount(pb: CVPixelBufferRef) -> usize;
        fn CVPixelBufferGetWidthOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> usize;
        fn CVPixelBufferGetHeightOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> usize;
        fn CVPixelBufferGetBaseAddressOfPlane(pb: CVPixelBufferRef, plane_index: usize)
            -> *mut c_void;
        fn CVPixelBufferGetBytesPerRowOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> usize;
        fn CVPixelBufferGetIOSurface(pb: CVPixelBufferRef) -> *mut c_void;
    }

    struct CvReadLockGuard(CVPixelBufferRef);
    impl Drop for CvReadLockGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CVPixelBufferUnlockBaseAddress(self.0, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
            }
        }
    }

    /// Retained Apple VideoToolbox `CVPixelBuffer` backed by a unified-memory `IOSurface`.
    pub struct MacCvZeroCopySurface {
        pb: CVPixelBufferRef,
        width: u32,
        height: u32,
    }

    // SAFETY: CoreVideo `CVPixelBuffer` reference counting and read-only base-address locking
    // are thread-safe across decode and render threads.
    unsafe impl Send for MacCvZeroCopySurface {}
    unsafe impl Sync for MacCvZeroCopySurface {}

    impl std::fmt::Debug for MacCvZeroCopySurface {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("MacCvZeroCopySurface")
                .field("width", &self.width)
                .field("height", &self.height)
                .finish()
        }
    }

    impl MacCvZeroCopySurface {
        /// Retains an existing non-null planar NV12 `CVPixelBufferRef` with zero pixel copies.
        ///
        /// # Safety
        /// `pb` must be a valid `CVPixelBufferRef` with at least 2 planes (`NV12`).
        pub unsafe fn retain(pb: *mut c_void, width: u32, height: u32) -> Option<Self> {
            if pb.is_null() || width < 2 || height < 2 {
                return None;
            }
            if CVPixelBufferGetPlaneCount(pb) < 2 {
                return None;
            }
            let retained = CVPixelBufferRetain(pb);
            if retained.is_null() {
                return None;
            }
            Some(Self {
                pb: retained,
                width: width & !1,
                height: height & !1,
            })
        }

        pub fn width(&self) -> u32 {
            self.width
        }

        pub fn height(&self) -> u32 {
            self.height
        }

        /// Returns the underlying `IOSurfaceRef` backing this `CVPixelBuffer` (or null if none).
        /// The pointer stays valid for as long as `self` (the retained `CVPixelBuffer`) is alive.
        pub fn iosurface_ptr(&self) -> *mut c_void {
            unsafe { CVPixelBufferGetIOSurface(self.pb) }
        }

        pub fn with_locked_nv12<R>(&self, f: impl FnOnce(LockedNv12View<'_>) -> R) -> Option<R> {
            unsafe {
                if CVPixelBufferLockBaseAddress(self.pb, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY) != 0 {
                    return None;
                }
                let _guard = CvReadLockGuard(self.pb);
                let y_ptr = CVPixelBufferGetBaseAddressOfPlane(self.pb, 0) as *const u8;
                let uv_ptr = CVPixelBufferGetBaseAddressOfPlane(self.pb, 1) as *const u8;
                let y_stride = CVPixelBufferGetBytesPerRowOfPlane(self.pb, 0);
                let uv_stride = CVPixelBufferGetBytesPerRowOfPlane(self.pb, 1);
                let y_plane_w = CVPixelBufferGetWidthOfPlane(self.pb, 0);
                let y_plane_h = CVPixelBufferGetHeightOfPlane(self.pb, 0);
                let uv_plane_w = CVPixelBufferGetWidthOfPlane(self.pb, 1);
                let uv_plane_h = CVPixelBufferGetHeightOfPlane(self.pb, 1);
                let w = self.width as usize;
                let h = self.height as usize;
                let ch = h / 2;
                if y_ptr.is_null()
                    || uv_ptr.is_null()
                    || y_stride < w
                    || uv_stride < w
                    || y_plane_w < w
                    || y_plane_h < h
                    || uv_plane_w < w / 2
                    || uv_plane_h < ch
                {
                    return None;
                }
                let y_len = y_stride.checked_mul(h)?;
                let uv_len = uv_stride.checked_mul(ch)?;
                let y_bytes = std::slice::from_raw_parts(y_ptr, y_len);
                let uv_bytes = std::slice::from_raw_parts(uv_ptr, uv_len);
                Some(f(LockedNv12View {
                    width: self.width,
                    height: self.height,
                    y_bytes,
                    y_stride,
                    uv_bytes,
                    uv_stride,
                }))
            }
        }
    }

    impl Drop for MacCvZeroCopySurface {
        fn drop(&mut self) {
            if !self.pb.is_null() {
                unsafe {
                    CVPixelBufferRelease(self.pb);
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_surface {
    use super::{compute_safe_nv12_mapped_ranges, compute_uv_crop_scale, LockedNv12View};
    use std::sync::{Arc, OnceLock, RwLock};
    use windows::{
        core::Interface,
        Win32::{
            Foundation::{BOOL, HANDLE, LUID},
            Graphics::{
                Direct3D::D3D_SRV_DIMENSION_TEXTURE2D,
                Direct3D11::{
                    ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Resource,
                    ID3D11ShaderResourceView, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
                    D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SHADER_RESOURCE_VIEW_DESC,
                    D3D11_SHADER_RESOURCE_VIEW_DESC_0, D3D11_TEX2D_SRV, D3D11_TEXTURE2D_DESC,
                    D3D11_USAGE_STAGING,
                },
                Dxgi::Common::{
                    DXGI_FORMAT, DXGI_FORMAT_NV12, DXGI_FORMAT_R8G8_UNORM, DXGI_FORMAT_R8_UNORM,
                    DXGI_SAMPLE_DESC,
                },
            },
            Media::MediaFoundation::IMFDXGIDeviceManager,
        },
    };

    /// Compares two DXGI adapter `LUID` values for exact equality.
    #[inline]
    pub fn luid_eq(a: LUID, b: LUID) -> bool {
        a.LowPart == b.LowPart && a.HighPart == b.HighPart
    }

    /// Multithread-protected D3D11 device owned by the active native Windows D3D11 Viewport
    /// presenter (`aether-render::win_d3d11`) and shared directly with hardware video decoders
    /// (MF-DXVA, AMD AMF, NVIDIA NVDEC CUDA-D3D11 interop) so decoded VRAM NV12 textures are
    /// sampled straight by the HLSL swapchain shader with ZERO staging copies and ZERO PCIe
    /// round-trips.
    #[derive(Clone)]
    pub struct SharedRenderD3d11Device {
        pub device: ID3D11Device,
        pub context: ID3D11DeviceContext,
        pub multithread: Option<ID3D11Multithread>,
        pub adapter_luid: LUID,
        pub vendor_id: u32,
    }

    // SAFETY: The shared D3D11 device is created with `D3D11_CREATE_DEVICE_VIDEO_SUPPORT |
    // D3D11_CREATE_DEVICE_BGRA_SUPPORT` and `ID3D11Multithread::SetMultithreadProtected(TRUE)`.
    unsafe impl Send for SharedRenderD3d11Device {}
    unsafe impl Sync for SharedRenderD3d11Device {}

    static SHARED_RENDER_D3D11: OnceLock<RwLock<Option<SharedRenderD3d11Device>>> =
        OnceLock::new();

    fn shared_render_slot() -> &'static RwLock<Option<SharedRenderD3d11Device>> {
        SHARED_RENDER_D3D11.get_or_init(|| RwLock::new(None))
    }

    pub fn register_shared_d3d11_render_device(dev: SharedRenderD3d11Device) {
        if let Ok(mut g) = shared_render_slot().write() {
            *g = Some(dev);
        }
    }

    pub fn get_shared_d3d11_render_device() -> Option<SharedRenderD3d11Device> {
        shared_render_slot().read().ok().and_then(|g| g.clone())
    }

    pub fn clear_shared_d3d11_render_device_if_same(device: &ID3D11Device) {
        if let Ok(mut g) = shared_render_slot().write() {
            if let Some(existing) = g.as_ref() {
                if existing.device.as_raw() == device.as_raw() {
                    *g = None;
                }
            }
        }
    }

    /// Creates a 2D `ID3D11ShaderResourceView` with an explicit typed `DXGI_FORMAT` (e.g.
    /// `DXGI_FORMAT_R8_UNORM` for NV12 luminance plane 0 or `DXGI_FORMAT_R8G8_UNORM` for NV12
    /// chrominance plane 1).
    pub unsafe fn create_plane_srv(
        device: &ID3D11Device,
        tex: &ID3D11Texture2D,
        format: DXGI_FORMAT,
    ) -> Result<ID3D11ShaderResourceView, String> {
        let res: ID3D11Resource = tex
            .cast()
            .map_err(|e| format!("cast texture to ID3D11Resource failed: {e}"))?;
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
        let mut srv: Option<ID3D11ShaderResourceView> = None;
        device
            .CreateShaderResourceView(&res, Some(&srv_desc), Some(&mut srv))
            .map_err(|e| format!("CreateShaderResourceView({format:?}) failed: {e}"))?;
        srv.ok_or_else(|| format!("CreateShaderResourceView({format:?}) returned None"))
    }

    /// Creates the Y (`R8_UNORM`) and UV (`R8G8_UNORM`) SRV pair for a single `DXGI_FORMAT_NV12`
    /// `D3D11_USAGE_DEFAULT | D3D11_BIND_SHADER_RESOURCE` texture.
    pub unsafe fn create_nv12_srvs(
        device: &ID3D11Device,
        nv12_tex: &ID3D11Texture2D,
    ) -> Result<(ID3D11ShaderResourceView, ID3D11ShaderResourceView), String> {
        let srv_y = create_plane_srv(device, nv12_tex, DXGI_FORMAT_R8_UNORM)?;
        let srv_uv = create_plane_srv(device, nv12_tex, DXGI_FORMAT_R8G8_UNORM)?;
        Ok((srv_y, srv_uv))
    }

    /// Reference-counted `IMFDXGIDeviceManager` + opened device `HANDLE` shared between the DXVA
    /// decoder and any in-flight zero-copy render frames so `LockDevice`/`UnlockDevice` stays valid
    /// and synchronized across threads and `CloseDeviceHandle` only runs after all frames drop.
    pub struct SharedDxgiManagerHandle {
        manager: IMFDXGIDeviceManager,
        handle: Option<HANDLE>,
    }

    // SAFETY: `IMFDXGIDeviceManager` is documented by Microsoft as free-threaded for
    // `LockDevice`/`UnlockDevice`/`CloseDeviceHandle`.
    unsafe impl Send for SharedDxgiManagerHandle {}
    unsafe impl Sync for SharedDxgiManagerHandle {}

    impl std::fmt::Debug for SharedDxgiManagerHandle {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SharedDxgiManagerHandle")
                .field("has_handle", &self.handle.is_some())
                .finish()
        }
    }

    impl SharedDxgiManagerHandle {
        pub fn new(manager: IMFDXGIDeviceManager, handle: Option<HANDLE>) -> Self {
            Self { manager, handle }
        }

        pub fn lock_device(&self) -> bool {
            let Some(h) = self.handle else {
                return false;
            };
            unsafe {
                let mut raw_dev: *mut core::ffi::c_void = std::ptr::null_mut();
                if self
                    .manager
                    .LockDevice(h, &ID3D11Device::IID, &mut raw_dev, BOOL(1))
                    .is_ok()
                {
                    if !raw_dev.is_null() {
                        drop(ID3D11Device::from_raw(raw_dev));
                    }
                    true
                } else {
                    false
                }
            }
        }

        pub fn unlock_device(&self) {
            if let Some(h) = self.handle {
                unsafe {
                    let _ = self.manager.UnlockDevice(h, BOOL(0));
                }
            }
        }
    }

    impl Drop for SharedDxgiManagerHandle {
        fn drop(&mut self) {
            if let Some(h) = self.handle.take() {
                unsafe {
                    let _ = self.manager.CloseDeviceHandle(h);
                }
            }
        }
    }

    struct D3d11MapGuard<'a> {
        context: &'a ID3D11DeviceContext,
        resource: ID3D11Resource,
        multithread: Option<&'a ID3D11Multithread>,
        dxgi_manager: Option<&'a SharedDxgiManagerHandle>,
    }

    impl Drop for D3d11MapGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                self.context.Unmap(&self.resource, 0);
                if let Some(mt) = self.multithread {
                    mt.Leave();
                }
            }
            if let Some(mgr) = self.dxgi_manager {
                mgr.unlock_device();
            }
        }
    }

    /// Direct D3D11 linear staging NV12 surface handed straight from the DXVA hardware decoder
    /// to `aether-render`, bypassing per-frame CPU `Vec<u8>` buffer copies while holding exclusive
    /// `Arc<ID3D11Texture2D>` lifetime ownership and full `IMFDXGIDeviceManager` + `ID3D11Multithread`
    /// synchronization.
    pub struct WinD3d11ZeroCopySurface {
        context: ID3D11DeviceContext,
        multithread: Option<ID3D11Multithread>,
        dxgi_manager: Option<Arc<SharedDxgiManagerHandle>>,
        texture: Arc<ID3D11Texture2D>,
        width: u32,
        height: u32,
        uv_base: usize,
        min_mapped_bytes: usize,
    }

    // SAFETY: Every `ID3D11DeviceContext::Map`/`Unmap` is serialized under outer
    // `IMFDXGIDeviceManager::LockDevice` + inner `ID3D11Multithread::Enter` (matching decoder lock
    // order), and the decoder never reuses `texture` while `Arc::strong_count > 1`.
    unsafe impl Send for WinD3d11ZeroCopySurface {}
    unsafe impl Sync for WinD3d11ZeroCopySurface {}

    impl std::fmt::Debug for WinD3d11ZeroCopySurface {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WinD3d11ZeroCopySurface")
                .field("width", &self.width)
                .field("height", &self.height)
                .field("uv_base", &self.uv_base)
                .finish()
        }
    }

    impl WinD3d11ZeroCopySurface {
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            context: ID3D11DeviceContext,
            multithread: Option<ID3D11Multithread>,
            dxgi_manager: Option<Arc<SharedDxgiManagerHandle>>,
            texture: Arc<ID3D11Texture2D>,
            width: u32,
            height: u32,
            uv_base: usize,
            min_mapped_bytes: usize,
        ) -> Self {
            Self {
                context,
                multithread,
                dxgi_manager,
                texture,
                width: width & !1,
                height: height & !1,
                uv_base,
                min_mapped_bytes,
            }
        }

        pub fn width(&self) -> u32 {
            self.width
        }

        pub fn height(&self) -> u32 {
            self.height
        }

        pub fn with_locked_nv12<R>(&self, f: impl FnOnce(LockedNv12View<'_>) -> R) -> Option<R> {
            let resource: ID3D11Resource = self.texture.as_ref().cast().ok()?;
            // Fail closed when a DXGI device manager is present and LockDevice fails so we never
            // map an unlocked ID3D11DeviceContext concurrently with async DXVA decoder threads.
            let locked_mgr = match self.dxgi_manager.as_deref() {
                Some(mgr) => {
                    if !mgr.lock_device() {
                        return None;
                    }
                    Some(mgr)
                }
                None => None,
            };
            unsafe {
                if let Some(ref mt) = self.multithread {
                    mt.Enter();
                }
                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                if self
                    .context
                    .Map(&resource, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                    .is_err()
                {
                    if let Some(ref mt) = self.multithread {
                        mt.Leave();
                    }
                    if let Some(mgr) = locked_mgr {
                        mgr.unlock_device();
                    }
                    return None;
                }
                let _guard = D3d11MapGuard {
                    context: &self.context,
                    resource,
                    multithread: self.multithread.as_ref(),
                    dxgi_manager: locked_mgr,
                };
                if mapped.pData.is_null() || mapped.RowPitch == 0 {
                    return None;
                }
                let pitch = mapped.RowPitch as usize;
                let w = self.width as usize;
                let h = self.height as usize;
                let mapped_limit = (mapped.DepthPitch as usize).max(self.min_mapped_bytes);
                let (y_end, uv_end) =
                    compute_safe_nv12_mapped_ranges(w, h, pitch, self.uv_base, mapped_limit)?;
                let raw = std::slice::from_raw_parts(mapped.pData as *const u8, mapped_limit);
                Some(f(LockedNv12View {
                    width: self.width,
                    height: self.height,
                    y_bytes: &raw[..y_end],
                    y_stride: pitch,
                    uv_bytes: &raw[self.uv_base..uv_end],
                    uv_stride: pitch,
                }))
            }
        }
    }
    /// True GPU-to-GPU VRAM NV12 surface held on the shared Windows render `ID3D11Device` with
    /// pre-created Y (`R8_UNORM`) and UV (`R8G8_UNORM`) `ID3D11ShaderResourceView`s.
    ///
    /// Supports both:
    /// - Single `DXGI_FORMAT_NV12` VRAM texture (`texture_uv = None`, MF-DXVA & AMD AMF)
    /// - Separate `(R8_UNORM, R8G8_UNORM)` VRAM textures (`texture_uv = Some(...)`, NVIDIA NVDEC
    ///   CUDA-D3D11 interop, avoiding CUDA's single-plane NV12 `cuGraphicsSubResourceGetMappedArray`
    ///   quirk).
    ///
    /// `aether-render::win_d3d11` binds `srv_y`/`srv_uv` directly to the HLSL pixel shader with
    /// ZERO staging textures, ZERO `Map(READ)`, and ZERO CPU bytes touched per frame.
    pub struct WinD3d11GpuTextureSurface {
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        multithread: Option<ID3D11Multithread>,
        dxgi_manager: Option<Arc<SharedDxgiManagerHandle>>,
        texture_y: Arc<ID3D11Texture2D>,
        texture_uv: Option<Arc<ID3D11Texture2D>>,
        srv_y: ID3D11ShaderResourceView,
        srv_uv: ID3D11ShaderResourceView,
        width: u32,
        height: u32,
        tex_width: u32,
        tex_height: u32,
        adapter_luid: LUID,
    }

    // SAFETY: D3D11 COM interfaces on a `SetMultithreadProtected(TRUE)` device are free-threaded;
    // the decoder never reuses `texture_y`/`texture_uv` while `Arc::strong_count > 1`.
    unsafe impl Send for WinD3d11GpuTextureSurface {}
    unsafe impl Sync for WinD3d11GpuTextureSurface {}

    impl std::fmt::Debug for WinD3d11GpuTextureSurface {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WinD3d11GpuTextureSurface")
                .field("width", &self.width)
                .field("height", &self.height)
                .field("tex_width", &self.tex_width)
                .field("tex_height", &self.tex_height)
                .field("dual_plane", &self.texture_uv.is_some())
                .finish()
        }
    }

    impl WinD3d11GpuTextureSurface {
        #[allow(clippy::too_many_arguments)]
        pub fn new_nv12(
            device: ID3D11Device,
            context: ID3D11DeviceContext,
            multithread: Option<ID3D11Multithread>,
            dxgi_manager: Option<Arc<SharedDxgiManagerHandle>>,
            texture_nv12: Arc<ID3D11Texture2D>,
            srv_y: ID3D11ShaderResourceView,
            srv_uv: ID3D11ShaderResourceView,
            width: u32,
            height: u32,
            tex_width: u32,
            tex_height: u32,
            adapter_luid: LUID,
        ) -> Self {
            Self {
                device,
                context,
                multithread,
                dxgi_manager,
                texture_y: texture_nv12,
                texture_uv: None,
                srv_y,
                srv_uv,
                width: width & !1,
                height: height & !1,
                tex_width,
                tex_height,
                adapter_luid,
            }
        }

        #[allow(clippy::too_many_arguments)]
        pub fn new_separate_planes(
            device: ID3D11Device,
            context: ID3D11DeviceContext,
            multithread: Option<ID3D11Multithread>,
            texture_y: Arc<ID3D11Texture2D>,
            texture_uv: Arc<ID3D11Texture2D>,
            srv_y: ID3D11ShaderResourceView,
            srv_uv: ID3D11ShaderResourceView,
            width: u32,
            height: u32,
            tex_width: u32,
            tex_height: u32,
            adapter_luid: LUID,
        ) -> Self {
            Self {
                device,
                context,
                multithread,
                dxgi_manager: None,
                texture_y,
                texture_uv: Some(texture_uv),
                srv_y,
                srv_uv,
                width: width & !1,
                height: height & !1,
                tex_width,
                tex_height,
                adapter_luid,
            }
        }

        #[inline]
        pub fn width(&self) -> u32 {
            self.width
        }

        #[inline]
        pub fn height(&self) -> u32 {
            self.height
        }

        #[inline]
        pub fn tex_width(&self) -> u32 {
            self.tex_width
        }

        #[inline]
        pub fn tex_height(&self) -> u32 {
            self.tex_height
        }

        #[inline]
        pub fn adapter_luid(&self) -> LUID {
            self.adapter_luid
        }

        #[inline]
        pub fn same_device(&self, other: &ID3D11Device) -> bool {
            self.device.as_raw() == other.as_raw()
        }

        #[inline]
        pub fn srvs(&self) -> (&ID3D11ShaderResourceView, &ID3D11ShaderResourceView) {
            (&self.srv_y, &self.srv_uv)
        }

        #[inline]
        pub fn uv_crop_scale(&self) -> (f32, f32) {
            compute_uv_crop_scale(self.width, self.height, self.tex_width, self.tex_height)
        }

        /// On-demand CPU readback fallback used ONLY if `wgpu` fallback or a CPU screenshot
        /// requests pixel bytes from a VRAM zero-copy surface. Never called on the native D3D11
        /// zero-copy presentation path.
        pub fn with_locked_nv12<R>(&self, f: impl FnOnce(LockedNv12View<'_>) -> R) -> Option<R> {
            let locked_mgr = match self.dxgi_manager.as_deref() {
                Some(mgr) => {
                    if !mgr.lock_device() {
                        return None;
                    }
                    Some(mgr)
                }
                None => None,
            };
            unsafe {
                if let Some(ref mt) = self.multithread {
                    mt.Enter();
                }
                let result = self.readback_locked_inner(f);
                if let Some(ref mt) = self.multithread {
                    mt.Leave();
                }
                if let Some(mgr) = locked_mgr {
                    mgr.unlock_device();
                }
                result
            }
        }

        unsafe fn readback_locked_inner<R>(
            &self,
            f: impl FnOnce(LockedNv12View<'_>) -> R,
        ) -> Option<R> {
            if let Some(ref tex_uv) = self.texture_uv {
                let st_y_desc = D3D11_TEXTURE2D_DESC {
                    Width: self.tex_width,
                    Height: self.tex_height,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_R8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                };
                let st_uv_desc = D3D11_TEXTURE2D_DESC {
                    Width: (self.tex_width / 2).max(1),
                    Height: (self.tex_height / 2).max(1),
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_R8G8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_STAGING,
                    BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    MiscFlags: 0,
                };
                let mut st_y: Option<ID3D11Texture2D> = None;
                let mut st_uv: Option<ID3D11Texture2D> = None;
                self.device
                    .CreateTexture2D(&st_y_desc, None, Some(&mut st_y))
                    .ok()?;
                self.device
                    .CreateTexture2D(&st_uv_desc, None, Some(&mut st_uv))
                    .ok()?;
                let st_y_res: ID3D11Resource = st_y?.cast().ok()?;
                let st_uv_res: ID3D11Resource = st_uv?.cast().ok()?;
                let src_y_res: ID3D11Resource = self.texture_y.as_ref().cast().ok()?;
                let src_uv_res: ID3D11Resource = tex_uv.as_ref().cast().ok()?;
                self.context.CopyResource(&st_y_res, &src_y_res);
                self.context.CopyResource(&st_uv_res, &src_uv_res);

                let mut map_y = D3D11_MAPPED_SUBRESOURCE::default();
                let mut map_uv = D3D11_MAPPED_SUBRESOURCE::default();
                self.context
                    .Map(&st_y_res, 0, D3D11_MAP_READ, 0, Some(&mut map_y))
                    .ok()?;
                if self
                    .context
                    .Map(&st_uv_res, 0, D3D11_MAP_READ, 0, Some(&mut map_uv))
                    .is_err()
                {
                    self.context.Unmap(&st_y_res, 0);
                    return None;
                }
                let out = if !map_y.pData.is_null()
                    && !map_uv.pData.is_null()
                    && map_y.RowPitch >= self.width
                    && map_uv.RowPitch >= self.width
                {
                    let yp = map_y.RowPitch as usize;
                    let uvp = map_uv.RowPitch as usize;
                    let h = self.height as usize;
                    let ch = h / 2;
                    let y_len = yp
                        .checked_mul(h)
                        .map(|n| n.min((map_y.DepthPitch as usize).max((h - 1) * yp + self.width as usize)));
                    let uv_len = uvp
                        .checked_mul(ch)
                        .map(|n| n.min((map_uv.DepthPitch as usize).max((ch - 1) * uvp + self.width as usize)));
                    match (y_len, uv_len) {
                        (Some(yl), Some(uvl)) => {
                            let y_bytes = std::slice::from_raw_parts(map_y.pData as *const u8, yl);
                            let uv_bytes =
                                std::slice::from_raw_parts(map_uv.pData as *const u8, uvl);
                            Some(f(LockedNv12View {
                                width: self.width,
                                height: self.height,
                                y_bytes,
                                y_stride: yp,
                                uv_bytes,
                                uv_stride: uvp,
                            }))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                self.context.Unmap(&st_uv_res, 0);
                self.context.Unmap(&st_y_res, 0);
                return out;
            }

            // Single DXGI_FORMAT_NV12 texture staging fallback:
            let st_desc = D3D11_TEXTURE2D_DESC {
                Width: self.tex_width,
                Height: self.tex_height,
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
            let mut st_tex: Option<ID3D11Texture2D> = None;
            self.device
                .CreateTexture2D(&st_desc, None, Some(&mut st_tex))
                .ok()?;
            let st_res: ID3D11Resource = st_tex?.cast().ok()?;
            let src_res: ID3D11Resource = self.texture_y.as_ref().cast().ok()?;
            self.context.CopyResource(&st_res, &src_res);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&st_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .ok()?;
            let out = if !mapped.pData.is_null() && mapped.RowPitch >= self.width {
                let pitch = mapped.RowPitch as usize;
                let w = self.width as usize;
                let h = self.height as usize;
                let uv_base = pitch.saturating_mul(self.tex_height as usize);
                let min_bytes = uv_base + (h / 2).saturating_sub(1) * pitch + w;
                let mapped_limit = (mapped.DepthPitch as usize).max(min_bytes);
                if let Some((y_end, uv_end)) =
                    compute_safe_nv12_mapped_ranges(w, h, pitch, uv_base, mapped_limit)
                {
                    let raw = std::slice::from_raw_parts(mapped.pData as *const u8, mapped_limit);
                    Some(f(LockedNv12View {
                        width: self.width,
                        height: self.height,
                        y_bytes: &raw[..y_end],
                        y_stride: pitch,
                        uv_bytes: &raw[uv_base..uv_end],
                        uv_stride: pitch,
                    }))
                } else {
                    None
                }
            } else {
                None
            };
            self.context.Unmap(&st_res, 0);
            out
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows_surface::{
    clear_shared_d3d11_render_device_if_same, create_nv12_srvs, create_plane_srv,
    get_shared_d3d11_render_device, luid_eq, register_shared_d3d11_render_device,
    SharedDxgiManagerHandle, SharedRenderD3d11Device, WinD3d11GpuTextureSurface,
};

#[cfg(target_os = "linux")]
mod linux_surface {
    use super::LockedNv12View;
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicBool, Ordering};

    static LINUX_DMABUF_RENDER_SUPPORTED: AtomicBool = AtomicBool::new(false);

    /// Records whether the active Linux Vulkan render device enabled `VK_KHR_external_memory_fd`
    /// + `VK_EXT_external_memory_dma_buf` + `VK_EXT_image_drm_format_modifier`.
    pub fn set_linux_dmabuf_render_supported(supported: bool) {
        LINUX_DMABUF_RENDER_SUPPORTED.store(supported, Ordering::Release);
    }

    /// Returns `true` when `aether-render` can import zero-copy NV12 DMA-BUFs directly as Vulkan
    /// textures (or `AETHER_LINUX_DMABUF=1` explicitly forces DMA-BUF decode output).
    pub fn linux_dmabuf_render_supported() -> bool {
        if LINUX_DMABUF_RENDER_SUPPORTED.load(Ordering::Acquire) {
            return true;
        }
        matches!(
            std::env::var("AETHER_LINUX_DMABUF")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "on" | "true" | "yes"
        )
    }

    // Linux `DMA_BUF_IOCTL_SYNC` (`_IOW('b', 0, struct dma_buf_sync)` = `0x40086200`).
    const DMA_BUF_IOCTL_SYNC: libc::c_ulong = 0x4008_6200;
    const DMA_BUF_SYNC_READ: u64 = 1 << 0;
    const DMA_BUF_SYNC_START: u64 = 0 << 2;
    const DMA_BUF_SYNC_END: u64 = 1 << 2;

    #[repr(C)]
    struct DmaBufSync {
        flags: u64,
    }

    /// Zero-copy Linux `DMA-BUF` NV12 surface exported from VAAPI/GStreamer (`memory:DMABuf`) for
    /// direct Vulkan `VK_EXT_external_memory_dma_buf` texture import with zero CPU copies.
    pub struct LinuxDmaBufSurface {
        fd: OwnedFd,
        width: u32,
        height: u32,
        plane_offsets: [usize; 2],
        plane_strides: [u32; 2],
        drm_modifier: u64,
        total_size: usize,
    }

    impl std::fmt::Debug for LinuxDmaBufSurface {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LinuxDmaBufSurface")
                .field("fd", &self.fd.as_raw_fd())
                .field("width", &self.width)
                .field("height", &self.height)
                .field("plane_offsets", &self.plane_offsets)
                .field("plane_strides", &self.plane_strides)
                .field("drm_modifier", &self.drm_modifier)
                .field("total_size", &self.total_size)
                .finish()
        }
    }

    impl LinuxDmaBufSurface {
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            fd: OwnedFd,
            width: u32,
            height: u32,
            plane_offsets: [usize; 2],
            plane_strides: [u32; 2],
            drm_modifier: u64,
            total_size: usize,
        ) -> Option<Self> {
            let w = width & !1;
            let h = height & !1;
            if w < 2 || h < 2 || plane_strides[0] < w || plane_strides[1] < w || total_size == 0 {
                return None;
            }
            let y_min = plane_offsets[0]
                .checked_add((h as usize - 1).checked_mul(plane_strides[0] as usize)?)?
                .checked_add(w as usize)?;
            let ch = (h / 2) as usize;
            let uv_min = plane_offsets[1]
                .checked_add((ch - 1).checked_mul(plane_strides[1] as usize)?)?
                .checked_add(w as usize)?;
            if total_size < y_min || total_size < uv_min {
                return None;
            }
            Some(Self {
                fd,
                width: w,
                height: h,
                plane_offsets,
                plane_strides,
                drm_modifier,
                total_size,
            })
        }

        #[inline]
        pub fn raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        pub fn dup_fd(&self) -> std::io::Result<OwnedFd> {
            self.fd.try_clone()
        }

        #[inline]
        pub fn width(&self) -> u32 {
            self.width
        }

        #[inline]
        pub fn height(&self) -> u32 {
            self.height
        }

        #[inline]
        pub fn plane_offsets(&self) -> [usize; 2] {
            self.plane_offsets
        }

        #[inline]
        pub fn plane_strides(&self) -> [u32; 2] {
            self.plane_strides
        }

        #[inline]
        pub fn drm_modifier(&self) -> u64 {
            self.drm_modifier
        }

        #[inline]
        pub fn total_size(&self) -> usize {
            self.total_size
        }

        /// Safe CPU fallback via `DMA_BUF_IOCTL_SYNC` + `mmap(PROT_READ)` for linear DMA-BUFs
        /// (`drm_modifier == 0`) when Vulkan external-memory import is unavailable.
        pub fn with_locked_nv12<R>(&self, f: impl FnOnce(LockedNv12View<'_>) -> R) -> Option<R> {
            if self.drm_modifier != 0 {
                return None;
            }
            unsafe {
                let ptr = libc::mmap(
                    std::ptr::null_mut(),
                    self.total_size,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    self.fd.as_raw_fd(),
                    0,
                );
                if ptr == libc::MAP_FAILED || ptr.is_null() {
                    return None;
                }
                let start_sync = DmaBufSync {
                    flags: DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ,
                };
                let _ = libc::ioctl(
                    self.fd.as_raw_fd(),
                    DMA_BUF_IOCTL_SYNC as _,
                    &start_sync as *const DmaBufSync,
                );
                let raw = std::slice::from_raw_parts(ptr as *const u8, self.total_size);
                let ys = self.plane_strides[0] as usize;
                let uvs = self.plane_strides[1] as usize;
                let h = self.height as usize;
                let ch = h / 2;
                let y_off = self.plane_offsets[0];
                let uv_off = self.plane_offsets[1];
                let y_end = y_off
                    .saturating_add(ys.saturating_mul(h))
                    .min(self.total_size);
                let uv_end = uv_off
                    .saturating_add(uvs.saturating_mul(ch))
                    .min(self.total_size);
                let res = Some(f(LockedNv12View {
                    width: self.width,
                    height: self.height,
                    y_bytes: &raw[y_off..y_end],
                    y_stride: ys,
                    uv_bytes: &raw[uv_off..uv_end],
                    uv_stride: uvs,
                }));
                let end_sync = DmaBufSync {
                    flags: DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ,
                };
                let _ = libc::ioctl(
                    self.fd.as_raw_fd(),
                    DMA_BUF_IOCTL_SYNC as _,
                    &end_sync as *const DmaBufSync,
                );
                libc::munmap(ptr, self.total_size);
                res
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_surface::{
    linux_dmabuf_render_supported, set_linux_dmabuf_render_supported, LinuxDmaBufSurface,
};

/// Platform-native GPU / DMA zero-copy decoded NV12 surface.
#[derive(Debug)]
pub enum GpuDecodedSurface {
    #[cfg(target_os = "macos")]
    MacIosurface(macos_surface::MacCvZeroCopySurface),
    #[cfg(target_os = "windows")]
    WinD3d11(windows_surface::WinD3d11ZeroCopySurface),
    #[cfg(target_os = "windows")]
    WinD3d11GpuTexture(windows_surface::WinD3d11GpuTextureSurface),
    #[cfg(target_os = "linux")]
    LinuxDmaBuf(linux_surface::LinuxDmaBufSurface),
    StridedNv12(StridedNv12Buffer),
}

impl GpuDecodedSurface {
    #[cfg(target_os = "macos")]
    /// Retains a VideoToolbox `CVPixelBufferRef` (`IOSurface`) for direct zero-copy presentation.
    ///
    /// # Safety
    /// `pb` must be a valid planar NV12 `CVPixelBufferRef`.
    pub unsafe fn from_mac_cv_pixel_buffer(
        pb: *mut core::ffi::c_void,
        width: u32,
        height: u32,
    ) -> Option<Arc<Self>> {
        macos_surface::MacCvZeroCopySurface::retain(pb, width, height)
            .map(|s| Arc::new(Self::MacIosurface(s)))
    }

    /// Returns the retained `IOSurfaceRef` pointer on macOS for zero-copy Metal texture binding.
    #[cfg(target_os = "macos")]
    pub fn mac_iosurface_ptr(&self) -> Option<*mut core::ffi::c_void> {
        match self {
            Self::MacIosurface(s) => {
                let p = s.iosurface_ptr();
                if p.is_null() {
                    None
                } else {
                    Some(p)
                }
            }
            _ => None,
        }
    }

    #[cfg(target_os = "windows")]
    #[allow(clippy::too_many_arguments)]
    pub fn from_win_d3d11_staging(
        context: windows::Win32::Graphics::Direct3D11::ID3D11DeviceContext,
        multithread: Option<windows::Win32::Graphics::Direct3D11::ID3D11Multithread>,
        dxgi_manager: Option<Arc<SharedDxgiManagerHandle>>,
        texture: Arc<windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>,
        width: u32,
        height: u32,
        uv_base: usize,
        min_mapped_bytes: usize,
    ) -> Arc<Self> {
        Arc::new(Self::WinD3d11(
            windows_surface::WinD3d11ZeroCopySurface::new(
                context,
                multithread,
                dxgi_manager,
                texture,
                width,
                height,
                uv_base,
                min_mapped_bytes,
            ),
        ))
    }

    #[cfg(target_os = "windows")]
    #[allow(clippy::too_many_arguments)]
    pub fn from_win_d3d11_gpu_nv12(
        device: windows::Win32::Graphics::Direct3D11::ID3D11Device,
        context: windows::Win32::Graphics::Direct3D11::ID3D11DeviceContext,
        multithread: Option<windows::Win32::Graphics::Direct3D11::ID3D11Multithread>,
        dxgi_manager: Option<Arc<SharedDxgiManagerHandle>>,
        texture_nv12: Arc<windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>,
        srv_y: windows::Win32::Graphics::Direct3D11::ID3D11ShaderResourceView,
        srv_uv: windows::Win32::Graphics::Direct3D11::ID3D11ShaderResourceView,
        width: u32,
        height: u32,
        tex_width: u32,
        tex_height: u32,
        adapter_luid: windows::Win32::Foundation::LUID,
    ) -> Arc<Self> {
        Arc::new(Self::WinD3d11GpuTexture(
            WinD3d11GpuTextureSurface::new_nv12(
                device,
                context,
                multithread,
                dxgi_manager,
                texture_nv12,
                srv_y,
                srv_uv,
                width,
                height,
                tex_width,
                tex_height,
                adapter_luid,
            ),
        ))
    }

    #[cfg(target_os = "windows")]
    #[allow(clippy::too_many_arguments)]
    pub fn from_win_d3d11_gpu_planes(
        device: windows::Win32::Graphics::Direct3D11::ID3D11Device,
        context: windows::Win32::Graphics::Direct3D11::ID3D11DeviceContext,
        multithread: Option<windows::Win32::Graphics::Direct3D11::ID3D11Multithread>,
        texture_y: Arc<windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>,
        texture_uv: Arc<windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>,
        srv_y: windows::Win32::Graphics::Direct3D11::ID3D11ShaderResourceView,
        srv_uv: windows::Win32::Graphics::Direct3D11::ID3D11ShaderResourceView,
        width: u32,
        height: u32,
        tex_width: u32,
        tex_height: u32,
        adapter_luid: windows::Win32::Foundation::LUID,
    ) -> Arc<Self> {
        Arc::new(Self::WinD3d11GpuTexture(
            WinD3d11GpuTextureSurface::new_separate_planes(
                device,
                context,
                multithread,
                texture_y,
                texture_uv,
                srv_y,
                srv_uv,
                width,
                height,
                tex_width,
                tex_height,
                adapter_luid,
            ),
        ))
    }

    #[cfg(target_os = "windows")]
    pub fn win_d3d11_gpu_texture(&self) -> Option<&WinD3d11GpuTextureSurface> {
        match self {
            Self::WinD3d11GpuTexture(s) => Some(s),
            _ => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn from_linux_dmabuf(surface: LinuxDmaBufSurface) -> Arc<Self> {
        Arc::new(Self::LinuxDmaBuf(surface))
    }

    #[cfg(target_os = "linux")]
    pub fn linux_dmabuf(&self) -> Option<&LinuxDmaBufSurface> {
        match self {
            Self::LinuxDmaBuf(s) => Some(s),
            _ => None,
        }
    }

    pub fn from_strided_nv12(buf: StridedNv12Buffer) -> Arc<Self> {
        Arc::new(Self::StridedNv12(buf))
    }

    pub fn width(&self) -> u32 {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacIosurface(s) => s.width(),
            #[cfg(target_os = "windows")]
            Self::WinD3d11(s) => s.width(),
            #[cfg(target_os = "windows")]
            Self::WinD3d11GpuTexture(s) => s.width(),
            #[cfg(target_os = "linux")]
            Self::LinuxDmaBuf(s) => s.width(),
            Self::StridedNv12(s) => s.width,
        }
    }

    pub fn height(&self) -> u32 {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacIosurface(s) => s.height(),
            #[cfg(target_os = "windows")]
            Self::WinD3d11(s) => s.height(),
            #[cfg(target_os = "windows")]
            Self::WinD3d11GpuTexture(s) => s.height(),
            #[cfg(target_os = "linux")]
            Self::LinuxDmaBuf(s) => s.height(),
            Self::StridedNv12(s) => s.height,
        }
    }

    /// Concise telemetry tag describing the active zero-copy GPU surface transport.
    pub fn backend_tag(&self) -> &'static str {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacIosurface(_) => "IOSurface零拷贝",
            #[cfg(target_os = "windows")]
            Self::WinD3d11(_) => "D3D11零拷贝",
            #[cfg(target_os = "windows")]
            Self::WinD3d11GpuTexture(_) => "D3D11显存零拷贝",
            #[cfg(target_os = "linux")]
            Self::LinuxDmaBuf(_) => "DMA-BUF零拷贝",
            Self::StridedNv12(_) => "DMA对齐直传",
        }
    }

    /// Borrows the locked native NV12 planes (`Y` + interleaved `UV` with hardware strides)
    /// without allocating or copying intermediate CPU buffers.
    pub fn with_locked_nv12<R>(&self, f: impl FnOnce(LockedNv12View<'_>) -> R) -> Option<R> {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacIosurface(s) => s.with_locked_nv12(f),
            #[cfg(target_os = "windows")]
            Self::WinD3d11(s) => s.with_locked_nv12(f),
            #[cfg(target_os = "windows")]
            Self::WinD3d11GpuTexture(s) => s.with_locked_nv12(f),
            #[cfg(target_os = "linux")]
            Self::LinuxDmaBuf(s) => s.with_locked_nv12(f),
            Self::StridedNv12(s) => Some(f(LockedNv12View {
                width: s.width,
                height: s.height,
                y_bytes: &s.y_bytes,
                y_stride: s.y_stride,
                uv_bytes: &s.uv_bytes,
                uv_stride: s.uv_stride,
            })),
        }
    }

    /// Materializes tightly packed NV12 `y_out`/`uv_out` planes on demand (for snapshots or CPU paths).
    pub fn copy_into_tight_nv12(&self, y_out: &mut Vec<u8>, uv_out: &mut Vec<u8>) -> bool {
        self.with_locked_nv12(|view| {
            let w = view.width as usize;
            let h = view.height as usize;
            let ch = h / 2;
            y_out.resize(w * h, 0);
            uv_out.resize(w * ch, 0);
            for row in 0..h {
                let src_off = row * view.y_stride;
                y_out[row * w..(row + 1) * w]
                    .copy_from_slice(&view.y_bytes[src_off..src_off + w]);
            }
            for row in 0..ch {
                let src_off = row * view.uv_stride;
                uv_out[row * w..(row + 1) * w]
                    .copy_from_slice(&view.uv_bytes[src_off..src_off + w]);
            }
            true
        })
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_gpu_row_bytes_matches_256_boundary() {
        assert_eq!(align_gpu_row_bytes(1), 256);
        assert_eq!(align_gpu_row_bytes(256), 256);
        assert_eq!(align_gpu_row_bytes(1920), 2048);
        assert_eq!(align_gpu_row_bytes(3840), 3840);
    }

    #[test]
    fn strided_surface_roundtrips_tight_nv12_planes() {
        let (w, h) = (320u32, 180u32);
        let y_src: Vec<u8> = (0..(w * h) as usize).map(|i| (i % 251) as u8).collect();
        let uv_src: Vec<u8> = (0..(w * h / 2) as usize)
            .map(|i| ((i * 3) % 239) as u8)
            .collect();
        let buf = StridedNv12Buffer::from_tight(w, h, &y_src, &uv_src).unwrap();
        assert_eq!(buf.y_stride, 512);
        assert_eq!(buf.uv_stride, 512);
        let surf = GpuDecodedSurface::from_strided_nv12(buf);
        assert_eq!(surf.width(), w);
        assert_eq!(surf.height(), h);
        assert_eq!(surf.backend_tag(), "DMA对齐直传");

        let mut y_back = Vec::new();
        let mut uv_back = Vec::new();
        assert!(surf.copy_into_tight_nv12(&mut y_back, &mut uv_back));
        assert_eq!(y_back, y_src);
        assert_eq!(uv_back, uv_src);
    }

    #[test]
    fn compute_safe_nv12_mapped_ranges_never_overreads_guard_page() {
        // 1920x1080 with 2048 pitch; driver DepthPitch ends exactly at last valid UV pixel
        // (omitting the final 128 bytes of trailing row padding).
        let (w, h, pitch) = (1920usize, 1080usize, 2048usize);
        let uv_base = pitch * h;
        let min_tail_end = uv_base + (h / 2 - 1) * pitch + w;
        let (y_end, uv_end) =
            compute_safe_nv12_mapped_ranges(w, h, pitch, uv_base, min_tail_end).unwrap();
        assert_eq!(y_end, pitch * h);
        assert_eq!(uv_end, min_tail_end);
        assert!(uv_end <= min_tail_end);

        // Even 1 byte short of the last valid UV pixel must be rejected safely.
        assert_eq!(
            compute_safe_nv12_mapped_ranges(w, h, pitch, uv_base, min_tail_end - 1),
            None
        );

        // Full DepthPitch allows full pitch-aligned UV length cleanly.
        let full_end = uv_base + (h / 2) * pitch;
        assert_eq!(
            compute_safe_nv12_mapped_ranges(w, h, pitch, uv_base, full_end),
            Some((pitch * h, full_end))
        );
    }

    #[test]
    fn compute_uv_crop_scale_handles_macroblock_padding_and_exact_sizes() {
        assert_eq!(compute_uv_crop_scale(1920, 1080, 1920, 1080), (1.0, 1.0));
        let (sx, sy) = compute_uv_crop_scale(1920, 1080, 1920, 1088);
        assert_eq!(sx, 1.0);
        assert!((sy - (1080.0 / 1088.0)).abs() < 1e-6);

        let (sx4k, sy4k) = compute_uv_crop_scale(3840, 2160, 3840, 2176);
        assert_eq!(sx4k, 1.0);
        assert!((sy4k - (2160.0 / 2176.0)).abs() < 1e-6);

        // Degenerate or unpadded sizes clamp cleanly to 1.0.
        assert_eq!(compute_uv_crop_scale(0, 0, 1920, 1080), (1.0, 1.0));
        assert_eq!(compute_uv_crop_scale(1920, 1080, 0, 0), (1.0, 1.0));
    }
}
