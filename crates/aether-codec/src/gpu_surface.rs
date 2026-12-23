//! Cross-platform Viewer GPU zero-copy surface carriers (`IOSurface` / `CVPixelBuffer` on macOS,
//! mapped `ID3D11Texture2D` staging rings on Windows, and 256-byte-aligned strided NV12 buffers).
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

/// Rounds `bytes` up to the next multiple of [`GPU_ROW_ALIGNMENT`] (256 bytes).
#[inline]
pub const fn align_gpu_row_bytes(bytes: usize) -> usize {
    (bytes + (GPU_ROW_ALIGNMENT - 1)) & !(GPU_ROW_ALIGNMENT - 1)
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
    use super::{compute_safe_nv12_mapped_ranges, LockedNv12View};
    use std::sync::Arc;
    use windows::{
        core::Interface,
        Win32::{
            Foundation::{BOOL, HANDLE},
            Graphics::Direct3D11::{
                ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Resource,
                ID3D11Texture2D, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ,
            },
            Media::MediaFoundation::IMFDXGIDeviceManager,
        },
    };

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
}

#[cfg(target_os = "windows")]
pub use windows_surface::SharedDxgiManagerHandle;

/// Platform-native GPU / DMA zero-copy decoded NV12 surface.
#[derive(Debug)]
pub enum GpuDecodedSurface {
    #[cfg(target_os = "macos")]
    MacIosurface(macos_surface::MacCvZeroCopySurface),
    #[cfg(target_os = "windows")]
    WinD3d11(windows_surface::WinD3d11ZeroCopySurface),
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

    pub fn from_strided_nv12(buf: StridedNv12Buffer) -> Arc<Self> {
        Arc::new(Self::StridedNv12(buf))
    }

    pub fn width(&self) -> u32 {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacIosurface(s) => s.width(),
            #[cfg(target_os = "windows")]
            Self::WinD3d11(s) => s.width(),
            Self::StridedNv12(s) => s.width,
        }
    }

    pub fn height(&self) -> u32 {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacIosurface(s) => s.height(),
            #[cfg(target_os = "windows")]
            Self::WinD3d11(s) => s.height(),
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
}
