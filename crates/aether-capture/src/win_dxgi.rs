use crate::{CaptureTick, CapturedDesktopFrame, CursorShapeData, CursorUpdate};
use anyhow::Context;
use bytes::{Bytes, BytesMut};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};
use windows::{
    core::Interface,
    Win32::{
        Foundation::{BOOL, LUID},
        Graphics::{
            Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0},
            Direct3D11::{
                D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread,
                ID3D11Resource, ID3D11Texture2D, D3D11_BIND_RENDER_TARGET,
                D3D11_BIND_SHADER_RESOURCE, D3D11_CPU_ACCESS_READ,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_FLAG,
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ,
                D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
            },
            Dxgi::{
                CreateDXGIFactory1, IDXGIAdapter, IDXGIAdapter1, IDXGIDevice, IDXGIFactory1,
                IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST,
                DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_NOT_FOUND,
                DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
                DXGI_OUTDUPL_POINTER_SHAPE_INFO, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR,
                DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR,
                DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME,
            },
        },
    },
};

/// Number of VRAM textures in the capture ring: `AcquireNextFrame` copies into one slot while
/// `VideoProcessorBlt` consumes the previous slot on the same D3D11 device context. Keeping 2
/// slots instead of 4 saves ~40–66 MB on integrated GPUs at 2.8K/4K without contention.
const GPU_RING_SLOTS: usize = 2;

struct D3d11LockGuard(Option<ID3D11Multithread>);

impl D3d11LockGuard {
    fn acquire(device: &ID3D11Device) -> Self {
        let mt = device.cast::<ID3D11Multithread>().ok();
        if let Some(ref lock) = mt {
            unsafe {
                lock.Enter();
            }
        }
        Self(mt)
    }
}

impl Drop for D3d11LockGuard {
    fn drop(&mut self) {
        if let Some(ref lock) = self.0 {
            unsafe {
                lock.Leave();
            }
        }
    }
}

/// Handle to a VRAM-resident desktop `BGRA` texture on the display adapter's `ID3D11Device`.
#[derive(Debug, Clone)]
pub struct GpuDesktopTexture {
    pub device: ID3D11Device,
    pub context: ID3D11DeviceContext,
    pub texture: ID3D11Texture2D,
    pub adapter_luid: LUID,
    staging_cache: Arc<Mutex<Option<ID3D11Texture2D>>>,
}

impl GpuDesktopTexture {
    /// Lazily copies the VRAM texture into a reusable staging surface and maps it to CPU memory.
    pub fn read_bgra_bytes(&self, width: u32, height: u32) -> anyhow::Result<Bytes> {
        let _lock = D3d11LockGuard::acquire(&self.device);
        let mut cache = self
            .staging_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        unsafe { read_texture_to_cpu(&self.device, &self.context, &self.texture, &mut cache, width, height) }
    }
}

pub fn enumerate_monitor_count() -> u8 {
    unsafe {
        let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else {
            return 1;
        };
        let mut total: u8 = 0;
        let mut a_idx = 0u32;
        while let Ok(adapter) = factory.EnumAdapters1(a_idx) {
            let mut o_idx = 0u32;
            while adapter.EnumOutputs(o_idx).is_ok() {
                total = total.saturating_add(1);
                o_idx += 1;
            }
            a_idx += 1;
        }
        total.max(1)
    }
}

pub struct DxgiCapturer {
    monitor_index: u32,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    dupl: IDXGIOutputDuplication,
    adapter_luid: LUID,
    gpu_ring: [Option<ID3D11Texture2D>; GPU_RING_SLOTS],
    ring_cursor: usize,
    ring_dims: (u32, u32),
    staging_cache: Arc<Mutex<Option<ID3D11Texture2D>>>,
    has_captured_initial: bool,
    width: u32,
    height: u32,
    desktop_rect: (i32, i32, i32, i32),
    epoch: Instant,
    pointer_buf: Vec<u8>,
    last_hotspot: (i32, i32),
}

impl DxgiCapturer {
    pub fn new(target_monitor_index: u32) -> anyhow::Result<Self> {
        let (device, context, dupl, adapter_luid, width, height, desktop_rect) =
            Self::init_pipeline(target_monitor_index)?;
        Ok(Self {
            monitor_index: target_monitor_index,
            device,
            context,
            dupl,
            adapter_luid,
            gpu_ring: Default::default(),
            ring_cursor: 0,
            ring_dims: (0, 0),
            staging_cache: Arc::new(Mutex::new(None)),
            has_captured_initial: false,
            width,
            height,
            desktop_rect,
            epoch: Instant::now(),
            pointer_buf: Vec::with_capacity(16 * 1024),
            last_hotspot: (0, 0),
        })
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn desktop_rect(&self) -> (i32, i32, i32, i32) {
        self.desktop_rect
    }

    fn init_pipeline(
        target_monitor_index: u32,
    ) -> anyhow::Result<(
        ID3D11Device,
        ID3D11DeviceContext,
        IDXGIOutputDuplication,
        LUID,
        u32,
        u32,
        (i32, i32, i32, i32),
    )> {
        unsafe {
            let factory: IDXGIFactory1 =
                CreateDXGIFactory1().context("CreateDXGIFactory1 failed")?;

            let mut current_flat_idx = 0u32;
            let mut a_idx = 0u32;
            let mut selected: Option<(IDXGIAdapter1, IDXGIOutput1)> = None;

            'outer: loop {
                let adapter = match factory.EnumAdapters1(a_idx) {
                    Ok(adp) => adp,
                    Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                    Err(e) => return Err(e.into()),
                };

                let mut o_idx = 0u32;
                loop {
                    match adapter.EnumOutputs(o_idx) {
                        Ok(output) => {
                            if current_flat_idx == target_monitor_index || selected.is_none() {
                                let out1: IDXGIOutput1 = output.cast()?;
                                selected = Some((adapter.clone(), out1));
                                if current_flat_idx == target_monitor_index {
                                    break 'outer;
                                }
                            }
                            current_flat_idx += 1;
                            o_idx += 1;
                        }
                        Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                        Err(e) => return Err(e.into()),
                    }
                }
                a_idx += 1;
            }

            let (adapter1, output1) =
                selected.context("no active display output found on any DXGI adapter")?;
            let adapter_luid = adapter1
                .GetDesc1()
                .map(|d| d.AdapterLuid)
                .unwrap_or_default();
            let base_adapter: IDXGIAdapter = adapter1.cast()?;

            // Bind D3D11Device to the exact physical adapter driving this output, with VIDEO_SUPPORT
            // so D3D11VideoProcessor and hardware encoder MFTs share VRAM textures without copies.
            let mut device_opt: Option<ID3D11Device> = None;
            let mut context_opt: Option<ID3D11DeviceContext> = None;
            let video_flags = D3D11_CREATE_DEVICE_FLAG(
                D3D11_CREATE_DEVICE_BGRA_SUPPORT.0 | D3D11_CREATE_DEVICE_VIDEO_SUPPORT.0,
            );
            let create_res = D3D11CreateDevice(
                Some(&base_adapter),
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                video_flags,
                Some(&[D3D_FEATURE_LEVEL_11_0]),
                D3D11_SDK_VERSION,
                Some(&mut device_opt),
                None,
                Some(&mut context_opt),
            );
            if create_res.is_err() {
                D3D11CreateDevice(
                    Some(&base_adapter),
                    D3D_DRIVER_TYPE_UNKNOWN,
                    None,
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    Some(&[D3D_FEATURE_LEVEL_11_0]),
                    D3D11_SDK_VERSION,
                    Some(&mut device_opt),
                    None,
                    Some(&mut context_opt),
                )
                .context("D3D11CreateDevice on display adapter failed")?;
            }

            let device = device_opt.context("D3D11Device is None")?;
            let context = context_opt.context("ID3D11DeviceContext is None")?;
            if let Ok(mt) = device.cast::<ID3D11Multithread>() {
                let _ = mt.SetMultithreadProtected(BOOL(1));
            }
            // Raise GPU scheduling priority so capture/CSC work is not queued behind a
            // fullscreen game's 3D workload. Range is -7..7; 7 is the highest user-mode value.
            if let Ok(dxgi_device) = device.cast::<IDXGIDevice>() {
                let _ = dxgi_device.SetGPUThreadPriority(7);
            }

            let dupl = output1
                .DuplicateOutput(&device)
                .context("IDXGIOutput1::DuplicateOutput failed")?;
            let dupl_desc = dupl.GetDesc();
            let desktop_rect = output1
                .GetDesc()
                .map(|d| {
                    (
                        d.DesktopCoordinates.left,
                        d.DesktopCoordinates.top,
                        d.DesktopCoordinates.right,
                        d.DesktopCoordinates.bottom,
                    )
                })
                .unwrap_or((
                    0,
                    0,
                    dupl_desc.ModeDesc.Width as i32,
                    dupl_desc.ModeDesc.Height as i32,
                ));

            Ok((
                device,
                context,
                dupl,
                adapter_luid,
                dupl_desc.ModeDesc.Width,
                dupl_desc.ModeDesc.Height,
                desktop_rect,
            ))
        }
    }

    fn recover_duplication(&mut self) -> anyhow::Result<()> {
        tracing::info!("DXGI duplication lost (mode switch / TDR / UAC); re-initializing...");
        self.gpu_ring = Default::default();
        self.ring_cursor = 0;
        self.ring_dims = (0, 0);
        self.staging_cache = Arc::new(Mutex::new(None));
        self.has_captured_initial = false;
        self.last_hotspot = (0, 0);
        let (device, context, dupl, adapter_luid, width, height, desktop_rect) =
            Self::init_pipeline(self.monitor_index)?;
        self.device = device;
        self.context = context;
        self.dupl = dupl;
        self.adapter_luid = adapter_luid;
        self.width = width;
        self.height = height;
        self.desktop_rect = desktop_rect;
        Ok(())
    }

    pub fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        unsafe {
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource_opt: Option<IDXGIResource> = None;

            match self
                .dupl
                .AcquireNextFrame(timeout_ms, &mut frame_info, &mut resource_opt)
            {
                Ok(()) => {}
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                    return Ok(CaptureTick {
                        frame: None,
                        cursor: None,
                    });
                }
                Err(e)
                    if e.code() == DXGI_ERROR_ACCESS_LOST
                        || e.code() == DXGI_ERROR_DEVICE_REMOVED
                        || e.code() == DXGI_ERROR_DEVICE_RESET =>
                {
                    self.recover_duplication()?;
                    return Ok(CaptureTick {
                        frame: None,
                        cursor: None,
                    });
                }
                Err(e) => return Err(e.into()),
            }

            let captured_at = Instant::now();
            let timestamp_us = captured_at.duration_since(self.epoch).as_micros() as u64;

            // 1. Extract hardware mouse cursor update if LastMouseUpdateTime != 0
            let cursor = if frame_info.LastMouseUpdateTime != 0 {
                let shape = if frame_info.PointerShapeBufferSize > 0 {
                    self.read_pointer_shape(frame_info.PointerShapeBufferSize as usize)
                } else {
                    None
                };
                Some(CursorUpdate {
                    x: frame_info
                        .PointerPosition
                        .Position
                        .x
                        .saturating_add(self.last_hotspot.0),
                    y: frame_info
                        .PointerPosition
                        .Position
                        .y
                        .saturating_add(self.last_hotspot.1),
                    visible: frame_info.PointerPosition.Visible.as_bool(),
                    shape,
                })
            } else {
                None
            };

            // 2. Always capture initial desktop frame immediately upon connection, then only when pixels update
            let is_initial_frame = !self.has_captured_initial;
            let frame = if is_initial_frame
                || frame_info.LastPresentTime != 0
                || frame_info.AccumulatedFrames > 0
            {
                if let Some(res) = resource_opt {
                    let src_tex: ID3D11Texture2D = res.cast()?;
                    let captured =
                        self.capture_desktop_texture(&src_tex, captured_at, timestamp_us)?;
                    self.has_captured_initial = true;
                    Some(captured)
                } else {
                    None
                }
            } else {
                None
            };

            let _ = self.dupl.ReleaseFrame();
            Ok(CaptureTick { frame, cursor })
        }
    }

    unsafe fn ensure_gpu_ring_slot(&mut self, src_desc: &D3D11_TEXTURE2D_DESC) -> Option<ID3D11Texture2D> {
        if self.ring_dims != (src_desc.Width, src_desc.Height) {
            self.gpu_ring = Default::default();
            self.ring_cursor = 0;
            self.ring_dims = (src_desc.Width, src_desc.Height);
        }

        let slot_idx = self.ring_cursor % GPU_RING_SLOTS;
        self.ring_cursor = self.ring_cursor.wrapping_add(1);

        if self.gpu_ring[slot_idx].is_none() {
            let mut desc = *src_desc;
            desc.MipLevels = 1;
            desc.ArraySize = 1;
            desc.Usage = D3D11_USAGE_DEFAULT;
            desc.BindFlags =
                (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32;
            desc.CPUAccessFlags = 0;
            desc.MiscFlags = 0;

            let mut tex: Option<ID3D11Texture2D> = None;
            if self
                .device
                .CreateTexture2D(&desc, None, Some(&mut tex))
                .is_err()
            {
                desc.BindFlags = 0;
                if self
                    .device
                    .CreateTexture2D(&desc, None, Some(&mut tex))
                    .is_err()
                {
                    return None;
                }
            }
            self.gpu_ring[slot_idx] = tex;
        }

        self.gpu_ring[slot_idx].clone()
    }

    unsafe fn capture_desktop_texture(
        &mut self,
        src_tex: &ID3D11Texture2D,
        captured_at: Instant,
        timestamp_us: u64,
    ) -> anyhow::Result<CapturedDesktopFrame> {
        let mut src_desc = D3D11_TEXTURE2D_DESC::default();
        src_tex.GetDesc(&mut src_desc);
        self.width = src_desc.Width;
        self.height = src_desc.Height;

        if let Some(ring_tex) = self.ensure_gpu_ring_slot(&src_desc) {
            {
                let _lock = D3d11LockGuard::acquire(&self.device);
                let dst_res: ID3D11Resource = ring_tex.cast()?;
                let src_res: ID3D11Resource = src_tex.cast()?;
                self.context.CopyResource(&dst_res, &src_res);
                self.context.Flush();
            }
            let gpu_handle = GpuDesktopTexture {
                device: self.device.clone(),
                context: self.context.clone(),
                texture: ring_tex,
                adapter_luid: self.adapter_luid,
                staging_cache: self.staging_cache.clone(),
            };
            return Ok(CapturedDesktopFrame {
                width: src_desc.Width,
                height: src_desc.Height,
                stride: (src_desc.Width as usize) * 4,
                bgra_bytes: Bytes::new(),
                gpu_texture: Some(gpu_handle),
                captured_at,
                timestamp_us,
            });
        }

        // Fallback if VRAM ring surface creation was refused by a software adapter.
        let _lock = D3d11LockGuard::acquire(&self.device);
        let mut cache = self
            .staging_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bgra_bytes = read_texture_to_cpu(
            &self.device,
            &self.context,
            src_tex,
            &mut cache,
            src_desc.Width,
            src_desc.Height,
        )?;
        Ok(CapturedDesktopFrame {
            width: src_desc.Width,
            height: src_desc.Height,
            stride: (src_desc.Width as usize) * 4,
            bgra_bytes,
            gpu_texture: None,
            captured_at,
            timestamp_us,
        })
    }

    unsafe fn read_pointer_shape(&mut self, required_bytes: usize) -> Option<CursorShapeData> {
        self.pointer_buf.resize(required_bytes, 0);
        let mut actual_size = 0u32;
        let mut shape_info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();

        if self
            .dupl
            .GetFramePointerShape(
                required_bytes as u32,
                self.pointer_buf.as_mut_ptr() as *mut std::ffi::c_void,
                &mut actual_size,
                &mut shape_info,
            )
            .is_err()
        {
            return None;
        }
        self.last_hotspot = (shape_info.HotSpot.x as i32, shape_info.HotSpot.y as i32);

        let w = shape_info.Width as usize;
        let pos_h = shape_info.Height as usize;
        let pitch = shape_info.Pitch as usize;
        if w == 0 || pos_h == 0 {
            return None;
        }

        let (real_h, rgba) = match shape_info.Type as i32 {
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 => {
                let mut out = vec![0u8; w * pos_h * 4];
                for y in 0..pos_h {
                    for x in 0..w {
                        let s = y * pitch + x * 4;
                        let d = (y * w + x) * 4;
                        if s + 3 < self.pointer_buf.len() {
                            out[d] = self.pointer_buf[s + 2];
                            out[d + 1] = self.pointer_buf[s + 1];
                            out[d + 2] = self.pointer_buf[s];
                            out[d + 3] = self.pointer_buf[s + 3];
                        }
                    }
                }
                (pos_h, out)
            }
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 => {
                // Alpha byte is a mask: 0 = draw the colour, 0xFF = XOR the colour with the screen
                // (XOR with black leaves the screen unchanged, i.e. transparent).
                let mut out = vec![0u8; w * pos_h * 4];
                let mut invert = vec![false; w * pos_h];
                for y in 0..pos_h {
                    for x in 0..w {
                        let s = y * pitch + x * 4;
                        let d = (y * w + x) * 4;
                        if s + 3 >= self.pointer_buf.len() {
                            continue;
                        }
                        let (b, g, r) = (
                            self.pointer_buf[s],
                            self.pointer_buf[s + 1],
                            self.pointer_buf[s + 2],
                        );
                        if self.pointer_buf[s + 3] == 0 {
                            out[d..d + 4].copy_from_slice(&[r, g, b, 255]);
                        } else if (r, g, b) != (0, 0, 0) {
                            invert[y * w + x] = true;
                        }
                    }
                }
                draw_inverting_pixels(&mut out, &invert, w, pos_h);
                (pos_h, out)
            }
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0 => {
                let half_h = pos_h / 2;
                if half_h == 0 {
                    return None;
                }
                let mut out = vec![0u8; w * half_h * 4];
                let mut invert = vec![false; w * half_h];
                let xor_offset = half_h * pitch;
                for y in 0..half_h {
                    for x in 0..w {
                        let byte_idx = x / 8;
                        let bit_mask = 0x80u8 >> (x % 8);
                        let and_bit =
                            (self.pointer_buf.get(y * pitch + byte_idx).copied().unwrap_or(0xFF)
                                & bit_mask)
                                != 0;
                        let xor_bit = (self
                            .pointer_buf
                            .get(xor_offset + y * pitch + byte_idx)
                            .copied()
                            .unwrap_or(0)
                            & bit_mask)
                            != 0;
                        let d = (y * w + x) * 4;
                        match (and_bit, xor_bit) {
                            (false, false) => {
                                out[d..d + 4].copy_from_slice(&[0, 0, 0, 255]);
                            }
                            (false, true) => {
                                out[d..d + 4].copy_from_slice(&[255, 255, 255, 255]);
                            }
                            (true, true) => {
                                invert[y * w + x] = true;
                            }
                            (true, false) => {
                                out[d..d + 4].copy_from_slice(&[0, 0, 0, 0]);
                            }
                        }
                    }
                }
                draw_inverting_pixels(&mut out, &invert, w, half_h);
                (half_h, out)
            }
            _ => return None,
        };

        let shape_hash: [u8; 32] = blake3::hash(&rgba).into();
        Some(CursorShapeData {
            shape_hash,
            hotspot_x: shape_info.HotSpot.x as u16,
            hotspot_y: shape_info.HotSpot.y as u16,
            width: w as u16,
            height: real_h as u16,
            rgba_pixels: rgba,
        })
    }
}

unsafe fn read_texture_to_cpu(
    device: &ID3D11Device,
    context: &ID3D11DeviceContext,
    src_tex: &ID3D11Texture2D,
    staging_slot: &mut Option<ID3D11Texture2D>,
    width: u32,
    height: u32,
) -> anyhow::Result<Bytes> {
    let mut src_desc = D3D11_TEXTURE2D_DESC::default();
    src_tex.GetDesc(&mut src_desc);

    let recreate_staging = match staging_slot {
        Some(existing) => {
            let mut st_desc = D3D11_TEXTURE2D_DESC::default();
            existing.GetDesc(&mut st_desc);
            st_desc.Width != src_desc.Width
                || st_desc.Height != src_desc.Height
                || st_desc.Format != src_desc.Format
        }
        None => true,
    };

    if recreate_staging {
        let mut st_desc = src_desc;
        st_desc.MipLevels = 1;
        st_desc.ArraySize = 1;
        st_desc.Usage = D3D11_USAGE_STAGING;
        st_desc.BindFlags = 0;
        st_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        st_desc.MiscFlags = 0;

        let mut new_staging: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&st_desc, None, Some(&mut new_staging))
            .context("failed to allocate reusable D3D11 staging surface")?;
        *staging_slot = new_staging;
    }

    let staging = staging_slot.as_ref().expect("staging texture initialized");
    let dst_res: ID3D11Resource = staging.cast()?;
    let src_res: ID3D11Resource = src_tex.cast()?;
    context.CopyResource(&dst_res, &src_res);

    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
    context
        .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        .context("ID3D11DeviceContext::Map failed")?;

    let w = width.min(src_desc.Width) as usize;
    let h = height.min(src_desc.Height) as usize;
    let tight_stride = w * 4;
    let row_pitch = mapped.RowPitch as usize;
    let mut tight_buf = BytesMut::with_capacity(tight_stride * h);

    let base_ptr = mapped.pData as *const u8;
    if row_pitch == tight_stride {
        let total_slice = std::slice::from_raw_parts(base_ptr, tight_stride * h);
        tight_buf.extend_from_slice(total_slice);
    } else {
        for row in 0..h {
            let row_slice =
                std::slice::from_raw_parts(base_ptr.add(row * row_pitch), tight_stride);
            tight_buf.extend_from_slice(row_slice);
        }
    }

    context.Unmap(&dst_res, 0);
    Ok(tight_buf.freeze())
}

/// A local hardware cursor cannot invert the screen, so screen-inverting cursor pixels (the text
/// I-beam, for example) are drawn black with a 1 px white outline, which stays visible on both
/// light and dark backgrounds.
fn draw_inverting_pixels(rgba: &mut [u8], invert: &[bool], w: usize, h: usize) {
    for y in 0..h {
        for x in 0..w {
            if !invert[y * w + x] {
                continue;
            }
            let d = (y * w + x) * 4;
            rgba[d..d + 4].copy_from_slice(&[0, 0, 0, 255]);
            for ny in y.saturating_sub(1)..=(y + 1).min(h - 1) {
                for nx in x.saturating_sub(1)..=(x + 1).min(w - 1) {
                    let n = ny * w + nx;
                    if !invert[n] && rgba[n * 4 + 3] == 0 {
                        rgba[n * 4..n * 4 + 4].copy_from_slice(&[255, 255, 255, 255]);
                    }
                }
            }
        }
    }
}
