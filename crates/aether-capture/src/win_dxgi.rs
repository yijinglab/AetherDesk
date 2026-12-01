use crate::{CaptureTick, CapturedDesktopFrame, CursorShapeData, CursorUpdate};
use anyhow::Context;
use bytes::BytesMut;
use std::time::Instant;
use windows::{
    core::Interface,
    Win32::Graphics::{
        Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0},
        Direct3D11::{
            D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Resource, ID3D11Texture2D,
            D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
            D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
        },
        Dxgi::{
            CreateDXGIFactory1, IDXGIAdapter, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput1,
            IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND,
            DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
            DXGI_OUTDUPL_POINTER_SHAPE_INFO, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR,
            DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR,
            DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME,
        },
    },
};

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
    staging_tex: Option<ID3D11Texture2D>,
    width: u32,
    height: u32,
    epoch: Instant,
    pointer_buf: Vec<u8>,
}

impl DxgiCapturer {
    pub fn new(target_monitor_index: u32) -> anyhow::Result<Self> {
        let (device, context, dupl, width, height) = Self::init_pipeline(target_monitor_index)?;
        Ok(Self {
            monitor_index: target_monitor_index,
            device,
            context,
            dupl,
            staging_tex: None,
            width,
            height,
            epoch: Instant::now(),
            pointer_buf: Vec::with_capacity(16 * 1024),
        })
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn init_pipeline(
        target_monitor_index: u32,
    ) -> anyhow::Result<(
        ID3D11Device,
        ID3D11DeviceContext,
        IDXGIOutputDuplication,
        u32,
        u32,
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
            let base_adapter: IDXGIAdapter = adapter1.cast()?;

            // Bind D3D11Device to the exact same physical adapter that drives this output!
            let mut device_opt: Option<ID3D11Device> = None;
            let mut context_opt: Option<ID3D11DeviceContext> = None;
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

            let device = device_opt.context("D3D11Device is None")?;
            let context = context_opt.context("ID3D11DeviceContext is None")?;

            let dupl = output1
                .DuplicateOutput(&device)
                .context("IDXGIOutput1::DuplicateOutput failed")?;
            let dupl_desc = dupl.GetDesc();

            Ok((
                device,
                context,
                dupl,
                dupl_desc.ModeDesc.Width,
                dupl_desc.ModeDesc.Height,
            ))
        }
    }

    fn recover_duplication(&mut self) -> anyhow::Result<()> {
        tracing::info!("DXGI access lost (mode switch / UAC); re-initializing duplication...");
        self.staging_tex = None;
        let (device, context, dupl, width, height) = Self::init_pipeline(self.monitor_index)?;
        self.device = device;
        self.context = context;
        self.dupl = dupl;
        self.width = width;
        self.height = height;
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
                Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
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
                    x: frame_info.PointerPosition.Position.x,
                    y: frame_info.PointerPosition.Position.y,
                    visible: frame_info.PointerPosition.Visible.as_bool(),
                    shape,
                })
            } else {
                None
            };

            // 2. Always capture initial desktop frame immediately upon connection, then only when pixels update
            let is_initial_frame = self.staging_tex.is_none();
            let frame = if is_initial_frame
                || frame_info.LastPresentTime != 0
                || frame_info.AccumulatedFrames > 0
            {
                if let Some(res) = resource_opt {
                    let src_tex: ID3D11Texture2D = res.cast()?;
                    Some(self.copy_desktop_texture(&src_tex, captured_at, timestamp_us)?)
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

    unsafe fn copy_desktop_texture(
        &mut self,
        src_tex: &ID3D11Texture2D,
        captured_at: Instant,
        timestamp_us: u64,
    ) -> anyhow::Result<CapturedDesktopFrame> {
        let mut src_desc = D3D11_TEXTURE2D_DESC::default();
        src_tex.GetDesc(&mut src_desc);
        self.width = src_desc.Width;
        self.height = src_desc.Height;

        let recreate_staging = match &self.staging_tex {
            Some(existing) => {
                let mut st_desc = D3D11_TEXTURE2D_DESC::default();
                existing.GetDesc(&mut st_desc);
                st_desc.Width != src_desc.Width || st_desc.Height != src_desc.Height
            }
            None => true,
        };

        if recreate_staging {
            let mut st_desc = src_desc;
            st_desc.Usage = D3D11_USAGE_STAGING;
            st_desc.BindFlags = 0;
            st_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            st_desc.MiscFlags = 0;

            let mut new_staging: Option<ID3D11Texture2D> = None;
            self.device
                .CreateTexture2D(&st_desc, None, Some(&mut new_staging))
                .context("failed to allocate reusable D3D11 staging surface")?;
            self.staging_tex = new_staging;
        }

        let staging = self.staging_tex.as_ref().expect("staging texture initialized");
        let dst_res: ID3D11Resource = staging.cast()?;
        let src_res: ID3D11Resource = src_tex.cast()?;
        self.context.CopyResource(&dst_res, &src_res);

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        self.context
            .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
            .context("ID3D11DeviceContext::Map failed")?;

        let tight_stride = (src_desc.Width as usize) * 4;
        let row_pitch = mapped.RowPitch as usize;
        let height = src_desc.Height as usize;
        let mut tight_buf = BytesMut::with_capacity(tight_stride * height);

        let base_ptr = mapped.pData as *const u8;
        if row_pitch == tight_stride {
            let total_slice = std::slice::from_raw_parts(base_ptr, tight_stride * height);
            tight_buf.extend_from_slice(total_slice);
        } else {
            for row in 0..height {
                let row_slice =
                    std::slice::from_raw_parts(base_ptr.add(row * row_pitch), tight_stride);
                tight_buf.extend_from_slice(row_slice);
            }
        }

        self.context.Unmap(&dst_res, 0);

        Ok(CapturedDesktopFrame {
            width: src_desc.Width,
            height: src_desc.Height,
            stride: tight_stride,
            bgra_bytes: tight_buf.freeze(),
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