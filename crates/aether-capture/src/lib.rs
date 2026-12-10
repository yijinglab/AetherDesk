use bytes::Bytes;
use std::time::Instant;

pub mod cursor_icon;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
mod cursor_vis;

#[cfg(target_os = "windows")]
mod win_dxgi;

#[cfg(target_os = "windows")]
pub use win_dxgi::GpuDesktopTexture;

#[derive(Debug, Clone)]
pub struct CursorShapeData {
    pub shape_hash: [u8; 32],
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub width: u16,
    pub height: u16,
    pub rgba_pixels: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct CursorUpdate {
    pub x: i32,
    pub y: i32,
    pub visible: bool,
    pub shape: Option<CursorShapeData>,
}

#[derive(Debug, Clone)]
pub struct CapturedDesktopFrame {
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub bgra_bytes: Bytes,
    #[cfg(target_os = "windows")]
    pub gpu_texture: Option<GpuDesktopTexture>,
    pub captured_at: Instant,
    pub timestamp_us: u64,
}

impl CapturedDesktopFrame {
    /// Returns tightly packed CPU BGRA bytes (`width * height * 4`), performing a lazy D3D11
    /// staging readback only when a CPU encoder (`YUV 4:4:4` tiles or `OpenH264`) needs them.
    pub fn ensure_bgra_bytes(&mut self) -> anyhow::Result<&Bytes> {
        #[cfg(target_os = "windows")]
        if self.bgra_bytes.is_empty() {
            if let Some(gpu) = &self.gpu_texture {
                self.bgra_bytes = gpu.read_bgra_bytes(self.width, self.height)?;
                self.stride = (self.width as usize) * 4;
            }
        }
        Ok(&self.bgra_bytes)
    }
}

#[derive(Debug, Clone)]
pub struct CaptureTick {
    pub frame: Option<CapturedDesktopFrame>,
    pub cursor: Option<CursorUpdate>,
}

pub struct DesktopCapturer {
    #[cfg(target_os = "windows")]
    inner: win_dxgi::DxgiCapturer,
    #[cfg(not(target_os = "windows"))]
    synthetic_dims: (u32, u32),
}

impl DesktopCapturer {
    pub fn open_monitor(monitor_index: u32) -> anyhow::Result<Self> {
        #[cfg(target_os = "windows")]
        {
            let inner = win_dxgi::DxgiCapturer::new(monitor_index)?;
            Ok(Self { inner })
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = monitor_index;
            Ok(Self {
                synthetic_dims: (1920, 1080),
            })
        }
    }

    pub fn dimensions(&self) -> (u32, u32) {
        #[cfg(target_os = "windows")]
        {
            self.inner.dimensions()
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.synthetic_dims
        }
    }

    /// Opens the output with GDI name `device_name` (e.g. `\\.\DISPLAY35`) and keeps the capture
    /// pinned to that output even when other apps hot-plug displays and shift DXGI indices.
    pub fn open_device(device_name: &str) -> anyhow::Result<Self> {
        #[cfg(target_os = "windows")]
        {
            let inner = win_dxgi::DxgiCapturer::open_device(device_name)?;
            Ok(Self { inner })
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = device_name;
            Self::open_monitor(0)
        }
    }

    /// GDI name of the output currently being captured, if known.
    pub fn device_name(&self) -> Option<&str> {
        #[cfg(target_os = "windows")]
        {
            self.inner.device_name()
        }
        #[cfg(not(target_os = "windows"))]
        {
            None
        }
    }

    pub fn monitor_index(&self) -> u32 {
        #[cfg(target_os = "windows")]
        {
            self.inner.monitor_index()
        }
        #[cfg(not(target_os = "windows"))]
        {
            0
        }
    }

    pub fn desktop_rect(&self) -> (i32, i32, i32, i32) {
        #[cfg(target_os = "windows")]
        {
            self.inner.desktop_rect()
        }
        #[cfg(not(target_os = "windows"))]
        {
            (0, 0, self.synthetic_dims.0 as i32, self.synthetic_dims.1 as i32)
        }
    }

    pub fn reacquire_generation(&self) -> u64 {
        #[cfg(target_os = "windows")]
        {
            self.inner.reacquire_generation()
        }
        #[cfg(not(target_os = "windows"))]
        {
            0
        }
    }

    pub fn desktop_switch_generation(&self) -> u64 {
        #[cfg(target_os = "windows")]
        {
            self.inner.desktop_switch_generation()
        }
        #[cfg(not(target_os = "windows"))]
        {
            0
        }
    }

    /// Returns the actual number of DXGI display outputs (`0` on a headless host with no monitor).
    pub fn physical_monitor_count() -> u8 {
        #[cfg(target_os = "windows")]
        {
            win_dxgi::enumerate_physical_monitor_count()
        }
        #[cfg(not(target_os = "windows"))]
        {
            1
        }
    }

    pub fn monitor_count() -> u8 {
        #[cfg(target_os = "windows")]
        {
            win_dxgi::enumerate_monitor_count().max(1)
        }
        #[cfg(not(target_os = "windows"))]
        {
            1
        }
    }

    /// Finds the flat DXGI monitor index matching a Win32 GDI device name such as `\\.\DISPLAY2`.
    pub fn find_monitor_index_by_device_name(device_name: &str) -> Option<u32> {
        #[cfg(target_os = "windows")]
        {
            win_dxgi::find_monitor_index_by_device_name(device_name)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = device_name;
            None
        }
    }

    /// Queries primary display pixel resolution without creating an `IDXGIOutputDuplication` handle,
    /// avoiding single-process DXGI duplication conflicts with active screen-sharing sessions.
    pub fn primary_screen_dimensions() -> (u32, u32) {
        #[cfg(target_os = "windows")]
        unsafe {
            use windows::Win32::UI::WindowsAndMessaging::{
                GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
            };
            let w = GetSystemMetrics(SM_CXSCREEN);
            let h = GetSystemMetrics(SM_CYSCREEN);
            if w >= 320 && h >= 200 {
                return (w as u32, h as u32);
            }
            win_dxgi::primary_output_dimensions().unwrap_or((1920, 1080))
        }
        #[cfg(not(target_os = "windows"))]
        {
            (1920, 1080)
        }
    }

    pub fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        #[cfg(target_os = "windows")]
        {
            self.inner.poll_next(timeout_ms)
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(timeout_ms.min(16))));
            Ok(CaptureTick {
                frame: None,
                cursor: None,
            })
        }
    }

    pub fn switch_monitor(&mut self, monitor_index: u32) -> anyhow::Result<()> {
        #[cfg(target_os = "windows")]
        {
            self.inner.switch_monitor_in_place(monitor_index)?;
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = monitor_index;
        }
        Ok(())
    }

    /// Switches DXGI capture directly to `device_name` (`\.\DISPLAYn`) and pins future
    /// re-acquires by name so third-party virtual display hot-plugs never shift our target screen.
    pub fn switch_device(&mut self, device_name: &str) -> anyhow::Result<()> {
        #[cfg(target_os = "windows")]
        {
            self.inner.switch_device_in_place(device_name)?;
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = device_name;
        }
        Ok(())
    }

    /// Forces the capturer to re-query and emit the live OS cursor shape on the next poll tick
    /// (used for closed-loop recovery if the Viewer ever misses a `CursorShapeSelect` hash or after
    /// monitor / virtual-display transitions).
    pub fn request_cursor_shape_refresh(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.inner.request_cursor_shape_refresh();
        }
    }

    /// Notifies the cursor visibility tracker that the Host explicitly warped the OS cursor onto
    /// the currently captured output (e.g., after switching to a 4K virtual display), arming DWM
    /// software-cursor detection immediately even before the user moves their mouse.
    pub fn notify_cursor_warped(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.inner.notify_cursor_warped();
        }
    }
}
