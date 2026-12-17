use bytes::Bytes;
use std::time::Instant;

pub mod cursor_icon;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
mod cursor_vis;

#[cfg(target_os = "windows")]
mod win_dxgi;
#[cfg(target_os = "macos")]
mod mac_capture;
#[cfg(target_os = "linux")]
mod linux_capture;

#[cfg(target_os = "windows")]
pub use win_dxgi::{
    probe_output_is_actively_presenting, pulse_display_wake,
    rebind_thread_to_input_desktop as rebind_input_desktop, DisplayWakeGuard, GpuDesktopTexture,
};
#[cfg(target_os = "linux")]
pub use linux_capture::{pulse_display_wake, DisplayWakeGuard};
#[cfg(not(target_os = "windows"))]
pub fn rebind_input_desktop() -> Option<String> {
    None
}
#[cfg(not(target_os = "windows"))]
pub fn probe_output_is_actively_presenting(_device_name: &str) -> bool {
    false
}
#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub struct DisplayWakeGuard;

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
impl DisplayWakeGuard {
    pub fn activate() -> Self {
        Self
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn pulse_display_wake() {}

#[cfg(target_os = "macos")]
pub use mac_capture::MacPixelBuffer;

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
    #[cfg(target_os = "macos")]
    pub mac_pixel_buffer: Option<MacPixelBuffer>,
    pub captured_at: Instant,
    pub timestamp_us: u64,
    /// Fraction (`1..=1000` permille) of the desktop surface modified on this frame (`<= 12`
    /// indicates micro-dirty updates like a blinking terminal cursor or single typed character).
    pub dirty_area_permille: u16,
    /// Optional OS-reported pixel dirty rectangles (`[x, y, width, height]`) for per-tile
    /// Build-to-Lossless invalidation. Empty means "unknown / full desktop modified".
    pub dirty_rects: Vec<[u32; 4]>,
}

impl CapturedDesktopFrame {
    /// Returns tightly packed CPU BGRA bytes (`width * height * 4`), performing a lazy GPU
    /// readback only when a CPU encoder (`YUV 4:4:4` tiles or `OpenH264`) needs them.
    pub fn ensure_bgra_bytes(&mut self) -> anyhow::Result<&Bytes> {
        #[cfg(target_os = "windows")]
        if self.bgra_bytes.is_empty() {
            if let Some(gpu) = &self.gpu_texture {
                self.bgra_bytes = gpu.read_bgra_bytes(self.width, self.height)?;
                self.stride = (self.width as usize) * 4;
            }
        }
        #[cfg(target_os = "macos")]
        if self.bgra_bytes.is_empty() {
            if let Some(pb) = &self.mac_pixel_buffer {
                self.bgra_bytes = pb.read_bgra_bytes()?;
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
    #[cfg(target_os = "macos")]
    inner: mac_capture::MacCapturer,
    #[cfg(target_os = "linux")]
    inner: linux_capture::LinuxCapturer,
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    synthetic_dims: (u32, u32),
}

impl DesktopCapturer {
    pub fn open_monitor(monitor_index: u32) -> anyhow::Result<Self> {
        #[cfg(target_os = "windows")]
        {
            let inner = win_dxgi::DxgiCapturer::new(monitor_index)?;
            Ok(Self { inner })
        }
        #[cfg(target_os = "macos")]
        {
            let inner = mac_capture::MacCapturer::open_monitor(monitor_index)?;
            Ok(Self { inner })
        }
        #[cfg(target_os = "linux")]
        {
            let inner = linux_capture::LinuxCapturer::open_monitor(monitor_index)?;
            Ok(Self { inner })
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = monitor_index;
            Ok(Self {
                synthetic_dims: (1920, 1080),
            })
        }
    }

    pub fn dimensions(&self) -> (u32, u32) {
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        {
            self.inner.dimensions()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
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
        #[cfg(target_os = "macos")]
        {
            let inner = mac_capture::MacCapturer::open_device(device_name)?;
            Ok(Self { inner })
        }
        #[cfg(target_os = "linux")]
        {
            let inner = linux_capture::LinuxCapturer::open_device(device_name)?;
            Ok(Self { inner })
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = device_name;
            Self::open_monitor(0)
        }
    }

    /// GDI name of the output currently being captured, if known.
    pub fn device_name(&self) -> Option<&str> {
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        {
            self.inner.device_name()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            None
        }
    }

    pub fn monitor_index(&self) -> u32 {
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        {
            self.inner.monitor_index()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            0
        }
    }

    pub fn desktop_rect(&self) -> (i32, i32, i32, i32) {
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        {
            self.inner.desktop_rect()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            (0, 0, self.synthetic_dims.0 as i32, self.synthetic_dims.1 as i32)
        }
    }

    pub fn reacquire_generation(&self) -> u64 {
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        {
            self.inner.reacquire_generation()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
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

    /// Returns the actual number of active display outputs (`0` on a headless host with no monitor).
    pub fn physical_monitor_count() -> u8 {
        #[cfg(target_os = "windows")]
        {
            win_dxgi::enumerate_physical_monitor_count()
        }
        #[cfg(target_os = "macos")]
        {
            mac_capture::monitor_count()
        }
        #[cfg(target_os = "linux")]
        {
            linux_capture::active_output_count()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            1
        }
    }

    pub fn monitor_count() -> u8 {
        #[cfg(target_os = "windows")]
        {
            win_dxgi::enumerate_monitor_count().max(1)
        }
        #[cfg(target_os = "macos")]
        {
            mac_capture::monitor_count()
        }
        #[cfg(target_os = "linux")]
        {
            linux_capture::monitor_count()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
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
        #[cfg(target_os = "macos")]
        {
            mac_capture::find_monitor_index_by_name(device_name)
        }
        #[cfg(target_os = "linux")]
        {
            linux_capture::find_monitor_index_by_name(device_name)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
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
        #[cfg(target_os = "macos")]
        {
            mac_capture::primary_dimensions()
        }
        #[cfg(target_os = "linux")]
        {
            linux_capture::primary_dimensions()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            (1920, 1080)
        }
    }

    pub fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        {
            self.inner.poll_next(timeout_ms)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(timeout_ms.min(16))));
            Ok(CaptureTick {
                frame: None,
                cursor: None,
            })
        }
    }

    pub fn switch_monitor(&mut self, monitor_index: u32) -> anyhow::Result<()> {
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        {
            self.inner.switch_monitor_in_place(monitor_index)?;
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = monitor_index;
        }
        Ok(())
    }

    /// Switches DXGI capture directly to `device_name` (`\.\DISPLAYn`) and pins future
    /// re-acquires by name so third-party virtual display hot-plugs never shift our target screen.
    pub fn switch_device(&mut self, device_name: &str) -> anyhow::Result<()> {
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        {
            self.inner.switch_device_in_place(device_name)?;
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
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

    /// Hints the capture backend to scale frames in GPU hardware to fit within `(max_w, max_h)`
    /// (zero CPU cost on macOS `ScreenCaptureKit` via `SCStream.updateConfiguration:`).
    pub fn set_capture_max_dimensions(&mut self, max_w: u32, max_h: u32) {
        #[cfg(target_os = "macos")]
        {
            self.inner.set_target_max_dimensions(max_w, max_h);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (max_w, max_h);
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

    /// Returns `true` when the active output appears physically powered off or disconnected
    /// (Windows: 0 active DXGI outputs, or DXGI produced 0 frames after a wake pulse and GDI
    /// BitBlt returned no live non-black pixels). Callers can use this to dynamically attach a
    /// dormant virtual display for the remainder of the session.
    pub fn display_appears_powered_off(&self) -> bool {
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            self.inner.display_appears_powered_off()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            false
        }
    }

    /// Clears the one-shot monitor-off flag after the caller has handled (or logged unavailability
    /// for) virtual display takeover.
    pub fn clear_display_powered_off_flag(&mut self) {
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            self.inner.clear_display_powered_off_flag();
        }
    }

    /// Records that remote user input reached the Host so Windows DXGI can detect a physically
    /// powered-off monitor whose stale GDI bitmap masks 0 live DWM frames.
    pub fn note_remote_input(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.inner.note_remote_input();
        }
    }

    /// Returns `true` on Windows when capture is blocked by a Secure Desktop (`Winlogon` Lock
    /// Screen / UAC) because the Host is not running under `NT AUTHORITY\SYSTEM`.
    pub fn is_secure_desktop_blocked(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            self.inner.is_secure_desktop_blocked()
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }
}
