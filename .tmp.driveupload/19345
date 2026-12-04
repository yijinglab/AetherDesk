//! High-level Rust controller for [VirtualDrivers/Virtual-Display-Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) (`MttVDD`).

pub mod display;
pub mod pipe;
pub mod xml;

pub use display::VddDisplayInfo;
pub use pipe::{PipeCommand, VDD_PIPE_NAME};

use std::{
    fmt,
    path::PathBuf,
    time::{Duration, Instant},
};
use thiserror::Error;

/// Validated virtual display mode (`width x height @ refresh_hz`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VddResolution {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
}

impl VddResolution {
    pub const MIN_WIDTH: u32 = 640;
    pub const MAX_WIDTH: u32 = 7680;
    pub const MIN_HEIGHT: u32 = 480;
    pub const MAX_HEIGHT: u32 = 4320;
    pub const MIN_HZ: u32 = 24;
    pub const MAX_HZ: u32 = 240;

    pub fn new(width: u32, height: u32, refresh_hz: u32) -> Result<Self, VddError> {
        if !(Self::MIN_WIDTH..=Self::MAX_WIDTH).contains(&width)
            || !(Self::MIN_HEIGHT..=Self::MAX_HEIGHT).contains(&height)
        {
            return Err(VddError::InvalidResolution(format!(
                "{width}x{height} out of supported range ({}x{}..={}x{})",
                Self::MIN_WIDTH,
                Self::MIN_HEIGHT,
                Self::MAX_WIDTH,
                Self::MAX_HEIGHT
            )));
        }
        let hz = if refresh_hz == 0 {
            60
        } else {
            refresh_hz.clamp(Self::MIN_HZ, Self::MAX_HZ)
        };
        Ok(Self {
            width: width & !1,
            height: height & !1,
            refresh_hz: hz,
        })
    }

    pub fn clamped(width: u32, height: u32, refresh_hz: u32) -> Self {
        let w = width.clamp(Self::MIN_WIDTH, Self::MAX_WIDTH) & !1;
        let h = height.clamp(Self::MIN_HEIGHT, Self::MAX_HEIGHT) & !1;
        let hz = if refresh_hz == 0 {
            60
        } else {
            refresh_hz.clamp(Self::MIN_HZ, Self::MAX_HZ)
        };
        Self {
            width: w,
            height: h,
            refresh_hz: hz,
        }
    }
}

impl fmt::Display for VddResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{}@{}Hz", self.width, self.height, self.refresh_hz)
    }
}

#[derive(Debug, Error)]
pub enum VddError {
    #[error("Virtual-Display-Driver is only supported on Windows")]
    UnsupportedPlatform,
    #[error("Virtual-Display-Driver named pipe is unavailable ({0}); install driver from https://github.com/VirtualDrivers/Virtual-Display-Driver/releases")]
    PipeUnavailable(String),
    #[error("Virtual-Display-Driver pipe I/O error: {0}")]
    PipeIo(String),
    #[error("Invalid virtual display resolution: {0}")]
    InvalidResolution(String),
    #[error("vdd_settings.xml format error: {0}")]
    XmlFormat(String),
    #[error("I/O error accessing vdd_settings.xml: {0}")]
    Io(#[from] std::io::Error),
    #[error("Timed out waiting for virtual display to become ready: {0}")]
    Timeout(String),
    #[error("No active Virtual-Display-Driver monitor found")]
    NoVirtualDisplay,
    #[error("Failed to apply display mode: {0}")]
    DisplayModeFailed(String),
}

#[derive(Debug, Clone)]
pub struct VddStatus {
    pub pipe_online: bool,
    pub settings_path: PathBuf,
    pub settings_exists: bool,
    pub configured_count: Option<u32>,
    pub active_displays: Vec<VddDisplayInfo>,
}

pub struct VirtualDisplaySessionGuard {
    controller: VddController,
    pub device_name: String,
    created_by_session: bool,
    previous_mode: Option<VddResolution>,
}

impl VirtualDisplaySessionGuard {
    pub fn created_by_session(&self) -> bool {
        self.created_by_session
    }
}

impl Drop for VirtualDisplaySessionGuard {
    fn drop(&mut self) {
        if self.created_by_session {
            tracing::info!(
                "tearing down session-created virtual display {}",
                self.device_name
            );
            if let Err(err) = self.controller.set_display_count(0) {
                tracing::warn!("failed to tear down virtual display on session end: {err}");
            }
        } else if let Some(prev) = self.previous_mode {
            tracing::info!(
                "restoring virtual display {} to {prev}",
                self.device_name
            );
            let _ = display::apply_display_mode(&self.device_name, prev);
        }
    }
}

#[derive(Debug, Clone)]
pub struct VddController {
    settings_path: PathBuf,
}

impl Default for VddController {
    fn default() -> Self {
        Self::new()
    }
}

impl VddController {
    pub fn new() -> Self {
        Self {
            settings_path: xml::settings_path(),
        }
    }

    pub fn with_settings_path(settings_path: PathBuf) -> Self {
        Self { settings_path }
    }

    pub fn probe(&self) -> VddStatus {
        let pipe_online = pipe::send_command(&PipeCommand::Ping, true)
            .map(|reply| reply.contains("PONG"))
            .unwrap_or(false);
        let settings_exists = self.settings_path.exists();
        let configured_count = std::fs::read_to_string(&self.settings_path)
            .ok()
            .and_then(|s| xml::parse_monitor_count(&s));
        let active_displays = display::list_vdd_displays();

        VddStatus {
            pipe_online,
            settings_path: self.settings_path.clone(),
            settings_exists,
            configured_count,
            active_displays,
        }
    }

    pub fn ping(&self) -> Result<bool, VddError> {
        let reply = pipe::send_command(&PipeCommand::Ping, true)?;
        Ok(reply.contains("PONG"))
    }

    pub fn set_display_count(&self, count: u32) -> Result<(), VddError> {
        let _ = pipe::send_command(&PipeCommand::SetDisplayCount(count), false)?;
        Ok(())
    }

    pub fn set_gpu(&self, friendly_name: &str) -> Result<(), VddError> {
        let _ = pipe::send_command(&PipeCommand::SetGpu(friendly_name.to_string()), false)?;
        Ok(())
    }

    pub fn reload_driver(&self) -> Result<(), VddError> {
        let _ = pipe::send_command(&PipeCommand::ReloadDriver, false)?;
        Ok(())
    }

    pub fn ensure_headless_display(
        &self,
        initial_mode: VddResolution,
    ) -> Result<VirtualDisplaySessionGuard, VddError> {
        if let Some(existing) = display::list_vdd_displays().into_iter().next() {
            let prev =
                VddResolution::new(existing.width, existing.height, existing.refresh_hz).ok();
            let device_name = existing.device_name.clone();
            if existing.width != initial_mode.width || existing.height != initial_mode.height {
                let _ = self.set_resolution_for_device(&device_name, initial_mode);
            }
            return Ok(VirtualDisplaySessionGuard {
                controller: self.clone(),
                device_name,
                created_by_session: false,
                previous_mode: prev,
            });
        }

        let _ = self.ping()?;
        let _ = xml::ensure_resolution_in_file(&self.settings_path, initial_mode)?;
        self.set_display_count(1)?;

        let vdd = self.wait_for_vdd_display(Duration::from_secs(5))?;
        if vdd.width != initial_mode.width || vdd.height != initial_mode.height {
            let _ = self.set_resolution_for_device(&vdd.device_name, initial_mode);
        }

        Ok(VirtualDisplaySessionGuard {
            controller: self.clone(),
            device_name: vdd.device_name,
            created_by_session: true,
            previous_mode: None,
        })
    }

    pub fn set_resolution(&self, mode: VddResolution) -> Result<VddDisplayInfo, VddError> {
        let vdd = display::list_vdd_displays()
            .into_iter()
            .next()
            .ok_or(VddError::NoVirtualDisplay)?;
        self.set_resolution_for_device(&vdd.device_name, mode)?;
        let updated = display::list_vdd_displays()
            .into_iter()
            .find(|d| d.device_name == vdd.device_name)
            .unwrap_or(VddDisplayInfo {
                width: mode.width,
                height: mode.height,
                refresh_hz: mode.refresh_hz,
                ..vdd
            });
        Ok(updated)
    }

    pub fn set_resolution_for_device(
        &self,
        device_name: &str,
        mode: VddResolution,
    ) -> Result<(), VddError> {
        if display::supports_mode(device_name, mode) {
            return display::apply_display_mode(device_name, mode);
        }

        tracing::info!(
            "injecting custom resolution {mode} into {} and reloading VDD",
            self.settings_path.display()
        );
        let _ = xml::ensure_resolution_in_file(&self.settings_path, mode)?;
        self.reload_driver()?;

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut target_device = device_name.to_string();
        while Instant::now() < deadline {
            if let Some(d) = display::list_vdd_displays().into_iter().next() {
                target_device = d.device_name;
                if display::supports_mode(&target_device, mode) {
                    return display::apply_display_mode(&target_device, mode);
                }
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        display::apply_display_mode(&target_device, mode)
    }

    fn wait_for_vdd_display(&self, timeout: Duration) -> Result<VddDisplayInfo, VddError> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(d) = display::list_vdd_displays().into_iter().next() {
                return Ok(d);
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        Err(VddError::Timeout(
            "Virtual-Display-Driver monitor did not appear in Windows GDI".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_validation_and_clamping() {
        let r = VddResolution::new(2561, 1441, 60).unwrap();
        assert_eq!((r.width, r.height, r.refresh_hz), (2560, 1440, 60));

        assert!(VddResolution::new(320, 240, 60).is_err());

        let c = VddResolution::clamped(100, 9999, 0);
        assert_eq!((c.width, c.height, c.refresh_hz), (640, 4320, 60));
    }
}
