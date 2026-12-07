//! High-level Rust controller for [VirtualDrivers/Virtual-Display-Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) (`MttVDD`).

pub mod display;
pub mod dpi;
pub mod gpu;
pub mod host;
pub mod pipe;
pub mod pnp;
pub mod xml;

pub use display::{DisplayEntry, DisplayOwner, ThirdPartyVdd, VddDisplayInfo};
pub use gpu::PhysicalGpuInfo;
pub use host::HostDisplayPlan;
pub use pipe::{PipeCommand, VDD_PIPE_NAME};

use std::{
    fmt,
    path::PathBuf,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};
use thiserror::Error;

/// Serializes create / adopt / teardown across overlapping sessions in one process, so a new
/// session can never adopt a display that the previous session's teardown is about to remove.
static LIFECYCLE: Mutex<()> = Mutex::new(());

fn lifecycle_lock() -> MutexGuard<'static, ()> {
    LIFECYCLE.lock().unwrap_or_else(PoisonError::into_inner)
}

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
    #[error("Windows PnP device control failed (requires Administrator): {0}")]
    PnpControl(String),
    #[error("Failed to query or apply display DPI: {0}")]
    DpiFailed(String),
    #[error("Display {0} is borrowed from another owner and is read-only")]
    ReadOnlyDisplay(String),
}

#[derive(Debug, Clone)]
pub struct VddStatus {
    pub pipe_online: bool,
    pub settings_path: PathBuf,
    pub settings_exists: bool,
    pub configured_count: Option<u32>,
    pub configured_gpu: Option<String>,
    pub detected_physical_gpu: Option<PhysicalGpuInfo>,
    pub active_displays: Vec<VddDisplayInfo>,
}

/// The display a remote session streams. Only an *owned* display (created by AetherDesk, or an
/// MTT display adopted via the ownership marker) may be resized, re-scaled, or torn down; every
/// borrowed display (physical, third-party virtual, foreign MTT) is strictly capture-only.
pub struct SessionDisplay {
    controller: VddController,
    pub plan: HostDisplayPlan,
    /// GDI device name to capture (`None` only if creation failed and nothing is active).
    pub device_name: Option<String>,
    owned: bool,
    keep_resident: bool,
}

impl SessionDisplay {
    pub fn is_owned(&self) -> bool {
        self.owned
    }

    fn owned_device(&self) -> Result<&str, VddError> {
        match (&self.device_name, self.owned) {
            (Some(name), true) => Ok(name.as_str()),
            (name, _) => Err(VddError::ReadOnlyDisplay(name.clone().unwrap_or_default())),
        }
    }

    /// Snaps `requested` to the nearest advertised mode and applies it via
    /// `ChangeDisplaySettingsExW` (no XML edit, no driver reload). Returns the applied mode.
    pub fn set_mode(&self, requested: VddResolution) -> Result<VddResolution, VddError> {
        let dev = self.owned_device()?;
        let mode = display::snap_to_supported_mode(dev, requested).ok_or_else(|| {
            VddError::DisplayModeFailed(format!("{dev} advertises no display modes"))
        })?;
        display::apply_display_mode(dev, mode)?;
        Ok(mode)
    }

    pub fn set_dpi(&self, target_percent: u32) -> Result<u32, VddError> {
        dpi::set_dpi_percent(self.owned_device()?, target_percent)
    }
}

impl Drop for SessionDisplay {
    fn drop(&mut self) {
        if !self.owned || self.keep_resident {
            return;
        }
        let _lock = lifecycle_lock();
        tracing::info!("unplugging AetherDesk-owned virtual display {:?}", self.device_name);
        match self.controller.set_display_count(0) {
            Ok(()) => host::clear_owner_marker(),
            Err(err) => tracing::warn!("failed to unplug owned virtual display: {err}"),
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
        let xml_raw = std::fs::read_to_string(&self.settings_path).ok();
        let configured_count = xml_raw.as_deref().and_then(xml::parse_monitor_count);
        let configured_gpu = xml_raw.as_deref().and_then(xml::parse_gpu_friendly_name);
        let detected_physical_gpu = gpu::best_physical_gpu();
        let active_displays = display::list_vdd_displays();

        VddStatus {
            pipe_online,
            settings_path: self.settings_path.clone(),
            settings_exists,
            configured_count,
            configured_gpu,
            detected_physical_gpu,
            active_displays,
        }
    }

    pub fn ping(&self) -> Result<bool, VddError> {
        let reply = pipe::send_command(&PipeCommand::Ping, true)?;
        Ok(reply.contains("PONG"))
    }

    /// Updates `<monitors><count>` in `vdd_settings.xml` and restarts the PnP device safely
    /// (avoiding upstream `MttVDD` pipe `ReloadDriver(hPipe)` UMDF Code 43 crashes).
    pub fn set_display_count(&self, count: u32) -> Result<(), VddError> {
        xml::set_monitor_count_in_file(&self.settings_path, count)?;
        pnp::restart_vdd_device()
    }

    /// Updates `<gpu><friendlyname>` in `vdd_settings.xml` and restarts the PnP device safely.
    pub fn set_gpu(&self, friendly_name: &str) -> Result<(), VddError> {
        let _ = xml::set_gpu_in_file(&self.settings_path, friendly_name)?;
        pnp::restart_vdd_device()
    }

    /// Detects the best real physical GPU (excluding virtual adapters like GameViewer) and binds
    /// it in `vdd_settings.xml` (restarting the device if the XML changed).
    pub fn ensure_physical_gpu_bound(&self, restart_if_changed: bool) -> Result<Option<String>, VddError> {
        let Some(best) = gpu::best_physical_gpu() else {
            return Ok(None);
        };
        let cur = std::fs::read_to_string(&self.settings_path)
            .ok()
            .and_then(|s| xml::parse_gpu_friendly_name(&s));
        let needs_update = match cur.as_deref() {
            None => true,
            Some(s) => {
                let lower = s.to_ascii_lowercase();
                lower.is_empty()
                    || lower == "default"
                    || lower.contains("virtual")
                    || lower.contains("gameviewer")
            }
        };
        if needs_update {
            let changed = xml::set_gpu_in_file(&self.settings_path, &best.friendly_name)?;
            if changed && restart_if_changed {
                pnp::restart_vdd_device()?;
            }
        }
        Ok(Some(best.friendly_name))
    }

    /// Safely restarts the `Virtual Display Driver` PnP device to reload `vdd_settings.xml`.
    pub fn reload_driver(&self) -> Result<(), VddError> {
        pnp::restart_vdd_device()
    }

    /// Sets the DPI scale percentage (`100..=400`, snapped to valid Windows steps) on the first
    /// active Virtual-Display-Driver monitor without logging off.
    pub fn set_dpi(&self, target_percent: u32) -> Result<(String, u32), VddError> {
        let vdd = display::list_vdd_displays()
            .into_iter()
            .next()
            .ok_or(VddError::NoVirtualDisplay)?;
        let applied = dpi::set_dpi_percent(&vdd.device_name, target_percent)?;
        Ok((vdd.device_name, applied))
    }

    /// Picks and prepares the display for one remote session (see [`host::plan_host_display`]):
    /// borrow any active screen read-only; create an owned MTT display only when none is active.
    pub fn acquire_session_display(
        &self,
        force_mtt: bool,
        initial_mode: VddResolution,
    ) -> Result<SessionDisplay, VddError> {
        let _lock = lifecycle_lock();
        let plan = host::plan_host_display(&display::list_displays(), force_mtt);
        let keep_resident = host::keep_resident_from_env();
        let mut session = SessionDisplay {
            controller: self.clone(),
            plan: plan.clone(),
            device_name: None,
            owned: false,
            keep_resident,
        };

        if let HostDisplayPlan::Borrow { device_name, owner } = plan {
            // An active MTT display is ours only if our marker survived (crash residue or
            // AETHER_VDD_KEEP_RESIDENT); otherwise another app owns it and we never touch it.
            session.owned = owner == DisplayOwner::Mtt && host::owner_marker_present();
            session.device_name = Some(device_name);
            return Ok(session);
        }

        let created = (|| -> Result<String, VddError> {
            let _ = self.ensure_physical_gpu_bound(false);
            xml::ensure_resolution_pool_in_file(&self.settings_path, initial_mode)?;
            // Marker first: if we crash mid-creation, the next host start still cleans up.
            host::write_owner_marker()?;
            self.set_display_count(1)?;
            Ok(self.wait_for_vdd_display(Duration::from_secs(5))?.device_name)
        })();
        match created {
            Ok(name) => {
                session.device_name = Some(name);
                session.owned = true;
            }
            Err(err) => {
                // Roll back inline (not via Drop: we already hold the lifecycle lock).
                if host::owner_marker_present() {
                    let _ = self.set_display_count(0);
                    host::clear_owner_marker();
                }
                return Err(err);
            }
        }
        if let Err(err) = session.set_mode(initial_mode) {
            tracing::warn!("initial virtual display mode {initial_mode} not applied: {err}");
        }
        Ok(session)
    }

    /// Host-start self check: unplugs an MTT display left behind by a crashed AetherDesk session
    /// (ownership marker present, no session running). Returns `true` if something was cleaned.
    pub fn cleanup_stale_owned_display(&self) -> bool {
        if !host::owner_marker_present() || host::keep_resident_from_env() {
            return false;
        }
        let _lock = lifecycle_lock();
        let residue = !display::list_vdd_displays().is_empty();
        if residue {
            tracing::info!("removing virtual display left by a previous AetherDesk session");
            if let Err(err) = self.set_display_count(0) {
                tracing::warn!("stale virtual display cleanup failed: {err}");
                return false;
            }
        }
        host::clear_owner_marker();
        residue
    }

    /// Manual (CLI) resize of the first active MTT display, snapped to an advertised mode.
    pub fn set_resolution(&self, mode: VddResolution) -> Result<VddDisplayInfo, VddError> {
        let vdd = display::list_vdd_displays()
            .into_iter()
            .next()
            .ok_or(VddError::NoVirtualDisplay)?;
        let applied = display::snap_to_supported_mode(&vdd.device_name, mode)
            .ok_or_else(|| VddError::DisplayModeFailed("no advertised modes".into()))?;
        display::apply_display_mode(&vdd.device_name, applied)?;
        Ok(VddDisplayInfo {
            width: applied.width,
            height: applied.height,
            refresh_hz: applied.refresh_hz,
            ..vdd
        })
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
