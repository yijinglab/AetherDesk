//! High-level Rust controller for [VirtualDrivers/Virtual-Display-Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) (`MttVDD`).

pub mod display;
pub mod dpi;
pub mod gpu;
pub mod host;
#[cfg(target_os = "linux")]
pub mod niri;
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
    /// Currently preferred GDI device name (`\.\DISPLAYn`) on initial open or after VDD toggle.
    pub device_name: Option<String>,
    /// Borrowed primary display (`Physical` or third-party virtual such as UU `GameViewer`) kept
    /// completely untouched while an optional AetherDesk-owned second virtual screen is attached.
    primary_borrowed_device: Option<String>,
    /// Exact GDI device name of the AetherDesk-owned `MttVDD` virtual display when active.
    owned_vdd_device: Option<String>,
    owned: bool,
    keep_resident: bool,
}

impl SessionDisplay {
    pub fn is_owned(&self) -> bool {
        self.owned
    }

    /// Returns `true` whenever this session currently owns an active `MttVDD` display (either
    /// headless primary takeover or on-demand second virtual screen).
    pub fn has_owned_vdd(&self) -> bool {
        self.owned && self.owned_vdd_device.is_some()
    }

    /// GDI device name of the AetherDesk-owned `MttVDD` display, if active.
    pub fn owned_vdd_device_name(&self) -> Option<&str> {
        self.owned_vdd_device.as_deref().filter(|_| self.owned)
    }

    /// Borrowed physical or third-party virtual display to return to when the second virtual
    /// screen is turned off.
    pub fn primary_borrowed_device_name(&self) -> Option<&str> {
        self.primary_borrowed_device.as_deref()
    }

    /// Returns `true` iff `query_device` is the exact `MttVDD` display owned by AetherDesk.
    /// Guarantees `set_mode` / `set_dpi` never touch a physical monitor or UU Remote's `DISPLAY35`
    /// even when the second virtual screen is simultaneously active in Extend mode.
    pub fn is_device_owned_vdd(&self, query_device: Option<&str>) -> bool {
        match (self.owned_vdd_device_name(), query_device) {
            (Some(owned_dev), Some(q)) => owned_dev.eq_ignore_ascii_case(q),
            _ => false,
        }
    }

    /// Returns `true` if the owned virtual display can be unplugged without leaving the Host with
    /// zero active monitors.
    pub fn can_disable_vdd(&self) -> bool {
        self.has_owned_vdd()
            && (self.primary_borrowed_device.is_some()
                || host::has_active_non_mtt_display(&display::list_displays()))
    }

    fn owned_device(&self) -> Result<&str, VddError> {
        match (&self.owned_vdd_device, self.owned) {
            (Some(name), true) => Ok(name.as_str()),
            _ => Err(VddError::ReadOnlyDisplay(
                self.device_name.clone().unwrap_or_default(),
            )),
        }
    }

    /// Snaps `requested` to the nearest advertised mode on the AetherDesk-owned virtual display
    /// and applies it via `ChangeDisplaySettingsExW` (no XML edit, no driver reload).
    pub fn set_mode(&self, requested: VddResolution) -> Result<VddResolution, VddError> {
        let dev = self.owned_device()?;
        #[cfg(target_os = "linux")]
        if niri::is_niri_active() {
            niri::apply_output_mode(dev, requested)?;
            return Ok(requested);
        }
        let mode = display::snap_to_supported_mode(dev, requested).ok_or_else(|| {
            VddError::DisplayModeFailed(format!("{dev} advertises no display modes"))
        })?;
        display::apply_display_mode(dev, mode)?;
        Ok(mode)
    }

    pub fn set_dpi(&self, target_percent: u32) -> Result<u32, VddError> {
        dpi::set_dpi_percent(self.owned_device()?, target_percent)
    }

    /// Dynamically attaches (or resizes if already attached) an isolated AetherDesk-owned `MttVDD`
    /// second virtual screen in **Extend** topology alongside an active 1080p physical monitor or
    /// third-party virtual display (e.g. NetEase UU Remote `GameViewer`), without modifying any
    /// existing screen.
    pub fn enable_second_display(
        &mut self,
        initial_mode: VddResolution,
    ) -> Result<VddDisplayInfo, VddError> {
        if self.has_owned_vdd() {
            if xml::ensure_hardware_cursor_in_file(&self.controller.settings_path).unwrap_or(false)
            {
                let _ = pnp::restart_vdd_device();
                std::thread::sleep(Duration::from_millis(220));
            }
            let applied = self.set_mode(initial_mode)?;
            let dev = self
                .owned_vdd_device
                .clone()
                .unwrap_or_default();
            self.device_name = Some(dev.clone());
            return Ok(VddDisplayInfo {
                device_name: dev,
                device_string: "Virtual Display Driver".into(),
                width: applied.width,
                height: applied.height,
                refresh_hz: applied.refresh_hz,
                is_primary: false,
            });
        }

        let _lock = lifecycle_lock();
        let snap = display::list_displays();
        if host::has_foreign_active_mtt(&snap, host::owner_marker_present()) {
            return Err(VddError::ReadOnlyDisplay(
                "MttVDD is currently active under another tool".into(),
            ));
        }

        let vdd = {
            #[cfg(target_os = "linux")]
            if niri::supports_virtual_output() {
                let _ = host::write_owner_marker();
                niri::create_virtual_output(initial_mode)?
            } else {
                self.controller.provision_owned_vdd_locked(
                    initial_mode,
                    host::has_active_non_mtt_display(&snap),
                )?
            }
            #[cfg(not(target_os = "linux"))]
            {
                self.controller.provision_owned_vdd_locked(
                    initial_mode,
                    host::has_active_non_mtt_display(&snap),
                )?
            }
        };
        self.owned = true;
        self.owned_vdd_device = Some(vdd.device_name.clone());
        self.device_name = Some(vdd.device_name.clone());
        Ok(vdd)
    }

    /// Unplugs the on-demand AetherDesk-owned second virtual screen and returns the borrowed
    /// primary display GDI name (`\.\DISPLAY1` / `\.\DISPLAY35`) to switch capture back to.
    pub fn disable_second_display(&mut self) -> Result<Option<String>, VddError> {
        if !self.has_owned_vdd() {
            return Ok(self.primary_borrowed_device.clone());
        }
        if !self.can_disable_vdd() {
            return Err(VddError::DisplayModeFailed(
                "Headless host requires at least one virtual display".into(),
            ));
        }
        let _lock = lifecycle_lock();
        tracing::info!(
            "unplugging on-demand AetherDesk second virtual display {:?}",
            self.owned_vdd_device
        );
        #[cfg(target_os = "linux")]
        if niri::supports_virtual_output() {
            if let Some(ref dev) = self.owned_vdd_device {
                let _ = niri::remove_virtual_output(dev);
            }
            host::clear_owner_marker();
        } else {
            self.controller.set_display_count(0)?;
            host::clear_owner_marker();
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.controller.set_display_count(0)?;
            host::clear_owner_marker();
        }
        self.owned = false;
        self.owned_vdd_device = None;
        let fallback = self.primary_borrowed_device.clone().or_else(|| {
            display::list_displays()
                .into_iter()
                .find(|d| d.attached && d.width > 0 && d.height > 0 && d.owner != DisplayOwner::Mtt)
                .map(|d| d.device_name)
        });
        self.device_name = fallback.clone();
        Ok(fallback)
    }
}

impl Drop for SessionDisplay {
    fn drop(&mut self) {
        if !self.owned || self.keep_resident {
            return;
        }
        let _lock = lifecycle_lock();
        tracing::info!(
            "unplugging AetherDesk-owned virtual display {:?}",
            self.owned_vdd_device.as_ref().or(self.device_name.as_ref())
        );
        #[cfg(target_os = "linux")]
        if niri::supports_virtual_output() {
            if let Some(ref dev) = self.owned_vdd_device {
                let _ = niri::remove_virtual_output(dev);
            }
            host::clear_owner_marker();
            return;
        }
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

    /// Updates `<monitors><count>` in `vdd_settings.xml`, attempts instant Named Pipe hot-plug
    /// via `SETDISPLAYCOUNT` first, and falls back to safe PnP restart (`pnputil`) when offline.
    pub fn set_display_count(&self, count: u32) -> Result<(), VddError> {
        xml::set_monitor_count_in_file(&self.settings_path, count)?;
        if pipe::send_command(&PipeCommand::SetDisplayCount(count), false).is_ok() {
            if count > 0 {
                let _ = display::activate_vdd_in_ccd(true);
                let deadline = Instant::now() + Duration::from_millis(1000);
                let mut tries = 0u32;
                while Instant::now() < deadline {
                    if !display::list_vdd_displays().is_empty() {
                        tracing::info!(
                            "MttVDD virtual display attached via named pipe SETDISPLAYCOUNT {count}"
                        );
                        return Ok(());
                    }
                    tries += 1;
                    if tries == 3 {
                        let _ = display::activate_vdd_in_ccd(true);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            } else {
                let deadline = Instant::now() + Duration::from_millis(800);
                while Instant::now() < deadline {
                    if display::list_vdd_displays().is_empty() {
                        tracing::info!("MttVDD virtual display detached via named pipe SETDISPLAYCOUNT 0");
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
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
        let displays = display::list_displays();
        let mut session = SessionDisplay {
            controller: self.clone(),
            plan: plan.clone(),
            device_name: None,
            primary_borrowed_device: None,
            owned_vdd_device: None,
            owned: false,
            keep_resident,
        };

        if let HostDisplayPlan::Borrow { device_name, owner } = plan {
            // An active MTT display is ours only if our marker survived (crash residue or
            // AETHER_VDD_KEEP_RESIDENT); otherwise another app owns it and we never touch it.
            let adopted_mtt = owner == DisplayOwner::Mtt && host::owner_marker_present();
            session.owned = adopted_mtt;
            if adopted_mtt {
                if xml::ensure_hardware_cursor_in_file(&self.settings_path).unwrap_or(false) {
                    let _ = pnp::restart_vdd_device();
                }
                session.owned_vdd_device = Some(device_name.clone());
            } else {
                session.primary_borrowed_device = Some(device_name.clone());
            }
            session.device_name = Some(device_name);
            return Ok(session);
        }

        let vdd = self.provision_owned_vdd_locked(
            initial_mode,
            host::has_active_non_mtt_display(&displays),
        )?;
        session.device_name = Some(vdd.device_name.clone());
        session.owned_vdd_device = Some(vdd.device_name);
        session.owned = true;
        Ok(session)
    }

    fn provision_owned_vdd_locked(
        &self,
        initial_mode: VddResolution,
        extend_with_existing: bool,
    ) -> Result<VddDisplayInfo, VddError> {
        let created = (|| -> Result<VddDisplayInfo, VddError> {
            let _ = self.ensure_physical_gpu_bound(false);
            xml::ensure_resolution_pool_in_file(&self.settings_path, initial_mode)?;
            let _ = xml::ensure_hardware_cursor_in_file(&self.settings_path);
            // Marker first: if we crash mid-creation, the next host start still cleans up.
            host::write_owner_marker()?;
            self.set_display_count(1)?;
            let mut info = match self.wait_for_vdd_display(
                Duration::from_secs(6),
                extend_with_existing,
            ) {
                Ok(found) => found,
                Err(first_err) => {
                    // Fallback: if `<gpu><friendlyname>` was bound to a sleeping/unreachable dGPU
                    // (e.g. Optimus laptop), reset to `default` and retry once before failing.
                    let cur_gpu = std::fs::read_to_string(&self.settings_path)
                        .ok()
                        .and_then(|s| xml::parse_gpu_friendly_name(&s));
                    if cur_gpu
                        .as_deref()
                        .is_some_and(|g| !g.eq_ignore_ascii_case("default"))
                    {
                        tracing::warn!(
                            "MttVDD did not attach with GPU {:?}; resetting <friendlyname> to default and retrying",
                            cur_gpu
                        );
                        let _ = xml::set_gpu_in_file(&self.settings_path, "default");
                        let _ = self.set_display_count(1);
                        self.wait_for_vdd_display(Duration::from_secs(5), extend_with_existing)?
                    } else {
                        return Err(first_err);
                    }
                }
            };
            if extend_with_existing
                && display::is_display_cloned_with_other(
                    &info.device_name,
                    &display::list_displays(),
                )
            {
                tracing::info!(
                    "switching virtual display {} from Duplicate to Extend topology",
                    info.device_name
                );
                let _ = display::ensure_extend_topology();
                std::thread::sleep(Duration::from_millis(220));
                if let Some(refreshed) = display::list_vdd_displays().into_iter().next() {
                    info = refreshed;
                }
            }
            if let Some(snapped) = display::snap_to_supported_mode(&info.device_name, initial_mode)
            {
                match display::apply_display_mode(&info.device_name, snapped) {
                    Ok(()) => {
                        info.width = snapped.width;
                        info.height = snapped.height;
                        info.refresh_hz = snapped.refresh_hz;
                    }
                    Err(err) => {
                        tracing::warn!(
                            "virtual display mode {snapped} on {} not applied: {err}",
                            info.device_name
                        );
                    }
                }
            }
            Ok(info)
        })();

        match created {
            Ok(info) => Ok(info),
            Err(err) => {
                // Roll back inline (not via Drop: we already hold the lifecycle lock).
                if host::owner_marker_present() {
                    let _ = self.set_display_count(0);
                    host::clear_owner_marker();
                }
                Err(err)
            }
        }
    }

    /// Host-start self check: unplugs an MTT display left behind by a crashed AetherDesk session
    /// (stale ownership marker whose recorded PID is no longer alive). Returns `true` if cleaned.
    pub fn cleanup_stale_owned_display(&self) -> bool {
        if !host::has_stale_owner_marker() || host::keep_resident_from_env() {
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

    fn wait_for_vdd_display(
        &self,
        timeout: Duration,
        extend_with_existing: bool,
    ) -> Result<VddDisplayInfo, VddError> {
        let deadline = Instant::now() + timeout;
        let mut attempt = 0u32;
        while Instant::now() < deadline {
            if let Some(d) = display::list_vdd_displays().into_iter().next() {
                return Ok(d);
            }
            if attempt % 4 == 0 {
                let _ = display::activate_vdd_in_ccd(extend_with_existing);
                if let Some(d) = display::list_vdd_displays().into_iter().next() {
                    return Ok(d);
                }
            }
            attempt += 1;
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
