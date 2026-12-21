//! High-level Rust controller for [VirtualDrivers/Virtual-Display-Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) (`MttVDD`).

pub mod display;
pub mod dpi;
pub mod edid;
pub mod gpu;
pub mod host;
pub mod installer;
#[cfg(target_os = "linux")]
pub mod niri;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod pipe;
pub mod pnp;
pub mod xml;

pub use display::{DisplayEntry, DisplayOwner, ThirdPartyVdd, VddDisplayInfo};
pub use gpu::PhysicalGpuInfo;
pub use host::{HostDisplayPlan, HostDisplayProfile};
pub use pipe::{PipeCommand, VDD_PIPE_NAME};
pub use pnp::VddDeviceState;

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
    /// Screen 1 (`Physical`, third-party virtual such as UU `GameViewer`, or initial primary screen)
    /// preserved completely intact while an optional extended second virtual screen is attached.
    primary_borrowed_device: Option<String>,
    /// GDI device name of a headless primary `MttVDD` display when the Host started with 0 screens.
    owned_vdd_device: Option<String>,
    /// GDI device name of the on-demand extended **second** virtual screen (`+ 虚拟屏`).
    second_vdd_device: Option<String>,
    /// Number of `MttVDD` monitors already active before creating the second virtual screen (`0` on
    /// physical/UU hosts, `1` when Screen 1 itself is an `MttVDD` display) so deleting Screen 2
    /// restores the exact pre-existing Screen 1 count!
    base_mtt_count: u32,
    /// Exact Screen 1 resolution & refresh captured immediately BEFORE creating Screen 2 so any
    /// Windows CCD/PnP drift (e.g. dropping Screen 1 to `1280x720`) is immediately restored.
    saved_primary_mode: Option<VddResolution>,
    saved_primary_was_primary: bool,
    /// Pre-creation topology snapshot (containing ONLY Screen 1, never Screen 2) used on teardown.
    saved_primary_snap: Option<display::PreTopologySnapshot>,
    /// Physical monitor presence captured at the moment a headless/monitor-off `MttVDD` display
    /// took over, so we can unambiguously detect when the user powers a physical monitor back ON.
    physical_baseline: display::PhysicalMonitorSnapshot,
    /// Timestamp when headless/monitor-off `MttVDD` takeover completed; enforces a brief settle
    /// window so WDDM PnP re-enumeration flickers never falsely unload MttVDD back onto a dead port.
    headless_takeover_at: Option<Instant>,
    owned: bool,
    keep_resident: bool,
}

impl SessionDisplay {
    pub fn is_owned(&self) -> bool {
        self.owned || self.second_vdd_device.is_some()
    }

    /// Returns `true` whenever this session owns either a headless primary `MttVDD` display or an
    /// on-demand extended second virtual screen.
    pub fn has_owned_vdd(&self) -> bool {
        (self.owned && self.owned_vdd_device.is_some()) || self.second_vdd_device.is_some()
    }

    /// Returns `true` ONLY when an extended second virtual screen (`+ 虚拟屏`) is currently active
    /// alongside Screen 1.
    pub fn has_second_vdd(&self) -> bool {
        self.second_vdd_device.is_some()
    }

    /// GDI device name of the extended second virtual screen, if active.
    pub fn second_vdd_device_name(&self) -> Option<&str> {
        self.second_vdd_device.as_deref()
    }

    /// GDI device name of the active AetherDesk-owned `MttVDD` display (preferring the extended
    /// second virtual screen when present).
    pub fn owned_vdd_device_name(&self) -> Option<&str> {
        self.second_vdd_device
            .as_deref()
            .or_else(|| self.owned_vdd_device.as_deref().filter(|_| self.owned))
    }

    /// Screen 1 GDI device name to return to when the second virtual screen is deleted.
    pub fn primary_borrowed_device_name(&self) -> Option<&str> {
        self.primary_borrowed_device
            .as_deref()
            .or_else(|| self.owned_vdd_device.as_deref())
    }

    /// Returns `true` iff `query_device` is the on-demand extended second virtual screen.
    pub fn is_device_second_vdd(&self, query_device: Option<&str>) -> bool {
        match (self.second_vdd_device.as_deref(), query_device) {
            (Some(sec), Some(q)) => sec.eq_ignore_ascii_case(q),
            _ => false,
        }
    }

    /// Returns `true` iff `query_device` is an `MttVDD` display owned by AetherDesk (either the
    /// extended second virtual screen or a headless primary `MttVDD` screen).
    /// Guarantees `set_mode` / `set_dpi` never touch a physical monitor or UU Remote's `DISPLAY35`.
    pub fn is_device_owned_vdd(&self, query_device: Option<&str>) -> bool {
        if self.is_device_second_vdd(query_device) {
            return true;
        }
        match (
            self.owned_vdd_device.as_deref().filter(|_| self.owned),
            query_device,
        ) {
            (Some(owned_dev), Some(q)) => owned_dev.eq_ignore_ascii_case(q),
            _ => false,
        }
    }

    /// Returns `true` if the extended second virtual screen is active and can be deleted while
    /// preserving Screen 1.
    pub fn can_disable_vdd(&self) -> bool {
        self.second_vdd_device.is_some()
            || (self.owned
                && self.owned_vdd_device.is_some()
                && (self.primary_borrowed_device.is_some()
                    || host::has_active_non_mtt_display(&display::list_displays())))
    }

    /// Returns `true` ONLY when this session created a single headless primary `MttVDD` display
    /// (`HostDisplayPlan::CreateMtt`) and has NOT added a second extended virtual screen.
    pub fn is_headless_single_vdd(&self) -> bool {
        matches!(self.plan, HostDisplayPlan::CreateMtt)
            && self.owned
            && self.owned_vdd_device.is_some()
            && self.second_vdd_device.is_none()
    }

    /// Returns `true` when this session automatically created a monitor-off `MttVDD` display AND a
    /// real physical monitor that was absent at takeover has now powered ON / reconnected.
    pub fn should_relinquish_headless_vdd_to_physical(&self) -> bool {
        if !self.is_headless_single_vdd() || self.keep_resident {
            return false;
        }
        if !self.headless_takeover_settled() {
            return false;
        }
        let live_displays = display::list_displays();
        let live_ccd = display::list_available_physical_ccd_targets();
        display::has_newly_returned_physical_monitor(&self.physical_baseline, &live_displays, &live_ccd)
    }

    /// Returns `true` once the brief post-takeover PnP settle window (`3s`) has elapsed.
    pub fn headless_takeover_settled(&self) -> bool {
        self.headless_takeover_at
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(3))
    }

    /// Returns physical GDI device names that were ALREADY attached ("fake-online") at the moment
    /// monitor-off virtual display takeover activated (used for out-of-band DXGI scanout wake probes).
    pub fn baseline_attached_physical_devices(&self) -> &[String] {
        &self.physical_baseline.attached_physical_devices
    }

    /// Completes Phase 2 of automatic physical-monitor handback AFTER the caller has switched
    /// `DesktopCapturer` off MttVDD onto `physical_device` (releasing DXGI handles): disables
    /// `MttVDD` cleanly, clears `vdd_owner.txt`, re-verifies the physical monitor is Primary
    /// `(0, 0)`, and converts this session into a read-only physical borrow.
    pub fn finish_relinquish_headless_vdd(&mut self, physical_device: &str) -> Result<(), VddError> {
        if !self.is_headless_single_vdd() {
            return Ok(());
        }
        let _lock = lifecycle_lock();
        tracing::info!(
            "physical monitor {} returned online; unloading monitor-off MttVDD ({:?})",
            physical_device,
            self.owned_vdd_device
        );
        #[cfg(target_os = "linux")]
        if niri::supports_virtual_output() {
            let _ = niri::ensure_physical_output_awake();
            if let Some(ref pri) = self.owned_vdd_device {
                let _ = niri::remove_virtual_output(pri);
            }
            host::clear_owner_marker();
            std::thread::sleep(Duration::from_millis(150));
            let _ = niri::ensure_physical_output_awake();
        } else {
            self.controller.set_display_count_preserving(0, None)?;
            host::clear_owner_marker();
            let _ = display::ensure_physical_display_active_and_primary();
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(ref pri) = self.owned_vdd_device {
                let _ = macos::remove_virtual_display(pri);
            }
            host::clear_owner_marker();
            let _ = macos::ensure_physical_display_primary();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            self.controller.set_display_count_preserving(0, None)?;
            host::clear_owner_marker();
            let _ = display::ensure_physical_display_active_and_primary();
        }

        let _ = host::capture_and_save_host_display_profile();
        self.plan = HostDisplayPlan::Borrow {
            device_name: physical_device.to_string(),
            owner: DisplayOwner::Physical,
        };
        self.device_name = Some(physical_device.to_string());
        self.primary_borrowed_device = Some(physical_device.to_string());
        self.owned_vdd_device = None;
        self.second_vdd_device = None;
        self.base_mtt_count = 0;
        self.saved_primary_snap = None;
        self.saved_primary_mode = None;
        self.physical_baseline = display::capture_physical_monitor_snapshot();
        self.headless_takeover_at = None;
        self.owned = false;
        Ok(())
    }

    fn resolve_modifiable_device<'a>(&'a self, preferred: Option<&'a str>) -> Result<&'a str, VddError> {
        // Hard isolation: whenever the extended second virtual screen exists, ALL virtual-screen
        // mode/DPI commands target ONLY `second_vdd_device` — NEVER Screen 1 (even if Screen 1 is
        // itself an MttVDD display or the caller passed Screen 1's device name).
        if let Some(ref sec) = self.second_vdd_device {
            return Ok(sec.as_str());
        }
        if self.is_headless_single_vdd() {
            if let Some(q) = preferred {
                if self.is_device_owned_vdd(Some(q)) {
                    return Ok(q);
                }
            }
            if let Some(ref name) = self.owned_vdd_device {
                return Ok(name.as_str());
            }
        }
        Err(VddError::ReadOnlyDisplay(
            self.device_name.clone().unwrap_or_default(),
        ))
    }

    fn restore_saved_primary_if_needed(&self, exclude_second: Option<&str>) {
        let Some(orig_mode) = self.saved_primary_mode else {
            return;
        };
        let live = display::list_displays();
        if let Some(pri_dev) = display::find_surviving_primary_device(
            &live,
            self.primary_borrowed_device.as_deref(),
            exclude_second,
        ) {
            let _ = display::restore_display_mode_and_primary(
                &pri_dev,
                orig_mode,
                self.saved_primary_was_primary,
            );
        }
    }

    /// Snaps `requested` to the nearest advertised mode on the target AetherDesk-owned virtual
    /// display (strictly the extended second virtual screen when present) and applies it without
    /// touching Screen 1.
    pub fn set_mode(&self, requested: VddResolution) -> Result<VddResolution, VddError> {
        self.set_mode_on_device(None, requested).map(|(_, m)| m)
    }

    pub fn set_mode_on_device(
        &self,
        target_device: Option<&str>,
        requested: VddResolution,
    ) -> Result<(String, VddResolution), VddError> {
        let dev = self.resolve_modifiable_device(target_device)?.to_string();
        if self.second_vdd_device.is_some()
            && self
                .primary_borrowed_device
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&dev))
        {
            return Err(VddError::ReadOnlyDisplay(dev));
        }
        #[cfg(target_os = "linux")]
        if niri::supports_virtual_output() {
            niri::apply_output_mode(&dev, requested)?;
            return Ok((dev, requested));
        }
        #[cfg(target_os = "macos")]
        {
            macos::apply_mode(&dev, requested)?;
            return Ok((dev, requested));
        }
        let mut last_err: Option<VddError> = None;
        let mut applied_mode: Option<VddResolution> = None;
        for attempt in 0..4 {
            let Some(mode) = display::snap_to_supported_mode(&dev, requested) else {
                last_err = Some(VddError::DisplayModeFailed(format!(
                    "{dev} advertises no display modes"
                )));
                std::thread::sleep(Duration::from_millis(120));
                continue;
            };
            let snap = display::list_displays();
            let extend_x = if self.is_device_second_vdd(Some(&dev))
                && (display::is_display_overlapping_any(&dev, &snap)
                    || display::display_origin(&dev) == Some((0, 0)))
            {
                Some(display::compute_rightmost_extend_x(&dev, &snap))
            } else {
                None
            };
            match display::apply_extended_display_mode(&dev, mode, extend_x) {
                Ok(()) => {
                    std::thread::sleep(Duration::from_millis(80));
                    match display::current_mode(&dev) {
                        Some((cw, ch, chz)) if cw == mode.width && ch == mode.height => {
                            applied_mode = Some(VddResolution::clamped(
                                cw,
                                ch,
                                if chz > 0 { chz } else { mode.refresh_hz },
                            ));
                            break;
                        }
                        None => {
                            applied_mode = Some(mode);
                            break;
                        }
                        Some((cw, ch, chz)) => {
                            tracing::debug!(
                                "retrying mode {mode} on {dev} (attempt {}): live is {cw}x{ch}@{chz}Hz",
                                attempt + 1
                            );
                            applied_mode = Some(VddResolution::clamped(cw, ch, chz));
                        }
                    }
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
            if attempt < 3 {
                std::thread::sleep(Duration::from_millis(120));
            }
        }
        if self.second_vdd_device.is_some() {
            self.restore_saved_primary_if_needed(Some(&dev));
        }
        if let Some(mode) = applied_mode {
            Ok((dev, mode))
        } else {
            Err(last_err.unwrap_or_else(|| {
                VddError::DisplayModeFailed(format!("failed to apply {requested} on {dev}"))
            }))
        }
    }

    pub fn set_dpi(&self, target_percent: u32) -> Result<u32, VddError> {
        self.set_dpi_on_device(None, target_percent)
    }

    pub fn set_dpi_on_device(
        &self,
        target_device: Option<&str>,
        target_percent: u32,
    ) -> Result<u32, VddError> {
        let dev = self.resolve_modifiable_device(target_device)?;
        dpi::set_dpi_percent(dev, target_percent)
    }

    /// Creates a brand-new AetherDesk-owned **second** virtual screen (`second_vdd_device`) in
    /// **Extend** topology while strictly preserving Screen 1 (whether Screen 1 is a physical
    /// monitor, a third-party virtual display like UU `GameViewer`, or an existing `MttVDD` Screen 1).
    /// If the second virtual screen already exists, resizes ONLY the second virtual screen.
    pub fn enable_second_display(
        &mut self,
        initial_mode: VddResolution,
    ) -> Result<VddDisplayInfo, VddError> {
        if let Some(existing_sec) = self.second_vdd_device.clone() {
            let (_, applied) = self.set_mode_on_device(Some(&existing_sec), initial_mode)?;
            self.device_name = Some(existing_sec.clone());
            return Ok(VddDisplayInfo {
                device_name: existing_sec,
                device_string: "Virtual Display Driver".into(),
                width: applied.width,
                height: applied.height,
                refresh_hz: applied.refresh_hz,
                is_primary: false,
            });
        }

        let _lock = lifecycle_lock();
        let pre_snap = display::capture_topology_snapshot();
        let current_dev = self
            .device_name
            .as_deref()
            .or(self.primary_borrowed_device.as_deref());

        // Conflict-avoidance rule: if ANY virtual display (another remote app's virtual display
        // such as UU GameViewer / MuMu / ToDesk / Oray / Parsec / DeskIn, or an already-active
        // MttVDD) is ALREADY attached, reuse it directly instead of creating a conflicting second
        // virtual display!
        if let Some(existing) =
            display::find_existing_virtual_display(&pre_snap.active_displays, current_dev)
        {
            tracing::info!(
                "reusing existing active virtual display {} ({}, owner={:?}) instead of creating a conflicting virtual screen",
                existing.device_name,
                existing.device_string,
                existing.owner
            );
            if self.primary_borrowed_device.is_none() {
                if let Some(cur) = current_dev {
                    if !cur.eq_ignore_ascii_case(&existing.device_name) {
                        self.primary_borrowed_device = Some(cur.to_string());
                    }
                }
            }
            self.device_name = Some(existing.device_name.clone());
            return Ok(existing.to_vdd_info());
        }

        // Also check whether another remote software's virtual display already exposes a ready
        // CCD target (`targetAvailable == true`) before waking `MttVDD`.
        if let Some(reused) = display::activate_existing_third_party_virtual_in_ccd(true) {
            tracing::info!(
                "activated existing third-party virtual display {} ({}) instead of creating MttVDD",
                reused.device_name,
                reused.device_string
            );
            self.device_name = Some(reused.device_name.clone());
            return Ok(reused);
        }

        let pre_mtt_names: Vec<String> = pre_snap
            .active_displays
            .iter()
            .filter(|d| d.owner == DisplayOwner::Mtt)
            .map(|d| d.device_name.clone())
            .collect();
        let base_mtt_count = pre_mtt_names.len() as u32;
        let target_mtt_count = base_mtt_count.saturating_add(1).max(1);

        // Always snapshot Screen 1's exact GDI device name, resolution, refresh rate, and Primary
        // flag BEFORE hot-plugging Screen 2 so neither create nor delete can ever leave Screen 1
        // resized to 1280x720 or stripped of Primary (0, 0).
        let primary_entry = self
            .primary_borrowed_device
            .as_deref()
            .or(self.owned_vdd_device.as_deref())
            .or(self.device_name.as_deref())
            .and_then(|wanted| {
                pre_snap
                    .active_displays
                    .iter()
                    .find(|d| d.device_name.eq_ignore_ascii_case(wanted))
            })
            .or_else(|| pre_snap.active_displays.iter().find(|d| d.is_primary))
            .or_else(|| pre_snap.active_displays.first());
        let saved_primary_mode = primary_entry
            .filter(|d| d.width >= 640 && d.height >= 480)
            .map(|d| VddResolution::clamped(d.width, d.height, d.refresh_hz));
        let saved_primary_was_primary = primary_entry.map(|d| d.is_primary).unwrap_or(true);
        if let Some(pri) = primary_entry {
            self.primary_borrowed_device = Some(pri.device_name.clone());
        }
        let primary_dev_snapshot = self.primary_borrowed_device.clone();

        let (vdd, surviving_primary) = {
            #[cfg(target_os = "linux")]
            if niri::supports_virtual_output() {
                if base_mtt_count == 0 {
                    let _ = host::write_owner_marker();
                }
                (
                    niri::create_virtual_output_excluding(initial_mode, &pre_mtt_names)?,
                    primary_dev_snapshot.clone(),
                )
            } else {
                self.controller.provision_extended_second_vdd_locked(
                    initial_mode,
                    &pre_snap,
                    &pre_mtt_names,
                    target_mtt_count,
                    primary_dev_snapshot.as_deref(),
                    saved_primary_mode,
                    saved_primary_was_primary,
                )?
            }
            #[cfg(target_os = "macos")]
            {
                if base_mtt_count == 0 {
                    let _ = host::write_owner_marker();
                }
                (
                    macos::create_virtual_display(initial_mode)?,
                    primary_dev_snapshot.clone(),
                )
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                self.controller.provision_extended_second_vdd_locked(
                    initial_mode,
                    &pre_snap,
                    &pre_mtt_names,
                    target_mtt_count,
                    primary_dev_snapshot.as_deref(),
                    saved_primary_mode,
                    saved_primary_was_primary,
                )?
            }
        };
        if let Some(surv_pri) = surviving_primary {
            if self
                .owned_vdd_device
                .as_deref()
                .is_some_and(|old| primary_dev_snapshot.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(old)))
            {
                self.owned_vdd_device = Some(surv_pri.clone());
            }
            self.primary_borrowed_device = Some(surv_pri);
        }
        self.base_mtt_count = base_mtt_count;
        self.saved_primary_mode = saved_primary_mode;
        self.saved_primary_was_primary = saved_primary_was_primary;
        self.saved_primary_snap = Some(pre_snap);
        self.second_vdd_device = Some(vdd.device_name.clone());
        self.device_name = Some(vdd.device_name.clone());
        Ok(vdd)
    }

    /// Deletes ONLY the on-demand second virtual screen (`second_vdd_device`), preserving Screen 1
    /// (`primary_borrowed_device` / `base_mtt_count`) intact and restoring Screen 1's exact
    /// pre-existing resolution/primary state if Windows PnP/CCD altered it during removal.
    pub fn disable_second_display(&mut self) -> Result<Option<String>, VddError> {
        let Some(sec_dev) = self.second_vdd_device.clone() else {
            return Ok(self.primary_borrowed_device_name().map(str::to_string));
        };
        let _lock = lifecycle_lock();
        let restore_snap = self
            .saved_primary_snap
            .clone()
            .unwrap_or_else(display::capture_topology_snapshot);
        let restore_count = self.base_mtt_count;
        let saved_mode = self.saved_primary_mode;
        let saved_was_primary = self.saved_primary_was_primary;
        let old_primary = self.primary_borrowed_device.clone();
        tracing::info!(
            "deleting on-demand AetherDesk second virtual display {} (restoring MttVDD count -> {restore_count}, preserving Screen 1 {:?} mode={:?})",
            sec_dev,
            old_primary,
            saved_mode
        );
        #[cfg(target_os = "linux")]
        let used_niri = if niri::supports_virtual_output() {
            let _ = niri::remove_virtual_output(&sec_dev);
            if restore_count == 0 && self.owned_vdd_device.is_none() {
                host::clear_owner_marker();
            }
            true
        } else {
            self.controller
                .set_display_count_preserving(restore_count, Some(&restore_snap))?;
            if restore_count == 0 && self.owned_vdd_device.is_none() {
                host::clear_owner_marker();
            }
            false
        };
        #[cfg(target_os = "macos")]
        let used_niri = {
            let _ = macos::remove_virtual_display(&sec_dev);
            if restore_count == 0 && self.owned_vdd_device.is_none() {
                host::clear_owner_marker();
            }
            true
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let used_niri = {
            self.controller
                .set_display_count_preserving(restore_count, Some(&restore_snap))?;
            if restore_count == 0 && self.owned_vdd_device.is_none() {
                host::clear_owner_marker();
            }
            false
        };
        self.second_vdd_device = None;

        if !used_niri {
            std::thread::sleep(Duration::from_millis(180));
            let live_after = display::list_displays();
            if let Some(surv_pri) =
                display::find_surviving_primary_device(&live_after, old_primary.as_deref(), None)
            {
                if self.owned_vdd_device.is_some()
                    && old_primary.as_deref().is_some_and(|o| {
                        self.owned_vdd_device
                            .as_deref()
                            .is_some_and(|w| w.eq_ignore_ascii_case(o))
                    })
                {
                    self.owned_vdd_device = Some(surv_pri.clone());
                }
                self.primary_borrowed_device = Some(surv_pri.clone());

                if let Some(orig_mode) = saved_mode {
                    for retry in 0..4 {
                        let _ = display::restore_display_mode_and_primary(
                            &surv_pri,
                            orig_mode,
                            saved_was_primary,
                        );
                        match display::current_mode(&surv_pri) {
                            Some((cw, ch, _))
                                if cw == orig_mode.width && ch == orig_mode.height =>
                            {
                                break;
                            }
                            None => break,
                            _ if retry < 3 => std::thread::sleep(Duration::from_millis(150)),
                            _ => break,
                        }
                    }
                }
            }
        }

        self.saved_primary_snap = None;
        self.saved_primary_mode = None;
        let fallback = self
            .primary_borrowed_device
            .clone()
            .or_else(|| self.owned_vdd_device.clone())
            .or_else(|| {
                display::list_displays()
                    .into_iter()
                    .find(|d| d.attached && d.width > 0 && d.height > 0)
                    .map(|d| d.device_name)
            });
        self.device_name = fallback.clone();
        Ok(fallback)
    }

    /// Dynamically provisions a session-owned `MttVDD` virtual display when a connected host's
    /// physical monitor turns out to be powered off or disconnected (e.g., HDMI fake-online with
    /// 0 frames, or DisplayPort unplugged mid-session). On session disconnect (`Drop`), the
    /// virtual display is torn down (`count=0`) and the `MttVDD` PnP device is disabled at rest.
    pub fn enable_headless_fallback_display(
        &mut self,
        initial_mode: VddResolution,
    ) -> Result<VddDisplayInfo, VddError> {
        if let Some(existing_dev) = self.owned_vdd_device_name().map(str::to_string) {
            if let Some((w, h, hz)) = display::current_mode(&existing_dev) {
                return Ok(VddDisplayInfo {
                    device_name: existing_dev,
                    device_string: "Virtual Display Driver".into(),
                    width: w,
                    height: h,
                    refresh_hz: hz.max(60),
                    is_primary: false,
                });
            }
        }

        let _lock = lifecycle_lock();
        let pre_snap = display::capture_topology_snapshot();

        // Conflict-avoidance rule: if another remote app's virtual display (or another already
        // active virtual screen different from the currently dark display) is already online while
        // the physical HDMI monitor is powered off, switch directly to that existing virtual
        // screen instead of spinning up a conflicting MttVDD!
        if let Some(existing) = display::find_existing_virtual_display(
            &pre_snap.active_displays,
            self.device_name.as_deref(),
        )
        .filter(|d| {
            self.device_name
                .as_deref()
                .is_none_or(|cur| !d.device_name.eq_ignore_ascii_case(cur))
        }) {
            tracing::info!(
                "physical display offline; reusing existing active virtual display {} ({}, owner={:?}) instead of creating MttVDD",
                existing.device_name,
                existing.device_string,
                existing.owner
            );
            self.plan = HostDisplayPlan::Borrow {
                device_name: existing.device_name.clone(),
                owner: existing.owner,
            };
            self.owned = false;
            self.device_name = Some(existing.device_name.clone());
            return Ok(existing.to_vdd_info());
        }

        if let Some(reused) = display::activate_existing_third_party_virtual_in_ccd(false) {
            let inferred_owner = match display::classify_display("", &reused.device_string) {
                o if o.is_third_party_virtual() => o,
                _ => DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::OtherVirtual),
            };
            tracing::info!(
                "physical display offline; activated existing third-party virtual display {} ({}, owner={:?}) instead of creating MttVDD",
                reused.device_name,
                reused.device_string,
                inferred_owner
            );
            self.plan = HostDisplayPlan::Borrow {
                device_name: reused.device_name.clone(),
                owner: inferred_owner,
            };
            self.owned = false;
            self.device_name = Some(reused.device_name.clone());
            return Ok(reused);
        }

        let phys_baseline = display::capture_physical_monitor_snapshot();
        let vdd = {
            #[cfg(target_os = "macos")]
            {
                let _ = host::write_owner_marker();
                macos::create_virtual_display(initial_mode)?
            }
            #[cfg(target_os = "linux")]
            {
                let _ = host::write_owner_marker();
                niri::create_virtual_output_headless(initial_mode)?
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            {
                let has_non_mtt = host::has_active_non_mtt_display(&pre_snap.active_displays);
                self.controller
                    .provision_owned_vdd_locked(initial_mode, has_non_mtt)?
            }
        };
        if self.saved_primary_snap.is_none() {
            self.saved_primary_snap = Some(pre_snap);
        }
        self.plan = HostDisplayPlan::CreateMtt;
        self.owned = true;
        self.owned_vdd_device = Some(vdd.device_name.clone());
        self.device_name = Some(vdd.device_name.clone());
        self.base_mtt_count = 1;
        // Only merge unattached CCD `targetAvailable` flicker into the baseline (NEVER merge
        // newly GDI-attached physical displays, or turning on a physical monitor will be masked!).
        let mut merged_baseline = phys_baseline;
        let post_snap = display::capture_physical_monitor_snapshot();
        for t in post_snap.available_physical_ccd_targets {
            if !merged_baseline.available_physical_ccd_targets.contains(&t) {
                merged_baseline.available_physical_ccd_targets.push(t);
            }
        }
        self.physical_baseline = merged_baseline;
        self.headless_takeover_at = Some(Instant::now());
        Ok(vdd)
    }
}

impl Drop for SessionDisplay {
    fn drop(&mut self) {
        if self.keep_resident {
            return;
        }
        let has_headless_primary = self.owned && self.owned_vdd_device.is_some();
        let has_second = self.second_vdd_device.is_some();
        if !has_headless_primary && !has_second {
            return;
        }
        let _lock = lifecycle_lock();
        let restore_snap = self
            .saved_primary_snap
            .clone()
            .unwrap_or_else(display::capture_topology_snapshot);
        let restore_count = if has_headless_primary {
            0
        } else {
            self.base_mtt_count
        };
        tracing::info!(
            "cleaning up session virtual display (second={:?}, headless_primary={:?}, restore_count={restore_count})",
            self.second_vdd_device,
            self.owned_vdd_device
        );
        #[cfg(target_os = "linux")]
        if niri::supports_virtual_output() {
            if let Some(ref sec) = self.second_vdd_device {
                let _ = niri::remove_virtual_output(sec);
            }
            if has_headless_primary {
                if let Some(ref pri) = self.owned_vdd_device {
                    let _ = niri::remove_virtual_output(pri);
                }
                std::thread::sleep(Duration::from_millis(120));
                let _ = niri::ensure_physical_output_awake();
            }
            if restore_count == 0 {
                host::clear_owner_marker();
            }
            return;
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(ref sec) = self.second_vdd_device {
                let _ = macos::remove_virtual_display(sec);
            }
            if has_headless_primary {
                if let Some(ref pri) = self.owned_vdd_device {
                    let _ = macos::remove_virtual_display(pri);
                }
            }
            if restore_count == 0 {
                host::clear_owner_marker();
            }
            return;
        }
        match self
            .controller
            .set_display_count_preserving(restore_count, Some(&restore_snap))
        {
            Ok(()) => {
                if restore_count == 0 {
                    host::clear_owner_marker();
                }
                if has_second && !has_headless_primary {
                    if let Some(orig_mode) = self.saved_primary_mode {
                        std::thread::sleep(Duration::from_millis(160));
                        let live = display::list_displays();
                        if let Some(surv_pri) = display::find_surviving_primary_device(
                            &live,
                            self.primary_borrowed_device.as_deref(),
                            None,
                        ) {
                            let _ = display::restore_display_mode_and_primary(
                                &surv_pri,
                                orig_mode,
                                self.saved_primary_was_primary,
                            );
                        }
                    }
                }
            }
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
        self.set_display_count_preserving(count, None)
    }

    pub fn set_display_count_preserving(
        &self,
        count: u32,
        pre_snap: Option<&display::PreTopologySnapshot>,
    ) -> Result<(), VddError> {
        let should_disable_at_rest = count == 0
            && !host::keep_resident_from_env()
            && (host::is_managed_by_aether() || host::owner_marker_present());

        let _ = xml::ensure_safe_iddcx_in_file(&self.settings_path);
        // Only persist `<count>0</count>` to XML for non-managed resident drivers; for AetherDesk's
        // dormant-at-rest managed driver, keep valid `<count>1</count>` in XML (MttVDD v26.12.3
        // treats XML `<count>0</count>` as invalid -> safe-mode fallback) and unload the driver via
        // `pnputil /disable-device` (`CONFIGFLAG_DISABLED`).
        if !should_disable_at_rest {
            xml::set_monitor_count_in_file(&self.settings_path, count)?;
        }

        let dev_state = pnp::query_vdd_device_state();
        if count == 0 && dev_state == VddDeviceState::InstalledDisabled {
            tracing::debug!("MttVDD PnP device already disabled at rest; verifying physical primary");
            let _ = display::ensure_physical_display_active_and_primary();
            return Ok(());
        }

        // Fast-path Layer 3 teardown: when shrinking to 0 on an AetherDesk-managed/owned driver,
        // skip the legacy `SETDISPLAYCOUNT 0` named-pipe wait (MttVDD v26.12.3 ignores count=0 and
        // would stall 1500ms!) and soft-disable the PnP device directly with `pnputil` + `cfgmgr32`,
        // then immediately restore any connected physical monitor back to Active + Primary (0, 0).
        if should_disable_at_rest {
            if let Err(err) = pnp::disable_vdd_device() {
                tracing::warn!("MttVDD fast soft-disable failed ({err}); attempting pipe + restart fallback");
                let _ = pipe::send_command(&PipeCommand::SetDisplayCount(0), false);
                std::thread::sleep(Duration::from_millis(160));
                if pnp::disable_vdd_device().is_err() {
                    let _ = xml::set_monitor_count_in_file(&self.settings_path, 0);
                    pnp::restart_vdd_device()?;
                }
            } else {
                tracing::info!("MttVDD PnP device soft-disabled at rest (CONFIGFLAG_DISABLED)");
            }
            // Wait up to 1.5s for WDDM to fully detach the disabled MttVDD adapter BEFORE
            // calling `ensure_physical_display_active_and_primary()`, guaranteeing the physical
            // monitor takes Primary `(0, 0)` cleanly instead of remaining Extended Screen 2.
            let detach_deadline = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < detach_deadline {
                if display::list_vdd_displays().is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            std::thread::sleep(Duration::from_millis(140));
            let _ = display::ensure_physical_display_active_and_primary();
            if let Some(snap) = pre_snap {
                let live_after_pnp = display::list_displays();
                if !display::all_pre_non_mtt_attached(snap, &live_after_pnp) {
                    let _ = display::ensure_preserved_extend_in_ccd(snap, 0);
                }
            }
            return Ok(());
        }

        let before_mtt_cnt = display::list_vdd_displays().len();
        let is_shrinking = (count as usize) < before_mtt_cnt;
        let apply_preserve = || {
            if let Some(snap) = pre_snap {
                let _ = display::ensure_preserved_extend_in_ccd(snap, count);
            } else if count > 0 {
                let _ = display::activate_vdd_in_ccd(true);
            }
        };

        // Layer 2 (on-demand wake): if AetherDesk left MttVDD soft-disabled at rest, enable it
        // now — it immediately reads `<count>{count}</count>` from `vdd_settings.xml`.
        if count > 0 && dev_state == VddDeviceState::InstalledDisabled {
            tracing::info!(
                "MttVDD PnP device is dormant (disabled at rest); enabling on-demand for count={count}"
            );
            pnp::enable_vdd_device()?;
            std::thread::sleep(Duration::from_millis(380));
            let live_after_enable = display::list_displays();
            let pre_ok = pre_snap
                .map(|s| display::all_pre_non_mtt_attached(s, &live_after_enable))
                .unwrap_or(true);
            let mtt_cnt = live_after_enable
                .iter()
                .filter(|d| d.attached && d.owner == DisplayOwner::Mtt)
                .count();
            if display_count_converged(before_mtt_cnt, mtt_cnt, count, pre_ok) {
                tracing::info!(
                    "MttVDD converged {before_mtt_cnt} -> {mtt_cnt} (target={count}) immediately after on-demand PnP enable"
                );
                return Ok(());
            }
            apply_preserve();
            return Ok(());
        }

        if pipe::send_command(&PipeCommand::SetDisplayCount(count), false).is_ok() {
            // Give MttVDD IddCx monitor arrival/departure a brief head start before poking CCD.
            std::thread::sleep(Duration::from_millis(150));
            let wait_ms = if count == 0 {
                1500
            } else if is_shrinking {
                1800
            } else {
                2000
            };
            let deadline = Instant::now() + Duration::from_millis(wait_ms);
            let mut tries = 0u32;
            while Instant::now() < deadline {
                let live = display::list_displays();
                let mtt_cnt = live
                    .iter()
                    .filter(|d| d.attached && d.owner == DisplayOwner::Mtt)
                    .count();
                let pre_ok = pre_snap
                    .map(|s| display::all_pre_non_mtt_attached(s, &live))
                    .unwrap_or(true);
                if display_count_converged(before_mtt_cnt, mtt_cnt, count, pre_ok) {
                    tracing::info!(
                        "MttVDD display count converged {before_mtt_cnt} -> {mtt_cnt} (target={count}) via named pipe (Screen 1 preserved)"
                    );
                    if should_disable_at_rest {
                        match pnp::disable_vdd_device() {
                            Ok(true) => tracing::info!(
                                "MttVDD PnP device soft-disabled at rest (CONFIGFLAG_DISABLED)"
                            ),
                            Ok(false) => {}
                            Err(err) => tracing::warn!(
                                "failed to soft-disable MttVDD at rest (count=0 already persisted): {err}"
                            ),
                        }
                    }
                    return Ok(());
                }
                tries += 1;
                if count > 0 && ((!is_shrinking && tries % 2 == 1) || (is_shrinking && tries % 3 == 0))
                {
                    apply_preserve();
                } else if count == 0 && !pre_ok && tries % 2 == 0 {
                    apply_preserve();
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        // Layer 3: when shrinking to 0 on an AetherDesk-managed driver, soft-disable the PnP
        // device instead of restarting it so it never stays active at rest or across reboot.
        if should_disable_at_rest {
            if let Err(err) = pnp::disable_vdd_device() {
                tracing::warn!("MttVDD soft-disable fallback failed ({err}); restarting device");
                pnp::restart_vdd_device()?;
            } else {
                tracing::info!("MttVDD PnP device soft-disabled at rest (CONFIGFLAG_DISABLED)");
            }
            std::thread::sleep(Duration::from_millis(240));
            let live_after_pnp = display::list_displays();
            let pre_ok = pre_snap
                .map(|s| display::all_pre_non_mtt_attached(s, &live_after_pnp))
                .unwrap_or(true);
            if !pre_ok {
                apply_preserve();
            }
            return Ok(());
        }

        pnp::restart_vdd_device()?;
        std::thread::sleep(Duration::from_millis(320));
        let live_after_pnp = display::list_displays();
        let pre_ok = pre_snap
            .map(|s| display::all_pre_non_mtt_attached(s, &live_after_pnp))
            .unwrap_or(true);
        if count > 0 || !pre_ok {
            apply_preserve();
        }
        Ok(())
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
        let phys_baseline = display::capture_physical_monitor_snapshot();
        let plan = host::plan_host_display(&display::list_displays(), force_mtt);
        let keep_resident = host::keep_resident_from_env();
        let displays = display::list_displays();
        let mut session = SessionDisplay {
            controller: self.clone(),
            plan: plan.clone(),
            device_name: None,
            primary_borrowed_device: None,
            owned_vdd_device: None,
            second_vdd_device: None,
            base_mtt_count: 0,
            saved_primary_mode: None,
            saved_primary_was_primary: true,
            saved_primary_snap: None,
            physical_baseline: phys_baseline,
            headless_takeover_at: None,
            owned: false,
            keep_resident,
        };

        if let HostDisplayPlan::Borrow { device_name, owner } = plan {
            // An active MTT display is ours if our ownership marker OR managed-driver marker is
            // present (so crash/restart residue is ALWAYS adopted and torn down cleanly on
            // physical-monitor return or session disconnect); otherwise another app owns it.
            let adopted_mtt = owner == DisplayOwner::Mtt
                && (host::owner_marker_present() || host::is_managed_by_aether());
            session.owned = adopted_mtt;
            session.primary_borrowed_device = Some(device_name.clone());
            if adopted_mtt {
                let _ = host::write_owner_marker();
                if xml::ensure_hardware_cursor_in_file(&self.settings_path).unwrap_or(false) {
                    let _ = pnp::restart_vdd_device();
                }
                session.owned_vdd_device = Some(device_name.clone());
                session.base_mtt_count = 1;
                if !host::has_active_non_mtt_display(&displays) {
                    session.plan = HostDisplayPlan::CreateMtt;
                    session.headless_takeover_at = Some(Instant::now());
                }
            } else if owner == DisplayOwner::Mtt {
                session.base_mtt_count = displays
                    .iter()
                    .filter(|d| d.attached && d.owner == DisplayOwner::Mtt)
                    .count() as u32;
            }
            session.device_name = Some(device_name);
            return Ok(session);
        }

        // Before waking `MttVDD` on a 0-display host, check if another remote software's virtual
        // display already exposes a ready CCD target so we reuse it cleanly with zero conflict.
        if !force_mtt {
            if let Some(reused) = display::activate_existing_third_party_virtual_in_ccd(false) {
                let inferred_owner = match display::classify_display("", &reused.device_string) {
                    o if o.is_third_party_virtual() => o,
                    _ => DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::OtherVirtual),
                };
                tracing::info!(
                    "0 active displays; reusing existing available third-party virtual display {} ({}, owner={:?}) instead of creating MttVDD",
                    reused.device_name,
                    reused.device_string,
                    inferred_owner
                );
                session.plan = HostDisplayPlan::Borrow {
                    device_name: reused.device_name.clone(),
                    owner: inferred_owner,
                };
                session.device_name = Some(reused.device_name.clone());
                session.primary_borrowed_device = Some(reused.device_name);
                session.owned = false;
                return Ok(session);
            }
        }

        let vdd = {
            #[cfg(target_os = "macos")]
            {
                let _ = host::write_owner_marker();
                macos::create_virtual_display(initial_mode)?
            }
            #[cfg(target_os = "linux")]
            {
                let _ = host::write_owner_marker();
                niri::create_virtual_output_headless(initial_mode)?
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            {
                self.provision_owned_vdd_locked(
                    initial_mode,
                    host::has_active_non_mtt_display(&displays),
                )?
            }
        };
        // Only absorb unattached CCD `targetAvailable` flicker during MttVDD PnP arrival (NEVER
        // merge `attached_physical_devices`, so a physical monitor turning on is always detected!).
        let post_snap = display::capture_physical_monitor_snapshot();
        for t in post_snap.available_physical_ccd_targets {
            if !session
                .physical_baseline
                .available_physical_ccd_targets
                .contains(&t)
            {
                session.physical_baseline.available_physical_ccd_targets.push(t);
            }
        }
        session.headless_takeover_at = Some(Instant::now());
        session.device_name = Some(vdd.device_name.clone());
        session.primary_borrowed_device = Some(vdd.device_name.clone());
        session.owned_vdd_device = Some(vdd.device_name);
        session.base_mtt_count = 1;
        session.owned = true;
        Ok(session)
    }

    #[allow(clippy::too_many_arguments)]
    fn provision_extended_second_vdd_locked(
        &self,
        initial_mode: VddResolution,
        pre_snap: &display::PreTopologySnapshot,
        pre_mtt_names: &[String],
        target_mtt_count: u32,
        primary_device: Option<&str>,
        saved_primary_mode: Option<VddResolution>,
        saved_primary_was_primary: bool,
    ) -> Result<(VddDisplayInfo, Option<String>), VddError> {
        let base_mtt_count = pre_mtt_names.len() as u32;
        let had_marker_before = host::owner_marker_present();
        let created = (|| -> Result<(VddDisplayInfo, Option<String>), VddError> {
            if base_mtt_count == 0 {
                let _ = self.ensure_physical_gpu_bound(false);
            }
            let _ = xml::ensure_preferred_mode_first_in_file(&self.settings_path, initial_mode);
            xml::ensure_resolution_pool_in_file(&self.settings_path, initial_mode)?;
            let _ = xml::ensure_hardware_cursor_in_file(&self.settings_path);
            if base_mtt_count == 0 {
                host::write_owner_marker()?;
            }
            self.set_display_count_preserving(target_mtt_count, Some(pre_snap))?;
            let mut info = match self.wait_for_new_extended_vdd_display(
                Duration::from_secs(6),
                pre_snap,
                pre_mtt_names,
                primary_device,
                target_mtt_count,
            ) {
                Ok(found) => found,
                Err(first_err) => {
                    let cur_gpu = std::fs::read_to_string(&self.settings_path)
                        .ok()
                        .and_then(|s| xml::parse_gpu_friendly_name(&s));
                    if base_mtt_count == 0
                        && cur_gpu
                            .as_deref()
                            .is_some_and(|g| !g.eq_ignore_ascii_case("default"))
                    {
                        tracing::warn!(
                            "MttVDD second screen did not attach with GPU {:?}; resetting <friendlyname> to default and retrying",
                            cur_gpu
                        );
                        let _ = xml::set_gpu_in_file(&self.settings_path, "default");
                        let _ =
                            self.set_display_count_preserving(target_mtt_count, Some(pre_snap));
                        self.wait_for_new_extended_vdd_display(
                            Duration::from_secs(5),
                            pre_snap,
                            pre_mtt_names,
                            primary_device,
                            target_mtt_count,
                        )?
                    } else {
                        return Err(first_err);
                    }
                }
            };

            // Step 1: Identify surviving Screen 1 (never `info.device_name`) and IMMEDIATELY restore
            // Screen 1's exact pre-existing resolution + Primary (0, 0) status if Windows PnP/CCD
            // nudged it during monitor arrival.
            let live_now = display::list_displays();
            let surviving_primary = display::find_surviving_primary_device(
                &live_now,
                primary_device,
                Some(&info.device_name),
            );
            if let (Some(ref pri_dev), Some(orig_mode)) = (&surviving_primary, saved_primary_mode) {
                let _ = display::restore_display_mode_and_primary(
                    pri_dev,
                    orig_mode,
                    saved_primary_was_primary,
                );
            }

            // Step 2: Wait up to 1.5s for Windows WDDM/IddCx to finish enumerating Screen 2's full
            // mode table so we never prematurely snap 4K/2K/1080p down to a 1280x720 fallback!
            let mode_ready_deadline = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < mode_ready_deadline {
                let modes = display::list_supported_modes(&info.device_name);
                let has_exact = modes
                    .iter()
                    .any(|m| m.width == initial_mode.width && m.height == initial_mode.height);
                if has_exact || modes.len() >= 4 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }

            // Step 3: Apply `initial_mode` EXCLUSIVELY to Screen 2 (`info.device_name`), placing it
            // cleanly to the right of Screen 1 whenever cloned/overlapping/(0,0), retrying until
            // `display::current_mode(&info.device_name)` verifies the target dimensions took effect!
            for attempt in 0..5 {
                let live_for_mode = display::list_displays();
                let needs_extend_pos =
                    display::is_display_overlapping_any(&info.device_name, &live_for_mode)
                        || display::display_origin(&info.device_name) == Some((0, 0))
                        || display::display_origin(&info.device_name).is_none();
                let extend_x = if needs_extend_pos {
                    Some(display::compute_rightmost_extend_x(
                        &info.device_name,
                        &live_for_mode,
                    ))
                } else {
                    None
                };
                if let Some(snapped) =
                    display::snap_to_supported_mode(&info.device_name, initial_mode)
                {
                    match display::apply_extended_display_mode(&info.device_name, snapped, extend_x)
                    {
                        Ok(()) => {
                            std::thread::sleep(Duration::from_millis(100));
                            match display::current_mode(&info.device_name) {
                                Some((cw, ch, chz))
                                    if cw == snapped.width && ch == snapped.height =>
                                {
                                    info.width = cw;
                                    info.height = ch;
                                    info.refresh_hz = if chz > 0 { chz } else { snapped.refresh_hz };
                                    info.is_primary = false;
                                    tracing::info!(
                                        "verified second virtual display {} at {}x{}@{}Hz (extend_x={extend_x:?}, attempt={})",
                                        info.device_name,
                                        info.width,
                                        info.height,
                                        info.refresh_hz,
                                        attempt + 1
                                    );
                                    break;
                                }
                                None => {
                                    info.width = snapped.width;
                                    info.height = snapped.height;
                                    info.refresh_hz = snapped.refresh_hz;
                                    info.is_primary = false;
                                    break;
                                }
                                Some((cw, ch, chz)) => {
                                    info.width = cw;
                                    info.height = ch;
                                    info.refresh_hz = chz;
                                    tracing::warn!(
                                        "second virtual display {} reported {cw}x{ch}@{chz}Hz after applying {snapped} (attempt {}); retrying",
                                        info.device_name,
                                        attempt + 1
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "second virtual display mode {snapped} on {} attempt {} failed: {err}",
                                info.device_name,
                                attempt + 1
                            );
                        }
                    }
                }
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(150));
                }
            }

            // Step 4: Final Screen 1 integrity check — ensure Screen 1 was neither detached nor
            // resized during Screen 2's mode commit.
            let final_live = display::list_displays();
            if !display::all_pre_non_mtt_attached(pre_snap, &final_live) {
                let _ = display::ensure_preserved_extend_in_ccd(pre_snap, target_mtt_count);
                std::thread::sleep(Duration::from_millis(160));
            }
            if let (Some(ref pri_dev), Some(orig_mode)) = (&surviving_primary, saved_primary_mode) {
                let _ = display::restore_display_mode_and_primary(
                    pri_dev,
                    orig_mode,
                    saved_primary_was_primary,
                );
            }
            Ok((info, surviving_primary))
        })();

        match created {
            Ok(pair) => Ok(pair),
            Err(err) => {
                let _ = self.set_display_count_preserving(base_mtt_count, Some(pre_snap));
                if base_mtt_count == 0 && !had_marker_before && host::owner_marker_present() {
                    host::clear_owner_marker();
                }
                if let Some(orig_mode) = saved_primary_mode {
                    std::thread::sleep(Duration::from_millis(150));
                    let live = display::list_displays();
                    if let Some(pri_dev) =
                        display::find_surviving_primary_device(&live, primary_device, None)
                    {
                        let _ = display::restore_display_mode_and_primary(
                            &pri_dev,
                            orig_mode,
                            saved_primary_was_primary,
                        );
                    }
                }
                Err(err)
            }
        }
    }

    fn wait_for_new_extended_vdd_display(
        &self,
        timeout: Duration,
        pre_snap: &display::PreTopologySnapshot,
        pre_mtt_names: &[String],
        primary_device: Option<&str>,
        target_mtt_count: u32,
    ) -> Result<VddDisplayInfo, VddError> {
        let deadline = Instant::now() + timeout;
        let mut attempt = 0u32;
        while Instant::now() < deadline {
            let live = display::list_displays();
            let pre_ok = display::all_pre_non_mtt_attached(pre_snap, &live);
            if pre_ok {
                if let Some(found) = display::select_second_vdd_candidate(
                    &live,
                    pre_mtt_names,
                    primary_device,
                    target_mtt_count,
                ) {
                    return Ok(found);
                }
            }
            if attempt % 3 == 1 {
                let _ = display::ensure_preserved_extend_in_ccd(pre_snap, target_mtt_count);
            }
            attempt += 1;
            std::thread::sleep(Duration::from_millis(120));
        }
        Err(VddError::Timeout(
            "Extended second Virtual-Display-Driver monitor did not attach alongside Screen 1"
                .into(),
        ))
    }

    fn provision_owned_vdd_locked(
        &self,
        initial_mode: VddResolution,
        extend_with_existing: bool,
    ) -> Result<VddDisplayInfo, VddError> {
        let preferred_profile = host::resolve_preferred_virtual_profile(Some(initial_mode));
        let target_mode = preferred_profile.resolution();
        let target_dpi = preferred_profile.dpi_percent;
        tracing::info!(
            "provisioning owned virtual display matching host profile {} @ {}% DPI (source={:?}, hint={initial_mode})",
            target_mode,
            target_dpi,
            preferred_profile.source_device_name
        );

        let created = (|| -> Result<VddDisplayInfo, VddError> {
            let _ = self.ensure_physical_gpu_bound(false);
            // Put the host's exact physical resolution & refresh rate FIRST in `<resolutions>` and
            // `<preferred_mode>` BEFORE enabling MttVDD so IddCx advertises it as preferred mode #1.
            let _ = xml::ensure_preferred_mode_first_in_file(&self.settings_path, target_mode);
            xml::ensure_resolution_pool_in_file(&self.settings_path, target_mode)?;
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

            // Wait up to 2.5s for Windows WDDM/IddCx to finish enumerating the virtual monitor's
            // full mode table so we NEVER prematurely snap down to a boot-time 640x480 / 800x600
            // fallback mode!
            let mode_ready_deadline = Instant::now() + Duration::from_millis(2500);
            while Instant::now() < mode_ready_deadline {
                let modes = display::list_supported_modes(&info.device_name);
                let has_exact = modes
                    .iter()
                    .any(|m| m.width == target_mode.width && m.height == target_mode.height);
                let has_hd_pool = modes.len() >= 4
                    && modes.iter().any(|m| m.width >= 1920 && m.height >= 1080);
                if has_exact || has_hd_pool {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }

            // Apply `target_mode` with retries and live `current_mode` verification, strictly
            // filtering out legacy <1024x720 safe modes whenever normal modes are advertised.
            for attempt in 0..6 {
                let all_modes = display::list_supported_modes(&info.device_name);
                let hd_modes: Vec<VddResolution> = all_modes
                    .iter()
                    .copied()
                    .filter(|m| m.width >= 1024 && m.height >= 720)
                    .collect();
                let pool = if hd_modes.is_empty() {
                    &all_modes
                } else {
                    &hd_modes
                };
                if let Some(snapped) = display::pick_nearest_mode(pool, target_mode) {
                    match display::apply_display_mode(&info.device_name, snapped) {
                        Ok(()) => {
                            std::thread::sleep(Duration::from_millis(120));
                            match display::current_mode(&info.device_name) {
                                Some((cw, ch, chz))
                                    if cw == snapped.width && ch == snapped.height =>
                                {
                                    info.width = cw;
                                    info.height = ch;
                                    info.refresh_hz =
                                        if chz > 0 { chz } else { snapped.refresh_hz };
                                    tracing::info!(
                                        "verified owned virtual display {} at {}x{}@{}Hz (attempt={})",
                                        info.device_name,
                                        info.width,
                                        info.height,
                                        info.refresh_hz,
                                        attempt + 1
                                    );
                                    break;
                                }
                                None => {
                                    info.width = snapped.width;
                                    info.height = snapped.height;
                                    info.refresh_hz = snapped.refresh_hz;
                                    break;
                                }
                                Some((cw, ch, chz)) => {
                                    info.width = cw;
                                    info.height = ch;
                                    info.refresh_hz = chz;
                                    tracing::warn!(
                                        "owned virtual display {} reported {cw}x{ch}@{chz}Hz after applying {snapped} (attempt {}); retrying",
                                        info.device_name,
                                        attempt + 1
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "virtual display mode {snapped} on {} attempt {} failed: {err}",
                                info.device_name,
                                attempt + 1
                            );
                        }
                    }
                }
                if attempt < 5 {
                    std::thread::sleep(Duration::from_millis(180));
                }
            }

            // Match the Host's exact Windows DPI scaling percentage (UU Remote parity) with
            // retries so DisplayConfig registers the new virtual monitor's source ID cleanly.
            let desired_dpi = if info.width == target_mode.width && info.height == target_mode.height
            {
                target_dpi
            } else {
                host::default_dpi_for_resolution(info.width)
            };
            for dpi_attempt in 0..5 {
                match dpi::set_dpi_percent(&info.device_name, desired_dpi) {
                    Ok(applied_dpi) => {
                        tracing::info!(
                            "applied matching host DPI {}% to owned virtual display {} (attempt={})",
                            applied_dpi,
                            info.device_name,
                            dpi_attempt + 1
                        );
                        break;
                    }
                    Err(err) => {
                        if dpi_attempt == 4 {
                            tracing::warn!(
                                "failed to apply matching DPI {desired_dpi}% to {}: {err}",
                                info.device_name
                            );
                        } else {
                            std::thread::sleep(Duration::from_millis(140));
                        }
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
        if host::keep_resident_from_env() {
            return false;
        }
        let stale_owner = host::has_stale_owner_marker();
        #[cfg(target_os = "linux")]
        {
            if stale_owner || !host::owner_marker_present() {
                let cleaned = niri::cleanup_stale_drm_forced_connectors();
                if stale_owner {
                    host::clear_owner_marker();
                }
                return cleaned;
            }
            false
        }
        #[cfg(not(target_os = "linux"))]
        {
            let managed_awake = host::is_managed_by_aether()
                && !host::owner_marker_present()
                && pnp::query_vdd_device_state() == VddDeviceState::InstalledEnabled;
            if !stale_owner && !managed_awake {
                return false;
            }
            let _lock = lifecycle_lock();
            let residue = !display::list_vdd_displays().is_empty() || managed_awake;
            if residue {
                tracing::info!(
                    "cleaning stale/awake AetherDesk MttVDD state (stale_owner={stale_owner}, managed_awake={managed_awake})"
                );
                if let Err(err) = self.set_display_count(0) {
                    tracing::warn!("stale virtual display cleanup failed: {err}");
                    let _ = pnp::disable_vdd_device();
                }
            }
            if stale_owner {
                host::clear_owner_marker();
            }
            if residue {
                let _ = display::ensure_physical_display_active_and_primary();
            }
            residue
        }
    }

    /// Lightweight idle watchdog called when NO remote session is active in this process:
    /// checks in-process GDI (`list_vdd_displays`, <0.2ms, zero `pnputil` spawn when idle) and
    /// immediately unloads any lingering AetherDesk-managed `MttVDD` display + restores the
    /// physical monitor as Active & Primary `(0, 0)`. Never interferes with another live
    /// AetherDesk process (e.g. `AetherDeskSvc --headless-host`) actively holding `vdd_owner.txt`.
    pub fn reclaim_idle_managed_vdd(&self) -> bool {
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
        #[cfg(target_os = "windows")]
        {
            if host::keep_resident_from_env() {
                return false;
            }
            let managed = host::is_managed_by_aether();
            let marker_present = host::owner_marker_present();
            let stale_owner = host::has_stale_owner_marker();
            let own_pid_marker =
                marker_present && host::read_owner_marker_pid() == Some(std::process::id());
            if marker_present && !stale_owner && !own_pid_marker {
                // Another live AetherDesk process (e.g. SYSTEM service) owns an active VDD session.
                return false;
            }
            if !managed && !stale_owner && !own_pid_marker {
                return false;
            }
            let active_vdd = !display::list_vdd_displays().is_empty();
            if !active_vdd && !stale_owner && !own_pid_marker {
                return false;
            }
            let _lock = lifecycle_lock();
            // Re-check under lock to avoid racing with a newly starting session.
            if host::owner_marker_present()
                && !host::has_stale_owner_marker()
                && host::read_owner_marker_pid() != Some(std::process::id())
            {
                return false;
            }
            tracing::warn!(
                "idle VDD guard detected active/lingering MttVDD while no session is running (active_vdd={active_vdd}, stale_owner={stale_owner}, own_pid_marker={own_pid_marker}); disabling MttVDD and restoring physical display"
            );
            if let Err(err) = self.set_display_count_preserving(0, None) {
                tracing::warn!("idle VDD guard set_display_count(0) failed: {err}");
                let _ = pnp::disable_vdd_device();
                let _ = display::ensure_physical_display_active_and_primary();
            }
            host::clear_owner_marker();
            true
        }
    }

    /// Layers 3 & 4 zero-boot-risk guard invoked on OS shutdown (`PRESHUTDOWN` / `WM_ENDSESSION`)
    /// and pre-Winlogon boot (`--vdd-boot-guard` / `AetherDeskSvc` startup).
    ///
    /// Strictly respects third-party/user-owned `MttVDD` setups: only acts when AetherDesk's
    /// managed-driver marker or session ownership marker is present (and `AETHER_VDD_KEEP_RESIDENT`
    /// is not set).
    pub fn force_dormant_for_shutdown_or_boot(&self, is_boot_guard: bool) -> bool {
        #[cfg(target_os = "linux")]
        {
            if host::keep_resident_from_env() {
                return false;
            }
            if is_boot_guard {
                return self.cleanup_stale_owned_display();
            }
            let _lock = lifecycle_lock();
            let mut acted = niri::teardown_all_active_virtual_outputs();
            let own_or_stale = !host::owner_marker_present()
                || host::has_stale_owner_marker()
                || host::read_owner_marker_pid() == Some(std::process::id());
            if own_or_stale {
                if niri::cleanup_stale_drm_forced_connectors() {
                    acted = true;
                }
                if host::owner_marker_present() {
                    host::clear_owner_marker();
                    acted = true;
                }
            }
            acted
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = is_boot_guard;
            false
        }
        #[cfg(target_os = "windows")]
        {
            if host::keep_resident_from_env() {
                return false;
            }
            let managed = host::is_managed_by_aether();
            let owned = if is_boot_guard {
                host::has_stale_owner_marker()
            } else {
                host::owner_marker_present()
            };
            if !managed && !owned {
                return false;
            }
            let _lock = lifecycle_lock();
            if self.settings_path.exists() {
                let _ = xml::ensure_safe_iddcx_in_file(&self.settings_path);
                if !managed {
                    let _ = xml::set_monitor_count_in_file(&self.settings_path, 0);
                }
            }
            let mut acted = false;
            if pnp::query_vdd_device_state() == VddDeviceState::InstalledEnabled {
                if !is_boot_guard {
                    let _ = pipe::send_command(&PipeCommand::SetDisplayCount(0), false);
                    std::thread::sleep(Duration::from_millis(120));
                }
                match pnp::disable_vdd_device() {
                    Ok(true) => {
                        acted = true;
                        tracing::info!(
                            "VDD {} guard disabled MttVDD PnP device (CONFIGFLAG_DISABLED)",
                            if is_boot_guard { "boot" } else { "shutdown" }
                        );
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(
                            "VDD {} guard failed to disable MttVDD: {err}",
                            if is_boot_guard { "boot" } else { "shutdown" }
                        );
                    }
                }
            }
            if owned {
                host::clear_owner_marker();
                acted = true;
            }
            if acted {
                let _ = display::ensure_physical_display_active_and_primary();
            }
            acted
        }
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

/// Returns `true` when the live attached `MttVDD` display count has converged from `before_mtt`
/// to `target_mtt` while all pre-existing non-MTT displays remain attached. Handles both growing
/// (`0 -> 1`, `1 -> 2`) and shrinking (`2 -> 1`, `1 -> 0`) transitions cleanly.
pub fn display_count_converged(
    before_mtt: usize,
    live_mtt: usize,
    target_mtt: u32,
    pre_non_mtt_ok: bool,
) -> bool {
    if !pre_non_mtt_ok {
        return false;
    }
    let target = target_mtt as usize;
    if target == 0 {
        live_mtt == 0
    } else if target < before_mtt {
        live_mtt <= target && live_mtt > 0
    } else {
        live_mtt >= target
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

    #[test]
    fn display_count_convergence_handles_grow_and_shrink() {
        // Growing 0 -> 1 and 1 -> 2
        assert!(!display_count_converged(0, 0, 1, true));
        assert!(display_count_converged(0, 1, 1, true));
        assert!(!display_count_converged(1, 1, 2, true));
        assert!(display_count_converged(1, 2, 2, true));
        // Shrinking 2 -> 1 MUST NOT converge while 2 monitors are still attached!
        assert!(!display_count_converged(2, 2, 1, true));
        assert!(display_count_converged(2, 1, 1, true));
        assert!(!display_count_converged(2, 0, 1, true));
        // Shrinking 1 -> 0
        assert!(!display_count_converged(1, 1, 0, true));
        assert!(display_count_converged(1, 0, 0, true));
        // Non-MTT Screen 1 missing always blocks convergence
        assert!(!display_count_converged(0, 1, 1, false));
    }

    #[test]
    fn session_display_never_routes_mode_edits_to_borrowed_screen1() {
        let mut sess = SessionDisplay {
            controller: VddController::new(),
            plan: HostDisplayPlan::Borrow {
                device_name: r"\\.\DISPLAY51".into(),
                owner: DisplayOwner::Mtt,
            },
            device_name: Some(r"\\.\DISPLAY51".into()),
            primary_borrowed_device: Some(r"\\.\DISPLAY51".into()),
            owned_vdd_device: Some(r"\\.\DISPLAY51".into()),
            second_vdd_device: Some(r"\\.\DISPLAY52".into()),
            base_mtt_count: 1,
            saved_primary_mode: Some(VddResolution::clamped(1920, 1080, 60)),
            saved_primary_was_primary: true,
            saved_primary_snap: None,
            physical_baseline: display::PhysicalMonitorSnapshot::default(),
            headless_takeover_at: None,
            owned: true,
            keep_resident: true,
        };
        // Even if caller passes Screen 1's device name, resolver strictly redirects to Screen 2.
        assert_eq!(
            sess.resolve_modifiable_device(Some(r"\\.\DISPLAY51")).unwrap(),
            r"\\.\DISPLAY52"
        );
        assert_eq!(
            sess.resolve_modifiable_device(None).unwrap(),
            r"\\.\DISPLAY52"
        );

        // Without Screen 2, a borrowed Screen 1 (even adopted MttVDD) is strictly read-only.
        sess.second_vdd_device = None;
        assert!(!sess.is_headless_single_vdd());
        assert!(sess.resolve_modifiable_device(Some(r"\\.\DISPLAY51")).is_err());
    }
}
