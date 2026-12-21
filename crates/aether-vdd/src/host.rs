//! Host display selection ("borrow any active screen, create an MTT display only when nothing is
//! active") and the on-disk ownership marker used to adopt / clean up crash residue.

use crate::display::{DisplayEntry, DisplayOwner};
use std::path::PathBuf;

/// Which display a session streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostDisplayPlan {
    /// Stream an already-active display. Read-only unless it is an MTT display whose ownership
    /// marker proves AetherDesk created it.
    Borrow {
        device_name: String,
        owner: DisplayOwner,
    },
    /// No display is active: bring up one MTT virtual display owned by this session.
    CreateMtt,
}

/// Pure decision over a display snapshot.
///
/// Default: active physical > active primary > any active (MTT preferred) > create MTT.
/// `force_mtt` (`AETHER_VDD_FORCE=1`): active MTT > create MTT, ignoring other displays.
pub fn plan_host_display(displays: &[DisplayEntry], force_mtt: bool) -> HostDisplayPlan {
    let active: Vec<&DisplayEntry> = displays
        .iter()
        .filter(|d| d.attached && d.width > 0 && d.height > 0)
        .collect();
    let find = |pred: &dyn Fn(&DisplayEntry) -> bool| {
        let mut it = active.iter().copied().filter(|d| pred(d));
        let first = it.next()?;
        Some(std::iter::once(first).chain(it).find(|d| d.is_primary).unwrap_or(first))
    };
    let is_mtt = |d: &DisplayEntry| d.owner == DisplayOwner::Mtt;
    let chosen = if force_mtt {
        find(&is_mtt)
    } else {
        find(&|d| d.owner == DisplayOwner::Physical)
            .or_else(|| find(&|d| d.is_primary))
            .or_else(|| find(&is_mtt))
            .or_else(|| find(&|_| true))
    };
    match chosen {
        Some(d) => HostDisplayPlan::Borrow {
            device_name: d.device_name.clone(),
            owner: d.owner,
        },
        None => HostDisplayPlan::CreateMtt,
    }
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// `AETHER_VDD_FORCE=1`: always stream an MTT virtual display.
pub fn force_mtt_from_env() -> bool {
    env_flag("AETHER_VDD_FORCE")
}

/// `AETHER_VDD_KEEP_RESIDENT=1`: keep the AetherDesk-created MTT display after the session ends
/// (pure headless servers whose GUI workloads need a permanent desktop).
pub fn keep_resident_from_env() -> bool {
    env_flag("AETHER_VDD_KEEP_RESIDENT")
}

/// `%ProgramData%\AetherDesk\vdd_owner.txt` (overridable via `AETHER_VDD_OWNER_MARKER`).
pub fn owner_marker_path() -> PathBuf {
    if let Some(p) = std::env::var_os("AETHER_VDD_OWNER_MARKER").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("ProgramData")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("AetherDesk")
            .join("vdd_owner.txt")
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|s| !s.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join("aetherdesk")
            .join("vdd_owner.txt")
    }
}

/// Returns the current Linux kernel boot UUID (`/proc/sys/kernel/random/boot_id`), which changes
/// on every OS reboot and reliably distinguishes same-boot crash residue from post-reboot files.
pub fn current_linux_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn write_owner_marker() -> std::io::Result<()> {
    let path = owner_marker_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut body = format!("owner=AetherDesk\npid={}\n", std::process::id());
    if let Some(boot_id) = current_linux_boot_id() {
        body.push_str(&format!("boot_id={boot_id}\n"));
    }
    std::fs::write(path, body)
}

pub fn owner_marker_present() -> bool {
    owner_marker_path().exists()
}

/// Parses `pid=<u32>` from an existing ownership marker string.
pub fn parse_owner_marker_pid(contents: &str) -> Option<u32> {
    contents.lines().find_map(|line| {
        let (k, v) = line.trim().split_once('=')?;
        (k.trim() == "pid").then(|| v.trim().parse::<u32>().ok()).flatten()
    })
}

/// Parses `boot_id=<uuid>` from an existing ownership marker string.
pub fn parse_owner_marker_boot_id(contents: &str) -> Option<&str> {
    contents.lines().find_map(|line| {
        let (k, v) = line.trim().split_once('=')?;
        let val = v.trim();
        (k.trim() == "boot_id" && !val.is_empty()).then_some(val)
    })
}

/// Returns `true` when `contents` records a `boot_id` that differs from `live_boot_id`, proving
/// the marker predates the current OS boot even if PIDs happened to wrap/collide after reboot.
pub fn owner_marker_is_from_previous_boot(contents: &str, live_boot_id: Option<&str>) -> bool {
    match (parse_owner_marker_boot_id(contents), live_boot_id) {
        (Some(recorded), Some(live)) if !live.is_empty() => recorded != live,
        _ => false,
    }
}

pub fn read_owner_marker_pid() -> Option<u32> {
    let raw = std::fs::read_to_string(owner_marker_path()).ok()?;
    parse_owner_marker_pid(&raw)
}

/// Checks whether a Win32 process `pid` is still running (`STILL_ACTIVE` = 259).
/// `ERROR_ACCESS_DENIED` (5) is treated as alive so a non-elevated check never mistakes an
/// elevated/service AetherDesk host process for dead.
#[cfg(target_os = "windows")]
pub fn is_pid_alive(pid: u32) -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut std::ffi::c_void;
        fn GetExitCodeProcess(process: *mut std::ffi::c_void, exit_code: *mut u32) -> i32;
        fn GetLastError() -> u32;
        fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: u32 = 5;

    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(h, &mut code) != 0;
        let _ = CloseHandle(h);
        ok && code == STILL_ACTIVE
    }
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // `kill(pid, 0)` checks whether `pid` exists without delivering a signal.
    // `EPERM` means the process exists under another UID, so treat it as alive.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(any(target_os = "windows", unix)))]
pub fn is_pid_alive(pid: u32) -> bool {
    pid == std::process::id()
}

/// Returns the wall-clock time of the current Linux boot derived from `/proc/uptime`.
#[cfg(target_os = "linux")]
pub fn linux_boot_wall_time() -> Option<std::time::SystemTime> {
    let raw = std::fs::read_to_string("/proc/uptime").ok()?;
    let uptime_secs: f64 = raw.split_whitespace().next()?.parse().ok()?;
    let uptime = std::time::Duration::try_from_secs_f64(uptime_secs).ok()?;
    std::time::SystemTime::now().checked_sub(uptime)
}

/// Returns `true` on Linux when `path`'s modification time is earlier than the current OS boot
/// (with a 2s tolerance for boot-time clock adjustments), catching legacy state files written by
/// older AetherDesk builds that did not record `boot_id=`.
#[cfg(target_os = "linux")]
pub fn file_predates_current_linux_boot(path: &std::path::Path) -> bool {
    let Some(boot_time) = linux_boot_wall_time() else {
        return false;
    };
    let Ok(mtime) = std::fs::metadata(path).and_then(|m| m.modified()) else {
        return false;
    };
    mtime
        .checked_add(std::time::Duration::from_secs(2))
        .is_some_and(|t| t < boot_time)
}

#[cfg(not(target_os = "linux"))]
pub fn file_predates_current_linux_boot(_path: &std::path::Path) -> bool {
    false
}

/// Returns `true` only when `vdd_owner.txt` exists AND belongs to a previous OS boot or a
/// terminated process (or has no valid live PID), so startup self-check never unplugs a live
/// AetherDesk host instance's display while never being fooled by post-reboot PID reuse.
pub fn has_stale_owner_marker() -> bool {
    let path = owner_marker_path();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    if owner_marker_is_from_previous_boot(&raw, current_linux_boot_id().as_deref()) {
        return true;
    }
    if parse_owner_marker_boot_id(&raw).is_none() && file_predates_current_linux_boot(&path) {
        return true;
    }
    match parse_owner_marker_pid(&raw) {
        Some(pid) => pid != std::process::id() && !is_pid_alive(pid),
        None => true,
    }
}

/// Returns `true` if at least one non-MTT display (Physical monitor or third-party virtual display
/// such as UU Remote `GameViewer`) is currently attached and active.
pub fn has_active_non_mtt_display(displays: &[DisplayEntry]) -> bool {
    displays
        .iter()
        .any(|d| d.attached && d.width > 0 && d.height > 0 && d.owner != DisplayOwner::Mtt)
}

/// Returns `true` if an `MttVDD` display is currently active WITHOUT AetherDesk's ownership marker
/// (meaning another user/tool manually enabled `MttVDD`, so AetherDesk must treat it read-only).
pub fn has_foreign_active_mtt(displays: &[DisplayEntry], marker_present: bool) -> bool {
    !marker_present
        && displays
            .iter()
            .any(|d| d.attached && d.width > 0 && d.height > 0 && d.owner == DisplayOwner::Mtt)
}

pub fn clear_owner_marker() {
    let _ = std::fs::remove_file(owner_marker_path());
}

/// `%ProgramData%\AetherDesk\vdd_managed.marker` (overridable via `AETHER_VDD_MANAGED_MARKER`).
/// Present whenever AetherDesk installed or manages `MttVDD` under the zero-boot-risk dormant
/// policy (PnP device disabled at rest whenever no remote session actively uses a virtual display).
pub fn managed_marker_path() -> PathBuf {
    if let Some(p) = std::env::var_os("AETHER_VDD_MANAGED_MARKER").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("ProgramData")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("AetherDesk")
            .join("vdd_managed.marker")
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|s| !s.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join("aetherdesk")
            .join("vdd_managed.marker")
    }
}

pub fn write_managed_marker() -> std::io::Result<()> {
    let path = managed_marker_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, "managed_by=AetherDesk\ndormant_policy=disable_at_rest\n")
}

pub fn is_managed_by_aether() -> bool {
    managed_marker_path().exists()
}

pub fn clear_managed_marker() {
    let _ = std::fs::remove_file(managed_marker_path());
}

/// Persisted snapshot of the Host's real physical / primary monitor resolution, refresh rate, and
/// Windows DPI scaling percentage (similar to NetEase UU Remote / Parsec). Used so an on-demand
/// or monitor-off virtual display matches the user's real monitor 1:1 instead of falling back to
/// low safe-mode resolutions or mismatched 100% scaling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDisplayProfile {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub dpi_percent: u32,
    pub source_device_name: String,
}

impl HostDisplayProfile {
    pub fn resolution(&self) -> crate::VddResolution {
        crate::VddResolution::clamped(self.width, self.height, self.refresh_hz)
    }

    pub fn is_valid(&self) -> bool {
        self.width >= 1024
            && self.width <= crate::VddResolution::MAX_WIDTH
            && self.height >= 720
            && self.height <= crate::VddResolution::MAX_HEIGHT
    }
}

/// Standard Windows recommended DPI scale fallback when the host's exact live DPI cannot be read.
pub fn default_dpi_for_resolution(width: u32) -> u32 {
    if width >= 3840 {
        150
    } else if width >= 2560 {
        125
    } else {
        100
    }
}

/// `%ProgramData%\AetherDesk\host_display_profile.txt` (overridable via `AETHER_VDD_HOST_PROFILE_PATH`).
pub fn host_display_profile_path() -> PathBuf {
    if let Some(p) = std::env::var_os("AETHER_VDD_HOST_PROFILE_PATH").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("ProgramData")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("AetherDesk")
            .join("host_display_profile.txt")
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|s| !s.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join("aetherdesk")
            .join("host_display_profile.txt")
    }
}

pub fn format_host_display_profile(p: &HostDisplayProfile) -> String {
    format!(
        "width={}\nheight={}\nrefresh_hz={}\ndpi_percent={}\nsource_device={}\n",
        p.width,
        p.height,
        p.refresh_hz.clamp(crate::VddResolution::MIN_HZ, crate::VddResolution::MAX_HZ),
        crate::dpi::snap_dpi_percent(p.dpi_percent),
        p.source_device_name.replace(['\r', '\n'], ""),
    )
}

pub fn parse_host_display_profile(raw: &str) -> Option<HostDisplayProfile> {
    let mut width = 0u32;
    let mut height = 0u32;
    let mut refresh_hz = 60u32;
    let mut dpi_percent = 0u32;
    let mut source_device_name = String::new();
    for line in raw.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "width" => width = v.parse().unwrap_or(0),
            "height" => height = v.parse().unwrap_or(0),
            "refresh_hz" => refresh_hz = v.parse().unwrap_or(60),
            "dpi_percent" => dpi_percent = v.parse().unwrap_or(0),
            "source_device" => source_device_name = v.to_string(),
            _ => {}
        }
    }
    let profile = HostDisplayProfile {
        width,
        height,
        refresh_hz: refresh_hz.clamp(crate::VddResolution::MIN_HZ, crate::VddResolution::MAX_HZ),
        dpi_percent: if dpi_percent >= 100 {
            crate::dpi::snap_dpi_percent(dpi_percent)
        } else {
            default_dpi_for_resolution(width)
        },
        source_device_name,
    };
    profile.is_valid().then_some(profile)
}

pub fn save_host_display_profile(profile: &HostDisplayProfile) -> std::io::Result<()> {
    if !profile.is_valid() {
        return Ok(());
    }
    let path = host_display_profile_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, format_host_display_profile(profile))
}

pub fn load_saved_host_display_profile() -> Option<HostDisplayProfile> {
    let raw = std::fs::read_to_string(host_display_profile_path()).ok()?;
    parse_host_display_profile(&raw)
}

/// Captures the currently active non-MTT host display (preferring Primary Physical > any Physical
/// > Primary third-party display) along with its exact live DPI scaling percentage.
pub fn capture_live_host_display_profile() -> Option<HostDisplayProfile> {
    let displays = crate::display::list_displays();
    let eligible: Vec<&DisplayEntry> = displays
        .iter()
        .filter(|d| {
            d.attached
                && d.owner != DisplayOwner::Mtt
                && d.width >= 1024
                && d.height >= 720
        })
        .collect();
    let chosen = eligible
        .iter()
        .copied()
        .find(|d| d.owner == DisplayOwner::Physical && d.is_primary)
        .or_else(|| eligible.iter().copied().find(|d| d.owner == DisplayOwner::Physical))
        .or_else(|| eligible.iter().copied().find(|d| d.is_primary))
        .or_else(|| eligible.first().copied())?;
    let dpi_percent = crate::dpi::get_dpi_percent(&chosen.device_name)
        .unwrap_or_else(|_| default_dpi_for_resolution(chosen.width));
    let profile = HostDisplayProfile {
        width: chosen.width,
        height: chosen.height,
        refresh_hz: if chosen.refresh_hz >= crate::VddResolution::MIN_HZ {
            chosen.refresh_hz
        } else {
            60
        },
        dpi_percent: crate::dpi::snap_dpi_percent(dpi_percent),
        source_device_name: chosen.device_name.clone(),
    };
    profile.is_valid().then_some(profile)
}

/// Captures the host's live non-MTT display profile and persists it to disk so later monitor-off /
/// headless virtual display sessions inherit the exact same resolution, refresh rate, and DPI.
pub fn capture_and_save_host_display_profile() -> Option<HostDisplayProfile> {
    let profile = capture_live_host_display_profile()?;
    let _ = save_host_display_profile(&profile);
    Some(profile)
}

/// Queries Windows Registry (`ENUM_REGISTRY_SETTINGS`) for any detached/powered-off non-MTT
/// display's last recorded resolution & refresh rate (e.g. a 2K/4K monitor turned off before
/// AetherDesk was ever started).
pub fn probe_registry_physical_profile() -> Option<HostDisplayProfile> {
    let displays = crate::display::list_displays();
    let mut best: Option<HostDisplayProfile> = None;
    for pass_physical_only in [true, false] {
        for d in &displays {
            if d.owner == DisplayOwner::Mtt {
                continue;
            }
            if pass_physical_only && d.owner != DisplayOwner::Physical {
                continue;
            }
            if let Some(mode) = crate::display::registry_saved_mode(&d.device_name) {
                let area = u64::from(mode.width) * u64::from(mode.height);
                let best_area = best
                    .as_ref()
                    .map(|b| u64::from(b.width) * u64::from(b.height))
                    .unwrap_or(0);
                if area > best_area {
                    best = Some(HostDisplayProfile {
                        width: mode.width,
                        height: mode.height,
                        refresh_hz: mode.refresh_hz,
                        dpi_percent: default_dpi_for_resolution(mode.width),
                        source_device_name: d.device_name.clone(),
                    });
                }
            }
        }
        if best.is_some() {
            break;
        }
    }
    best
}

/// Resolves the ideal virtual display resolution, refresh rate, and DPI scale matching the Host's
/// real monitor (UU Remote / Parsec behavior):
/// 1. Live active non-MTT host monitor (e.g. fake-online HDMI monitor reporting real mode & DPI),
/// 2. Persisted `host_display_profile.txt` captured while the physical monitor was on,
/// 3. Windows Registry `ENUM_REGISTRY_SETTINGS` of detached physical displays,
/// 4. Caller's `fallback_hint` (if `>= 1280x720`),
/// 5. Safe `1920x1080@60Hz` @ `100%` DPI (never `640x480` / `800x600`).
pub fn resolve_preferred_virtual_profile(
    fallback_hint: Option<crate::VddResolution>,
) -> HostDisplayProfile {
    if let Some(live) = capture_and_save_host_display_profile() {
        return live;
    }
    if let Some(saved) = load_saved_host_display_profile() {
        return saved;
    }
    if let Some(reg) = probe_registry_physical_profile() {
        return reg;
    }
    if let Some(hint) = fallback_hint.filter(|m| m.width >= 1280 && m.height >= 720) {
        return HostDisplayProfile {
            width: hint.width,
            height: hint.height,
            refresh_hz: hint.refresh_hz.max(60),
            dpi_percent: default_dpi_for_resolution(hint.width),
            source_device_name: String::new(),
        };
    }
    HostDisplayProfile {
        width: 1920,
        height: 1080,
        refresh_hz: 60,
        dpi_percent: 100,
        source_device_name: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::ThirdPartyVdd;

    fn e(name: &str, owner: DisplayOwner, attached: bool, primary: bool) -> DisplayEntry {
        DisplayEntry {
            device_name: name.into(),
            device_string: String::new(),
            adapter_device_id: String::new(),
            owner,
            attached,
            is_primary: primary,
            has_monitor: attached,
            width: if attached { 1920 } else { 0 },
            height: if attached { 1080 } else { 0 },
            refresh_hz: 60,
        }
    }
    const GV: DisplayOwner = DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer);
    const PHY: DisplayOwner = DisplayOwner::Physical;
    const MTT: DisplayOwner = DisplayOwner::Mtt;
    fn borrow(name: &str, owner: DisplayOwner) -> HostDisplayPlan {
        HostDisplayPlan::Borrow {
            device_name: name.into(),
            owner,
        }
    }

    #[test]
    fn dev_host_topology_borrows_uu_display() {
        // Observed: RX 480 outputs detached, UU DISPLAY35 primary, MTT DISPLAY51 detached.
        let snap = [
            e(r"\\.\DISPLAY1", PHY, false, false),
            e(r"\\.\DISPLAY35", GV, true, true),
            e(r"\\.\DISPLAY36", GV, false, false),
            e(r"\\.\DISPLAY51", MTT, false, false),
        ];
        assert_eq!(plan_host_display(&snap, false), borrow(r"\\.\DISPLAY35", GV));
        assert_eq!(plan_host_display(&snap, true), HostDisplayPlan::CreateMtt);
    }

    #[test]
    fn physical_first_then_primary_then_mtt() {
        let snap = [e(r"\\.\D35", GV, true, true), e(r"\\.\D1", PHY, true, false)];
        assert_eq!(plan_host_display(&snap, false), borrow(r"\\.\D1", PHY));

        let snap = [e(r"\\.\D35", GV, true, false), e(r"\\.\D51", MTT, true, false)];
        assert_eq!(plan_host_display(&snap, false), borrow(r"\\.\D51", MTT));
        assert_eq!(plan_host_display(&snap, true), borrow(r"\\.\D51", MTT));

        let snap = [e(r"\\.\D51", MTT, true, false), e(r"\\.\D35", GV, true, true)];
        assert_eq!(plan_host_display(&snap, false), borrow(r"\\.\D35", GV));
    }

    #[test]
    fn creates_only_when_nothing_is_active() {
        let snap = [e(r"\\.\D1", PHY, false, false), e(r"\\.\D51", MTT, false, false)];
        assert_eq!(plan_host_display(&snap, false), HostDisplayPlan::CreateMtt);
        assert_eq!(plan_host_display(&[], false), HostDisplayPlan::CreateMtt);
    }

    #[test]
    fn marker_pid_and_coexistence_helpers() {
        assert_eq!(
            parse_owner_marker_pid("owner=AetherDesk
pid=4242
"),
            Some(4242)
        );
        assert_eq!(parse_owner_marker_pid("owner=AetherDesk
"), None);

        let uu_and_mtt = [
            e(r"\.\DISPLAY35", GV, true, true),
            e(r"\.\DISPLAY51", MTT, true, false),
        ];
        assert!(has_active_non_mtt_display(&uu_and_mtt));
        assert!(has_foreign_active_mtt(&uu_and_mtt, false));
        assert!(!has_foreign_active_mtt(&uu_and_mtt, true));

        let headless_mtt_only = [e(r"\.\DISPLAY51", MTT, true, true)];
        assert!(!has_active_non_mtt_display(&headless_mtt_only));

        let with_boot = "owner=AetherDesk\npid=1234\nboot_id=11111111-2222-3333-4444-555555555555\n";
        assert_eq!(
            parse_owner_marker_boot_id(with_boot),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert!(owner_marker_is_from_previous_boot(
            with_boot,
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        ));
        assert!(!owner_marker_is_from_previous_boot(
            with_boot,
            Some("11111111-2222-3333-4444-555555555555")
        ));
        assert!(!owner_marker_is_from_previous_boot(
            "owner=AetherDesk\npid=1234\n",
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        ));
    }

    #[test]
    fn host_display_profile_round_trips_and_rejects_safe_mode() {
        let p = HostDisplayProfile {
            width: 3840,
            height: 2160,
            refresh_hz: 144,
            dpi_percent: 150,
            source_device_name: r"\\.\DISPLAY1".into(),
        };
        let text = format_host_display_profile(&p);
        assert_eq!(parse_host_display_profile(&text), Some(p));

        let safe_mode = "width=800\nheight=600\nrefresh_hz=60\ndpi_percent=100\n";
        assert_eq!(parse_host_display_profile(safe_mode), None);
    }
}
