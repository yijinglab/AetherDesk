//! Windows GDI display enumeration and live resolution switching for Virtual-Display-Driver.

use crate::{VddError, VddResolution};

/// Metadata for an active Virtual-Display-Driver monitor reported by Windows GDI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VddDisplayInfo {
    /// Win32 GDI device name, e.g. `\\.\DISPLAY2`.
    pub device_name: String,
    /// Adapter/monitor friendly string, e.g. `VDD by MTT`.
    pub device_string: String,
    /// Current horizontal resolution in pixels.
    pub width: u32,
    /// Current vertical resolution in pixels.
    pub height: u32,
    /// Current refresh rate in Hz.
    pub refresh_hz: u32,
    /// Whether this virtual display is currently the primary Windows monitor.
    pub is_primary: bool,
}

/// Exact PnP hardware ID of `VirtualDrivers/Virtual-Display-Driver` (`mttvdd.inf`).
pub const MTT_VDD_HARDWARE_ID: &str = r"root\mttvdd";

/// Returns `true` if a Windows `DISPLAY_DEVICEW.DeviceString` belongs to
/// `VirtualDrivers/Virtual-Display-Driver` (`MttVDD`).
///
/// Only used as a fallback when the adapter hardware ID is unavailable; generic IddCx strings
/// are deliberately NOT matched so other vendors' indirect displays are never mistaken for ours.
pub fn is_vdd_device_string(device_string: &str) -> bool {
    let lower = device_string.to_ascii_lowercase();
    lower.contains("vdd by mtt") || lower.contains("mttvdd") || lower == "virtual display driver"
        || lower.starts_with("virtual display driver (")
}

/// Third-party virtual display drivers that AetherDesk must never resize, re-topologize, or tear
/// down (only capture when borrowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThirdPartyVdd {
    /// NetEase UU Remote (`Root\GameViewerIddDriver`).
    GameViewer,
    /// NetEase MuMu Virtual Display Adapter (`ROOT\DISPLAY\...`).
    MuMu,
    /// Oray Sunlogin (`OrayIddDriver`).
    Oray,
    ToDesk,
    /// DeskIn Virtual Display Adapter.
    DeskIn,
    /// Parsec Virtual Display Adapter (`Root\Parsec\VDA`).
    Parsec,
    /// SudoMaker Virtual Display Adapter (Apollo / Sunshine forks).
    SudoVda,
    /// Other remote-desktop virtual displays (RustDesk, AnyDesk, RayLink, Splashtop, TeamViewer).
    RemoteVdd,
    /// Amyuni USB Mobile Monitor (`usbmmidd`, older RustDesk builds).
    Amyuni,
    Spacedesk,
    /// Microsoft `IddSampleDriver` derivatives.
    IddSample,
    /// Unrecognized root-enumerated (software) display adapter.
    OtherVirtual,
}

/// Who owns the display adapter driving a Windows display output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayOwner {
    /// `VirtualDrivers/Virtual-Display-Driver` (`root\mttvdd`).
    Mtt,
    ThirdPartyVirtual(ThirdPartyVdd),
    /// Real GPU output (`PCI\VEN_...`) or Microsoft Basic Display Adapter.
    Physical,
}

impl DisplayOwner {
    /// Returns `true` for any virtual display (either `MttVDD` or any third-party virtual display).
    pub fn is_virtual(self) -> bool {
        matches!(self, Self::Mtt | Self::ThirdPartyVirtual(_))
    }

    /// Returns `true` strictly for another vendor's virtual display driver (never `MttVDD` or physical).
    pub fn is_third_party_virtual(self) -> bool {
        matches!(self, Self::ThirdPartyVirtual(_))
    }
}

const THIRD_PARTY_VDD_KEYWORDS: &[(&str, ThirdPartyVdd)] = &[
    ("gameviewer", ThirdPartyVdd::GameViewer),
    ("mumu", ThirdPartyVdd::MuMu),
    ("oray", ThirdPartyVdd::Oray),
    ("sunlogin", ThirdPartyVdd::Oray),
    ("todesk", ThirdPartyVdd::ToDesk),
    ("deskin", ThirdPartyVdd::DeskIn),
    ("parsec", ThirdPartyVdd::Parsec),
    ("sudovda", ThirdPartyVdd::SudoVda),
    ("sudomaker", ThirdPartyVdd::SudoVda),
    ("rustdesk", ThirdPartyVdd::RemoteVdd),
    ("anydesk", ThirdPartyVdd::RemoteVdd),
    ("raylink", ThirdPartyVdd::RemoteVdd),
    ("splashtop", ThirdPartyVdd::RemoteVdd),
    ("teamviewer", ThirdPartyVdd::RemoteVdd),
    ("usbmmidd", ThirdPartyVdd::Amyuni),
    ("amyuni", ThirdPartyVdd::Amyuni),
    ("usbmobilemonitor", ThirdPartyVdd::Amyuni),
    ("usb mobile monitor", ThirdPartyVdd::Amyuni),
    ("spacedesk", ThirdPartyVdd::Spacedesk),
    ("iddsampledriver", ThirdPartyVdd::IddSample),
    ("virtual display adapter", ThirdPartyVdd::OtherVirtual),
    ("virtual display", ThirdPartyVdd::OtherVirtual),
    ("virtual monitor", ThirdPartyVdd::OtherVirtual),
    ("indirect display", ThirdPartyVdd::OtherVirtual),
    ("iddcx", ThirdPartyVdd::OtherVirtual),
];

/// Classifies a display output by its adapter PnP hardware ID (`DISPLAY_DEVICEW.DeviceID` of the
/// adapter-level entry, e.g. `root\mttvdd`, `Root\GameViewerIddDriver`, `PCI\VEN_1002&...`).
///
/// Monitor EDIDs are intentionally ignored: vendors such as UU Remote spoof real monitor IDs
/// (`DELD0E6`), whereas the adapter hardware ID cannot be faked by a signed driver package.
pub fn classify_display(adapter_device_id: &str, device_string: &str) -> DisplayOwner {
    let id = adapter_device_id.to_ascii_lowercase();
    let desc = device_string.to_ascii_lowercase();

    if id.contains("mttvdd") || is_vdd_device_string(device_string) {
        return DisplayOwner::Mtt;
    }
    for (needle, vendor) in THIRD_PARTY_VDD_KEYWORDS {
        if id.contains(needle) || desc.contains(needle) {
            return DisplayOwner::ThirdPartyVirtual(*vendor);
        }
    }
    if id.starts_with(r"root\") && !id.starts_with(r"root\basicdisplay") {
        return DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::OtherVirtual);
    }
    DisplayOwner::Physical
}

/// Snapshot of one Windows GDI display output (attached or not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayEntry {
    /// Win32 GDI device name, e.g. `\\.\DISPLAY35`.
    pub device_name: String,
    /// Adapter friendly string, e.g. `GameViewer Virtual Display Adapter`.
    pub device_string: String,
    /// Adapter PnP hardware ID, e.g. `Root\GameViewerIddDriver`.
    pub adapter_device_id: String,
    pub owner: DisplayOwner,
    /// `DISPLAY_DEVICE_ATTACHED_TO_DESKTOP`.
    pub attached: bool,
    pub is_primary: bool,
    /// At least one monitor is reported under this output (EDID present / hot-plugged).
    pub has_monitor: bool,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
}

impl DisplayEntry {
    pub fn to_vdd_info(&self) -> VddDisplayInfo {
        VddDisplayInfo {
            device_name: self.device_name.clone(),
            device_string: self.device_string.clone(),
            width: self.width,
            height: self.height,
            refresh_hz: self.refresh_hz,
            is_primary: self.is_primary,
        }
    }
}

/// Enumerates every Windows GDI display output with owner classification.
#[cfg(target_os = "windows")]
pub fn list_displays() -> Vec<DisplayEntry> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        EnumDisplayDevicesW, DISPLAY_DEVICEW, DISPLAY_DEVICE_ATTACHED_TO_DESKTOP,
        DISPLAY_DEVICE_PRIMARY_DEVICE,
    };

    let mut out = Vec::new();
    let mut dev_idx = 0u32;
    loop {
        let mut dd = DISPLAY_DEVICEW {
            cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplayDevicesW(PCWSTR::null(), dev_idx, &mut dd, 0) }.as_bool();
        if !ok {
            break;
        }
        dev_idx += 1;

        let dev_name = utf16_cstr_to_string(&dd.DeviceName);
        let dev_string = utf16_cstr_to_string(&dd.DeviceString);
        let adapter_id = utf16_cstr_to_string(&dd.DeviceID);
        let attached = (dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) != 0;

        let wide_name: Vec<u16> = dev_name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut mon = DISPLAY_DEVICEW {
            cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
            ..Default::default()
        };
        let has_monitor =
            unsafe { EnumDisplayDevicesW(PCWSTR(wide_name.as_ptr()), 0, &mut mon, 0) }.as_bool();

        let (width, height, refresh_hz) = if attached {
            current_mode(&dev_name).unwrap_or((0, 0, 0))
        } else {
            (0, 0, 0)
        };

        out.push(DisplayEntry {
            owner: classify_display(&adapter_id, &dev_string),
            device_name: dev_name,
            device_string: dev_string,
            adapter_device_id: adapter_id,
            attached,
            is_primary: (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0,
            has_monitor,
            width,
            height,
            refresh_hz,
        });
    }
    out
}

#[cfg(target_os = "linux")]
pub fn list_displays() -> Vec<DisplayEntry> {
    crate::niri::list_niri_displays()
}

#[cfg(target_os = "macos")]
pub fn list_displays() -> Vec<DisplayEntry> {
    crate::macos::list_macos_displays()
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
pub fn list_displays() -> Vec<DisplayEntry> {
    Vec::new()
}

/// Returns `(width, height, refresh_hz)` of `device_name`'s current mode.
#[cfg(target_os = "windows")]
pub fn current_mode(device_name: &str) -> Option<(u32, u32, u32)> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        EnumDisplaySettingsExW, DEVMODEW, ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_FLAGS,
    };
    let wide_name: Vec<u16> = device_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut dm = DEVMODEW {
        dmSize: std::mem::size_of::<DEVMODEW>() as u16,
        ..Default::default()
    };
    let ok = unsafe {
        EnumDisplaySettingsExW(
            PCWSTR(wide_name.as_ptr()),
            ENUM_CURRENT_SETTINGS,
            &mut dm,
            ENUM_DISPLAY_SETTINGS_FLAGS(0),
        )
    }
    .as_bool();
    ok.then_some((dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency))
}

#[cfg(not(target_os = "windows"))]
pub fn current_mode(device_name: &str) -> Option<(u32, u32, u32)> {
    list_displays()
        .into_iter()
        .find(|d| d.device_name.eq_ignore_ascii_case(device_name))
        .map(|d| (d.width, d.height, d.refresh_hz))
}

/// Queries the last saved resolution & refresh rate recorded by Windows for `device_name`
/// (`ENUM_REGISTRY_SETTINGS = -2`), which remains populated even when a physical DisplayPort or
/// HDMI monitor is currently powered off or detached.
#[cfg(target_os = "windows")]
pub fn registry_saved_mode(device_name: &str) -> Option<VddResolution> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        EnumDisplaySettingsExW, DEVMODEW, ENUM_DISPLAY_SETTINGS_FLAGS, ENUM_DISPLAY_SETTINGS_MODE,
    };
    const ENUM_REGISTRY_SETTINGS_RAW: ENUM_DISPLAY_SETTINGS_MODE =
        ENUM_DISPLAY_SETTINGS_MODE(0xFFFF_FFFE);

    let wide_name: Vec<u16> = device_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut dm = DEVMODEW {
        dmSize: std::mem::size_of::<DEVMODEW>() as u16,
        ..Default::default()
    };
    let ok = unsafe {
        EnumDisplaySettingsExW(
            PCWSTR(wide_name.as_ptr()),
            ENUM_REGISTRY_SETTINGS_RAW,
            &mut dm,
            ENUM_DISPLAY_SETTINGS_FLAGS(0),
        )
    }
    .as_bool();
    if !ok || dm.dmPelsWidth < 1024 || dm.dmPelsHeight < 720 {
        return None;
    }
    let hz = if dm.dmDisplayFrequency >= 24 {
        dm.dmDisplayFrequency
    } else {
        60
    };
    Some(VddResolution::clamped(dm.dmPelsWidth, dm.dmPelsHeight, hz))
}

#[cfg(not(target_os = "windows"))]
pub fn registry_saved_mode(_device_name: &str) -> Option<VddResolution> {
    None
}

/// Returns the desktop coordinates `(x, y)` of `device_name` (`DEVMODEW.dmPosition`).
#[cfg(target_os = "windows")]
pub fn display_origin(device_name: &str) -> Option<(i32, i32)> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        EnumDisplaySettingsExW, DEVMODEW, ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_FLAGS,
    };
    let wide_name: Vec<u16> = device_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut dm = DEVMODEW {
        dmSize: std::mem::size_of::<DEVMODEW>() as u16,
        ..Default::default()
    };
    let ok = unsafe {
        EnumDisplaySettingsExW(
            PCWSTR(wide_name.as_ptr()),
            ENUM_CURRENT_SETTINGS,
            &mut dm,
            ENUM_DISPLAY_SETTINGS_FLAGS(0),
        )
    }
    .as_bool();
    if !ok {
        return None;
    }
    let pos = unsafe { dm.Anonymous1.Anonymous2.dmPosition };
    Some((pos.x, pos.y))
}

#[cfg(not(target_os = "windows"))]
pub fn display_origin(_device_name: &str) -> Option<(i32, i32)> {
    None
}

/// Returns `true` if `device_name` shares the exact same desktop origin `(x, y)` with another
/// attached display (Windows "Duplicate / Clone" topology, which locks virtual-screen resolution
/// to the smaller physical monitor unless switched to Extend).
pub fn is_display_cloned_with_other(device_name: &str, displays: &[DisplayEntry]) -> bool {
    let Some(my_origin) = display_origin(device_name) else {
        return false;
    };
    displays
        .iter()
        .filter(|d| d.attached && d.width > 0 && d.height > 0)
        .filter(|d| !d.device_name.eq_ignore_ascii_case(device_name))
        .any(|other| display_origin(&other.device_name) == Some(my_origin))
}

/// Returns `true` if `device_name` overlaps any other attached display rectangle OR sits at
/// desktop origin `(0, 0)` (which belongs strictly to Primary Screen 1).
pub fn is_display_overlapping_any(device_name: &str, displays: &[DisplayEntry]) -> bool {
    let Some((mx, my)) = display_origin(device_name) else {
        return true;
    };
    let Some(me) = displays
        .iter()
        .find(|d| d.device_name.eq_ignore_ascii_case(device_name))
    else {
        return false;
    };
    let mw = me.width as i32;
    let mh = me.height as i32;
    for other in displays {
        if !other.attached
            || other.width == 0
            || other.height == 0
            || other.device_name.eq_ignore_ascii_case(device_name)
        {
            continue;
        }
        let Some((ox, oy)) = display_origin(&other.device_name) else {
            continue;
        };
        if (mx, my) == (ox, oy) {
            return true;
        }
        let ow = other.width as i32;
        let oh = other.height as i32;
        if mx < ox.saturating_add(ow)
            && mx.saturating_add(mw) > ox
            && my < oy.saturating_add(oh)
            && my.saturating_add(mh) > oy
        {
            return true;
        }
    }
    false
}

/// Selects the newly created extended **second** `MttVDD` display from `live`, strictly never
/// returning Screen 1 (or any 1-display transient state during PnP arrival).
///
/// Requires BOTH:
/// - at least 2 attached active displays total (Screen 1 + Screen 2 coexisting), AND
/// - at least `target_mtt_count` attached `MttVDD` displays.
pub fn select_second_vdd_candidate(
    live: &[DisplayEntry],
    pre_mtt_names: &[String],
    primary_device: Option<&str>,
    target_mtt_count: u32,
) -> Option<VddDisplayInfo> {
    let attached: Vec<&DisplayEntry> = live
        .iter()
        .filter(|d| d.attached && d.width > 0 && d.height > 0)
        .collect();
    if attached.len() < 2 {
        return None;
    }
    let mtt: Vec<&DisplayEntry> = attached
        .iter()
        .copied()
        .filter(|d| d.owner == DisplayOwner::Mtt)
        .collect();
    if mtt.len() < target_mtt_count.max(1) as usize {
        return None;
    }

    let is_pre_mtt = |name: &str| {
        pre_mtt_names
            .iter()
            .any(|old| old.eq_ignore_ascii_case(name))
    };
    let is_known_primary = |name: &str| {
        primary_device.is_some_and(|p| p.eq_ignore_ascii_case(name))
    };

    // Priority 1: Non-primary MttVDD display that was NOT present before and is NOT Screen 1.
    if let Some(d) = mtt.iter().copied().find(|d| {
        !d.is_primary && !is_pre_mtt(&d.device_name) && !is_known_primary(&d.device_name)
    }) {
        return Some(d.to_vdd_info());
    }

    // Priority 2: Non-primary MttVDD display that is NOT Screen 1 (handles PnP GDI rename when
    // Screen 1 itself is an MttVDD display).
    if let Some(d) = mtt
        .iter()
        .copied()
        .rev()
        .find(|d| !d.is_primary && !is_known_primary(&d.device_name))
    {
        return Some(d.to_vdd_info());
    }

    // Priority 3: If Windows CCD momentarily promoted the newly attached MttVDD to Primary while
    // Screen 1 (Physical/UU/known MTT) is still attached, still select the new MttVDD so the caller
    // can immediately restore Screen 1 back to Primary (0, 0) and move Screen 2 to Extend right.
    let primary_still_present = primary_device.is_some_and(|p| {
        attached
            .iter()
            .any(|d| d.device_name.eq_ignore_ascii_case(p))
    });
    if pre_mtt_names.is_empty() || primary_still_present {
        if let Some(d) = mtt
            .iter()
            .copied()
            .find(|d| !is_pre_mtt(&d.device_name) && !is_known_primary(&d.device_name))
        {
            return Some(d.to_vdd_info());
        }
    }

    // Priority 4: Multiple MttVDD displays exist and none reports `is_primary` yet; pick the last
    // non-first display so Screen 1 (index 0) is never chosen as Screen 2.
    if mtt.len() >= 2 {
        if let Some(d) = mtt
            .iter()
            .skip(1)
            .copied()
            .rev()
            .find(|d| !is_known_primary(&d.device_name))
        {
            return Some(d.to_vdd_info());
        }
    }

    None
}

/// Resolves Screen 1's surviving GDI device name from `live`, even if Windows PnP renumbered
/// `\\.\DISPLAYn` after hot-plugging or unplugging Screen 2. Never returns `second_vdd_name`.
pub fn find_surviving_primary_device(
    live: &[DisplayEntry],
    saved_primary_name: Option<&str>,
    second_vdd_name: Option<&str>,
) -> Option<String> {
    let is_sec = |name: &str| {
        second_vdd_name.is_some_and(|s| s.eq_ignore_ascii_case(name))
    };
    let attached: Vec<&DisplayEntry> = live
        .iter()
        .filter(|d| d.attached && d.width > 0 && d.height > 0 && !is_sec(&d.device_name))
        .collect();
    if let Some(saved) = saved_primary_name {
        if let Some(d) = attached
            .iter()
            .copied()
            .find(|d| d.device_name.eq_ignore_ascii_case(saved))
        {
            return Some(d.device_name.clone());
        }
    }
    if let Some(d) = attached.iter().copied().find(|d| d.is_primary) {
        return Some(d.device_name.clone());
    }
    if let Some(d) = attached
        .iter()
        .copied()
        .find(|d| d.owner != DisplayOwner::Mtt)
    {
        return Some(d.device_name.clone());
    }
    attached.first().map(|d| d.device_name.clone())
}

/// Snapshot of real physical monitor presence captured when a session spins up an automatic
/// monitor-off `MttVDD` virtual display. Comparing live displays/CCD targets against this baseline
/// distinguishes a physical monitor that was genuinely powered back ON from a pre-existing
/// fake-online HDMI output that stayed `attached=true` while powered off.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhysicalMonitorSnapshot {
    pub attached_physical_devices: Vec<String>,
    pub available_physical_ccd_targets: Vec<(i32, u32, u32)>,
}

pub fn capture_physical_monitor_snapshot() -> PhysicalMonitorSnapshot {
    let attached_physical_devices = list_displays()
        .into_iter()
        .filter(|d| d.attached && d.width > 0 && d.height > 0 && d.owner == DisplayOwner::Physical)
        .map(|d| d.device_name)
        .collect();
    let available_physical_ccd_targets = list_available_physical_ccd_targets();
    PhysicalMonitorSnapshot {
        attached_physical_devices,
        available_physical_ccd_targets,
    }
}

/// Returns `true` iff a real `DisplayOwner::Physical` monitor (attached in GDI or reporting
/// `targetAvailable == true` in Windows CCD `QDC_ALL_PATHS`) has appeared that was NOT present
/// in `baseline`.
pub fn has_newly_returned_physical_monitor(
    baseline: &PhysicalMonitorSnapshot,
    live_displays: &[DisplayEntry],
    live_ccd_targets: &[(i32, u32, u32)],
) -> bool {
    let has_new_gdi = live_displays.iter().any(|d| {
        d.attached
            && d.width > 0
            && d.height > 0
            && d.owner == DisplayOwner::Physical
            && !baseline
                .attached_physical_devices
                .iter()
                .any(|old| old.eq_ignore_ascii_case(&d.device_name))
    });
    if has_new_gdi {
        return true;
    }
    live_ccd_targets
        .iter()
        .any(|t| !baseline.available_physical_ccd_targets.contains(t))
}

/// Snapshot of active GDI + CCD display targets captured right BEFORE hot-plugging or unplugging
/// an extended virtual display, guaranteeing Screen 1 is never detached or replaced by Windows PnP.
#[derive(Debug, Clone, Default)]
pub struct PreTopologySnapshot {
    pub active_displays: Vec<DisplayEntry>,
    #[cfg(target_os = "windows")]
    pub active_ccd_targets: Vec<(i32, u32, u32, bool)>,
}

pub fn capture_topology_snapshot() -> PreTopologySnapshot {
    let active_displays: Vec<DisplayEntry> = list_displays()
        .into_iter()
        .filter(|d| d.attached && d.width > 0 && d.height > 0)
        .collect();
    #[cfg(target_os = "windows")]
    let active_ccd_targets = win_ccd::capture_active_ccd_targets();
    PreTopologySnapshot {
        active_displays,
        #[cfg(target_os = "windows")]
        active_ccd_targets,
    }
}

/// Returns `true` iff every non-MTT display that was active in `snap` is still attached in `live`.
pub fn all_pre_non_mtt_attached(snap: &PreTopologySnapshot, live: &[DisplayEntry]) -> bool {
    snap.active_displays
        .iter()
        .filter(|pre| pre.owner != DisplayOwner::Mtt)
        .all(|pre| {
            live.iter().any(|cur| {
                cur.attached
                    && cur.width > 0
                    && cur.height > 0
                    && cur.device_name.eq_ignore_ascii_case(&pre.device_name)
            })
        })
}

/// Computes the rightmost desktop X coordinate (`origin.x + width`) across all active displays
/// except `exclude_device`, so the new extended virtual screen sits cleanly to the right of Screen 1.
pub fn compute_rightmost_extend_x(exclude_device: &str, displays: &[DisplayEntry]) -> i32 {
    let mut max_right = 0i32;
    for d in displays {
        if !d.attached
            || d.width == 0
            || d.height == 0
            || d.device_name.eq_ignore_ascii_case(exclude_device)
        {
            continue;
        }
        let (ox, _) = display_origin(&d.device_name).unwrap_or((0, 0));
        max_right = max_right.max(ox.saturating_add(d.width as i32));
    }
    if max_right > 0 {
        max_right
    } else {
        1920
    }
}

#[cfg(target_os = "windows")]
mod win_ccd {
    use super::*;
    use std::ffi::c_void;
    use windows::Win32::Devices::Display::{
        DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QueryDisplayConfig,
        DISPLAYCONFIG_ADAPTER_NAME, DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME,
        DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, DISPLAYCONFIG_DEVICE_INFO_HEADER,
        DISPLAYCONFIG_MODE_INFO, DISPLAYCONFIG_PATH_INFO, DISPLAYCONFIG_TARGET_DEVICE_NAME,
        QDC_ALL_PATHS,
    };
    use windows::Win32::Foundation::ERROR_SUCCESS;

    const DISPLAYCONFIG_PATH_ACTIVE_FLAG: u32 = 0x0000_0001;
    const DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL: u32 = 0xFFFF_FFFF;
    const SDC_TOPOLOGY_INTERNAL: u32 = 0x0000_0001;
    const SDC_TOPOLOGY_EXTEND: u32 = 0x0000_0004;
    const SDC_TOPOLOGY_EXTERNAL: u32 = 0x0000_0008;
    const SDC_USE_SUPPLIED_DISPLAY_CONFIG: u32 = 0x0000_0020;
    const SDC_APPLY: u32 = 0x0000_0080;
    const SDC_SAVE_TO_DATABASE: u32 = 0x0000_0200;
    const SDC_ALLOW_CHANGES: u32 = 0x0000_0400;
    const ERROR_ACCESS_DENIED_I32: i32 = 5;

    #[link(name = "user32")]
    extern "system" {
        fn SetDisplayConfig(
            num_path_array_elements: u32,
            path_array: *const c_void,
            num_mode_info_array_elements: u32,
            mode_info_array: *const c_void,
            flags: u32,
        ) -> i32;
        fn OpenInputDesktop(dw_flags: u32, f_inherit: i32, dw_desired_access: u32) -> isize;
        fn SetThreadDesktop(h_desktop: isize) -> i32;
        fn CloseDesktop(h_desktop: isize) -> i32;
    }

    /// Best-effort bind of the current thread to the live Windows input desktop (`Default` or
    /// `Winlogon`) so `SetDisplayConfig` and `ChangeDisplaySettingsExW` succeed on Lock Screen
    /// when invoked from the `NT AUTHORITY\SYSTEM` `AetherDeskSvc` service.
    pub(crate) fn bind_thread_to_input_desktop_best_effort() {
        const DF_ALLOWOTHERACCOUNTHOOK: u32 = 0x0001;
        const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
        const DESKTOP_SWITCH_AND_IO: u32 = 0x01FF;
        unsafe {
            let mut hdesk = OpenInputDesktop(DF_ALLOWOTHERACCOUNTHOOK, 0, GENERIC_ALL_ACCESS);
            if hdesk == 0 {
                hdesk = OpenInputDesktop(0, 0, DESKTOP_SWITCH_AND_IO);
            }
            if hdesk != 0 {
                let _ = SetThreadDesktop(hdesk);
                let _ = CloseDesktop(hdesk);
            }
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn WTSGetActiveConsoleSessionId() -> u32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSQueryUserToken(session_id: u32, ph_token: *mut *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ImpersonateLoggedOnUser(h_token: *mut c_void) -> i32;
        fn RevertToSelf() -> i32;
    }

    pub(crate) struct ConsoleImpersonationGuard {
        token: *mut c_void,
    }

    impl ConsoleImpersonationGuard {
        pub(crate) fn try_impersonate() -> Option<Self> {
            unsafe {
                let sid = WTSGetActiveConsoleSessionId();
                if sid == 0xFFFF_FFFF {
                    return None;
                }
                let mut token: *mut c_void = std::ptr::null_mut();
                if WTSQueryUserToken(sid, &mut token) == 0 || token.is_null() {
                    return None;
                }
                if ImpersonateLoggedOnUser(token) == 0 {
                    let _ = CloseHandle(token);
                    return None;
                }
                Some(Self { token })
            }
        }
    }

    impl Drop for ConsoleImpersonationGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RevertToSelf();
                if !self.token.is_null() {
                    let _ = CloseHandle(self.token);
                }
            }
        }
    }

    fn call_set_display_config_with_modes(
        num_paths: u32,
        paths_ptr: *const c_void,
        num_modes: u32,
        modes_ptr: *const c_void,
        flags: u32,
    ) -> i32 {
        let rc = unsafe {
            SetDisplayConfig(num_paths, paths_ptr, num_modes, modes_ptr, flags)
        };
        if rc == ERROR_ACCESS_DENIED_I32 {
            // On Lock Screen (`WinSta0\Winlogon`) under `SYSTEM`, binding to the active input
            // desktop first allows `SetDisplayConfig` directly as `SYSTEM`; if still denied on an
            // interactive desktop, fall back to impersonating the console user.
            bind_thread_to_input_desktop_best_effort();
            let rc_desk = unsafe {
                SetDisplayConfig(num_paths, paths_ptr, num_modes, modes_ptr, flags)
            };
            if rc_desk != ERROR_ACCESS_DENIED_I32 {
                return rc_desk;
            }
            if let Some(_imp) = ConsoleImpersonationGuard::try_impersonate() {
                return unsafe {
                    SetDisplayConfig(num_paths, paths_ptr, num_modes, modes_ptr, flags)
                };
            }
        }
        rc
    }

    fn call_set_display_config(
        num_paths: u32,
        paths_ptr: *const c_void,
        flags: u32,
    ) -> i32 {
        call_set_display_config_with_modes(num_paths, paths_ptr, 0, std::ptr::null(), flags)
    }

    fn is_mtt_ccd_path(path: &DISPLAYCONFIG_PATH_INFO) -> bool {
        let mut adapter_lower = String::new();
        let mut adapter = DISPLAYCONFIG_ADAPTER_NAME {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME,
                size: std::mem::size_of::<DISPLAYCONFIG_ADAPTER_NAME>() as u32,
                adapterId: path.targetInfo.adapterId,
                id: 0,
            },
            ..Default::default()
        };
        if unsafe { DisplayConfigGetDeviceInfo(&mut adapter.header) } == 0 {
            adapter_lower = utf16_cstr_to_string(&adapter.adapterDevicePath).to_ascii_lowercase();
            if adapter_lower.contains("mttvdd") {
                return true;
            }
        }

        let mut target = DISPLAYCONFIG_TARGET_DEVICE_NAME {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
                size: std::mem::size_of::<DISPLAYCONFIG_TARGET_DEVICE_NAME>() as u32,
                adapterId: path.targetInfo.adapterId,
                id: path.targetInfo.id,
            },
            ..Default::default()
        };
        if unsafe { DisplayConfigGetDeviceInfo(&mut target.header) } == 0 {
            let friendly = utf16_cstr_to_string(&target.monitorFriendlyDeviceName);
            let dev_path = utf16_cstr_to_string(&target.monitorDevicePath).to_ascii_lowercase();
            if is_vdd_device_string(&friendly)
                || dev_path.contains("mttvdd")
                || dev_path.contains("mtt1337")
            {
                return true;
            }
        }

        if adapter_lower.contains("iddsampledriver") {
            let is_third_party = THIRD_PARTY_VDD_KEYWORDS
                .iter()
                .filter(|(needle, _)| *needle != "iddsampledriver")
                .any(|(needle, _)| adapter_lower.contains(needle));
            if !is_third_party {
                return true;
            }
        }
        false
    }

    fn is_virtual_ccd_path(path: &DISPLAYCONFIG_PATH_INFO) -> bool {
        if is_mtt_ccd_path(path) {
            return true;
        }
        let mut adapter = DISPLAYCONFIG_ADAPTER_NAME {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME,
                size: std::mem::size_of::<DISPLAYCONFIG_ADAPTER_NAME>() as u32,
                adapterId: path.targetInfo.adapterId,
                id: 0,
            },
            ..Default::default()
        };
        if unsafe { DisplayConfigGetDeviceInfo(&mut adapter.header) } == 0 {
            let lower = utf16_cstr_to_string(&adapter.adapterDevicePath).to_ascii_lowercase();
            if THIRD_PARTY_VDD_KEYWORDS
                .iter()
                .any(|(needle, _)| lower.contains(needle))
            {
                return true;
            }
            if lower.contains(r"root#") && !lower.contains("basicdisplay") {
                return true;
            }
        }
        let mut target = DISPLAYCONFIG_TARGET_DEVICE_NAME {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
                size: std::mem::size_of::<DISPLAYCONFIG_TARGET_DEVICE_NAME>() as u32,
                adapterId: path.targetInfo.adapterId,
                id: path.targetInfo.id,
            },
            ..Default::default()
        };
        if unsafe { DisplayConfigGetDeviceInfo(&mut target.header) } == 0 {
            let friendly =
                utf16_cstr_to_string(&target.monitorFriendlyDeviceName).to_ascii_lowercase();
            let dev_path = utf16_cstr_to_string(&target.monitorDevicePath).to_ascii_lowercase();
            if THIRD_PARTY_VDD_KEYWORDS
                .iter()
                .any(|(needle, _)| friendly.contains(needle) || dev_path.contains(needle))
            {
                return true;
            }
        }
        false
    }

    fn is_third_party_virtual_ccd_path(path: &DISPLAYCONFIG_PATH_INFO) -> bool {
        !is_mtt_ccd_path(path) && is_virtual_ccd_path(path)
    }

    pub fn list_available_physical_ccd_targets() -> Vec<(i32, u32, u32)> {
        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        let ok = unsafe {
            GetDisplayConfigBufferSizes(QDC_ALL_PATHS, &mut path_count, &mut mode_count)
                == ERROR_SUCCESS
        };
        if !ok || path_count == 0 {
            return Vec::new();
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        let queried = unsafe {
            QueryDisplayConfig(
                QDC_ALL_PATHS,
                &mut path_count,
                paths.as_mut_ptr(),
                &mut mode_count,
                modes.as_mut_ptr(),
                None,
            ) == ERROR_SUCCESS
        };
        if !queried {
            return Vec::new();
        }
        paths.truncate(path_count as usize);
        let mut out = Vec::new();
        for p in &paths {
            if !p.targetInfo.targetAvailable.as_bool() || is_virtual_ccd_path(p) {
                continue;
            }
            let key = (
                p.targetInfo.adapterId.HighPart,
                p.targetInfo.adapterId.LowPart,
                p.targetInfo.id,
            );
            if !out.contains(&key) {
                out.push(key);
            }
        }
        out
    }

    /// Re-activates every connected real physical monitor (`targetAvailable == true`) in Windows
    /// CCD (excluding MttVDD paths) and promotes the physical monitor back to Primary `(0, 0)` so
    /// desktop apps, UAC, Winlogon, and `Ctrl+Alt+Del` always render on the real physical screen
    /// instead of black-screening onto an invisible virtual display.
    pub fn ensure_physical_display_active_and_primary() -> Option<String> {
        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        let ok = unsafe {
            GetDisplayConfigBufferSizes(QDC_ALL_PATHS, &mut path_count, &mut mode_count)
                == ERROR_SUCCESS
        };
        if ok && path_count > 0 {
            let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
            let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
            let queried = unsafe {
                QueryDisplayConfig(
                    QDC_ALL_PATHS,
                    &mut path_count,
                    paths.as_mut_ptr(),
                    &mut mode_count,
                    modes.as_mut_ptr(),
                    None,
                ) == ERROR_SUCCESS
            };
            if queried {
                paths.truncate(path_count as usize);
                modes.truncate(mode_count as usize);

                let target_key = |p: &DISPLAYCONFIG_PATH_INFO| {
                    (
                        p.targetInfo.adapterId.HighPart,
                        p.targetInfo.adapterId.LowPart,
                        p.targetInfo.id,
                    )
                };

                let mut desired: Vec<DISPLAYCONFIG_PATH_INFO> = Vec::new();
                let mut desired_was_active: Vec<bool> = Vec::new();
                let mut needs_apply = false;
                let mut has_physical_desired = false;
                let mut has_active_third_party_virtual = false;

                // Collect all available physical monitor paths (prefer already-active entries first).
                for pass_active in [true, false] {
                    for p in &paths {
                        let is_act = (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0;
                        if is_act != pass_active {
                            continue;
                        }
                        if !p.targetInfo.targetAvailable.as_bool() || is_virtual_ccd_path(p) {
                            continue;
                        }
                        if desired.iter().any(|d| target_key(d) == target_key(p)) {
                            continue;
                        }
                        if !is_act {
                            needs_apply = true;
                        }
                        has_physical_desired = true;
                        desired.push(*p);
                        desired_was_active.push(is_act);
                    }
                }

                // Preserve any already-active third-party virtual displays (e.g. UU GameViewer,
                // ToDesk, Sunlogin, Parsec, MuMu) so unloading MttVDD or reactivating a physical
                // monitor never forcibly detaches another remote software's active virtual screen.
                for p in &paths {
                    let is_act = (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0;
                    if !is_act || !is_third_party_virtual_ccd_path(p) {
                        continue;
                    }
                    if desired.iter().any(|d| target_key(d) == target_key(p)) {
                        continue;
                    }
                    has_active_third_party_virtual = true;
                    desired.push(*p);
                    desired_was_active.push(true);
                }

                let mtt_still_active = paths
                    .iter()
                    .any(|p| (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0 && is_mtt_ccd_path(p));
                if mtt_still_active && (has_physical_desired || has_active_third_party_virtual) {
                    needs_apply = true;
                }

                if !desired.is_empty() && needs_apply {
                    let mut used_sources: Vec<((i32, u32), u32)> = Vec::with_capacity(desired.len());
                    let modes_len = modes.len() as u32;
                    let mut any_kept_mode = false;
                    for (idx, p) in desired.iter_mut().enumerate() {
                        let akey = (
                            p.sourceInfo.adapterId.HighPart,
                            p.sourceInfo.adapterId.LowPart,
                        );
                        let cur_sid = p.sourceInfo.id;
                        let chosen_sid = if !used_sources.contains(&(akey, cur_sid)) {
                            cur_sid
                        } else {
                            (0u32..16)
                                .find(|&sid| !used_sources.contains(&(akey, sid)))
                                .unwrap_or(cur_sid)
                        };
                        let sid_changed = chosen_sid != cur_sid;
                        used_sources.push((akey, chosen_sid));
                        p.sourceInfo.id = chosen_sid;
                        p.flags |= DISPLAYCONFIG_PATH_ACTIVE_FLAG;

                        let src_mode_idx = unsafe { p.sourceInfo.Anonymous.modeInfoIdx };
                        let tgt_mode_idx = unsafe { p.targetInfo.Anonymous.modeInfoIdx };
                        // CRITICAL: When dropping `MttVDD` (`mtt_still_active`), the newly
                        // powered-on physical monitor was typically attached as Extended Screen 2
                        // at `(2560, 0)` while `MttVDD` held Primary `(0, 0)`. Keeping its stale
                        // non-zero source mode makes `SetDisplayConfig` fail with
                        // `ERROR_INVALID_PARAMETER (87)` (no active source at `(0, 0)`). Always
                        // invalidate `modeInfoIdx` when dropping `MttVDD` so Windows CCD cleanly
                        // anchors the physical monitor at Primary `(0, 0)`!
                        let keep_existing = !mtt_still_active
                            && desired_was_active[idx]
                            && !sid_changed
                            && src_mode_idx < modes_len
                            && (tgt_mode_idx < modes_len
                                || tgt_mode_idx == DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL);
                        if keep_existing {
                            any_kept_mode = true;
                        } else {
                            p.sourceInfo.Anonymous.modeInfoIdx =
                                DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                            p.targetInfo.Anonymous.modeInfoIdx =
                                DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                        }
                    }

                    // Persist a healthy physical-only topology back to Windows' CCD database,
                    // erasing any stale virtual-only state; when a third-party virtual display is
                    // active alongside physical monitors, apply dynamically without overwriting
                    // Windows' saved database or detaching that third-party screen.
                    let sdc_flags_persist = SDC_APPLY
                        | SDC_USE_SUPPLIED_DISPLAY_CONFIG
                        | SDC_ALLOW_CHANGES
                        | SDC_SAVE_TO_DATABASE;
                    let sdc_flags_dynamic =
                        SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES;
                    let sdc_flags_primary = if has_active_third_party_virtual {
                        sdc_flags_dynamic
                    } else {
                        sdc_flags_persist
                    };
                    let apply_paths = |paths_slice: &mut [DISPLAYCONFIG_PATH_INFO],
                                       keep_modes: bool,
                                       modes_slice: &[DISPLAYCONFIG_MODE_INFO]|
                     -> i32 {
                        if keep_modes && !modes_slice.is_empty() {
                            let r = call_set_display_config_with_modes(
                                paths_slice.len() as u32,
                                paths_slice.as_ptr() as *const c_void,
                                modes_slice.len() as u32,
                                modes_slice.as_ptr() as *const c_void,
                                sdc_flags_primary,
                            );
                            if r == 0 {
                                return 0;
                            }
                            for p in paths_slice.iter_mut() {
                                p.sourceInfo.Anonymous.modeInfoIdx =
                                    DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                                p.targetInfo.Anonymous.modeInfoIdx =
                                    DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                            }
                        }
                        let r1 = call_set_display_config(
                            paths_slice.len() as u32,
                            paths_slice.as_ptr() as *const c_void,
                            sdc_flags_primary,
                        );
                        if r1 == 0 || sdc_flags_primary == sdc_flags_dynamic {
                            return r1;
                        }
                        call_set_display_config(
                            paths_slice.len() as u32,
                            paths_slice.as_ptr() as *const c_void,
                            sdc_flags_dynamic,
                        )
                    };
                    let rc = apply_paths(&mut desired, any_kept_mode, &modes);
                    if rc == 0 {
                        tracing::info!(
                            "re-activated {} display path(s) via CCD SetDisplayConfig (dropped MttVDD={mtt_still_active}, preserved_third_party={has_active_third_party_virtual})",
                            desired.len()
                        );
                    } else {
                        tracing::warn!(
                            "CCD physical monitor reactivation returned {rc}; trying topology fallback (preserved_third_party={has_active_third_party_virtual})"
                        );
                        if has_active_third_party_virtual {
                            // Never invoke single-screen INTERNAL/EXTERNAL fallback when another
                            // remote app's virtual display is active, as that would detach it.
                            if !list_displays()
                                .iter()
                                .any(|d| d.attached && d.owner == DisplayOwner::Physical)
                            {
                                let _ = call_set_display_config(
                                    0,
                                    std::ptr::null(),
                                    SDC_TOPOLOGY_EXTEND | SDC_APPLY,
                                );
                            }
                        } else {
                            // Prefer single-screen Internal / External before Extend so we never
                            // re-entrench MttVDD as Primary Screen 1 alongside Physical Screen 2.
                            let fallback_ok = call_set_display_config(
                                0,
                                std::ptr::null(),
                                SDC_TOPOLOGY_INTERNAL | SDC_APPLY,
                            ) == 0
                                || call_set_display_config(
                                    0,
                                    std::ptr::null(),
                                    SDC_TOPOLOGY_EXTERNAL | SDC_APPLY,
                                ) == 0;
                            if !fallback_ok
                                && !list_displays()
                                    .iter()
                                    .any(|d| d.attached && d.owner == DisplayOwner::Physical)
                            {
                                let _ = call_set_display_config(
                                    0,
                                    std::ptr::null(),
                                    SDC_TOPOLOGY_EXTEND | SDC_APPLY,
                                );
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(220));
                }
            }
        }

        // Verify an attached Physical monitor exists and strictly owns Primary `(0, 0)`.
        let live = list_displays();
        let phys = live
            .iter()
            .find(|d| {
                d.attached && d.width > 0 && d.height > 0 && d.owner == DisplayOwner::Physical && d.is_primary
            })
            .or_else(|| {
                live.iter().find(|d| {
                    d.attached && d.width > 0 && d.height > 0 && d.owner == DisplayOwner::Physical
                })
            })?;
        let origin = display_origin(&phys.device_name);
        if !phys.is_primary || origin != Some((0, 0)) {
            let expected = crate::host::load_saved_host_display_profile()
                .filter(|p| {
                    p.source_device_name.is_empty()
                        || p.source_device_name.eq_ignore_ascii_case(&phys.device_name)
                })
                .map(|p| p.resolution())
                .or_else(|| registry_saved_mode(&phys.device_name))
                .unwrap_or_else(|| {
                    VddResolution::clamped(phys.width, phys.height, phys.refresh_hz.max(60))
                });
            let _ = restore_display_mode_and_primary(&phys.device_name, expected, true);
        }
        Some(phys.device_name.clone())
    }

    pub fn ensure_extend_topology() -> bool {
        call_set_display_config(0, std::ptr::null(), SDC_TOPOLOGY_EXTEND | SDC_APPLY) == 0
    }

    pub fn capture_active_ccd_targets() -> Vec<(i32, u32, u32, bool)> {
        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        let ok = unsafe {
            GetDisplayConfigBufferSizes(QDC_ALL_PATHS, &mut path_count, &mut mode_count)
                == ERROR_SUCCESS
        };
        if !ok || path_count == 0 {
            return Vec::new();
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        let queried = unsafe {
            QueryDisplayConfig(
                QDC_ALL_PATHS,
                &mut path_count,
                paths.as_mut_ptr(),
                &mut mode_count,
                modes.as_mut_ptr(),
                None,
            ) == ERROR_SUCCESS
        };
        if !queried {
            return Vec::new();
        }
        paths.truncate(path_count as usize);
        let mut out = Vec::new();
        for p in &paths {
            if (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0 {
                let key = (
                    p.targetInfo.adapterId.HighPart,
                    p.targetInfo.adapterId.LowPart,
                    p.targetInfo.id,
                    is_mtt_ccd_path(p),
                );
                if !out.iter().any(|&(h, l, id, _)| (h, l, id) == (key.0, key.1, key.2)) {
                    out.push(key);
                }
            }
        }
        out
    }

    /// Ensures every pre-existing non-MTT display target from `snap` stays ACTIVE alongside
    /// `target_mtt_count` distinct `MttVDD` targets in **Extend** topology (unique `sourceInfo.id`
    /// per adapter), recovering automatically if Windows PnP tried to replace Screen 1 with
    /// "Second screen only" or leave Screen 2 detached in "PC screen only".
    pub fn ensure_preserved_extend_in_ccd(
        snap: &PreTopologySnapshot,
        target_mtt_count: u32,
    ) -> bool {
        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        let ok = unsafe {
            GetDisplayConfigBufferSizes(QDC_ALL_PATHS, &mut path_count, &mut mode_count)
                == ERROR_SUCCESS
        };
        if !ok || path_count == 0 {
            return target_mtt_count > 0 && ensure_extend_topology();
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        let queried = unsafe {
            QueryDisplayConfig(
                QDC_ALL_PATHS,
                &mut path_count,
                paths.as_mut_ptr(),
                &mut mode_count,
                modes.as_mut_ptr(),
                None,
            ) == ERROR_SUCCESS
        };
        if !queried {
            return target_mtt_count > 0 && ensure_extend_topology();
        }
        paths.truncate(path_count as usize);
        modes.truncate(mode_count as usize);

        let target_key = |p: &DISPLAYCONFIG_PATH_INFO| {
            (
                p.targetInfo.adapterId.HighPart,
                p.targetInfo.adapterId.LowPart,
                p.targetInfo.id,
            )
        };

        let need_mtt = target_mtt_count as usize;
        let mut desired: Vec<DISPLAYCONFIG_PATH_INFO> = Vec::new();
        let mut desired_was_active: Vec<bool> = Vec::new();
        let mut all_already_active = true;
        let mut mtt_added = 0usize;

        // 1. Preserve EVERY pre-existing display target from `snap` (Screen 1 — whether Physical,
        //    third-party virtual like UU GameViewer, or pre-existing MttVDD Screen 1 when
        //    `need_mtt > 0`) in original order with its exact mode indices intact!
        for &(ah, al, tid, was_mtt) in &snap.active_ccd_targets {
            if was_mtt && mtt_added >= need_mtt {
                continue;
            }
            let found = paths
                .iter()
                .copied()
                .find(|p| {
                    (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0
                        && target_key(p) == (ah, al, tid)
                })
                .or_else(|| {
                    paths
                        .iter()
                        .copied()
                        .find(|p| target_key(p) == (ah, al, tid))
                });
            if let Some(p) = found {
                let is_act = (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0;
                if !is_act {
                    all_already_active = false;
                }
                if !desired.iter().any(|d| target_key(d) == target_key(&p)) {
                    desired.push(p);
                    desired_was_active.push(is_act);
                    if was_mtt || is_mtt_ccd_path(&p) {
                        mtt_added += 1;
                    }
                }
            }
        }

        // 2. Keep any other currently active non-MTT paths not already in `desired`.
        for p in &paths {
            if (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0
                && !is_mtt_ccd_path(p)
                && !desired.iter().any(|d| target_key(d) == target_key(p))
            {
                desired.push(*p);
                desired_was_active.push(true);
            }
        }

        // 3. Attach remaining `target_mtt_count` distinct MttVDD targets (preserving active ones
        //    first, then available hot-plugged targets, then remaining MttVDD targets).
        let active_mtt_now = paths
            .iter()
            .filter(|p| (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0 && is_mtt_ccd_path(p))
            .count();
        if active_mtt_now != need_mtt {
            all_already_active = false;
        }
        if mtt_added < need_mtt {
            for pass in 0..3 {
                for p in &paths {
                    if mtt_added >= need_mtt {
                        break;
                    }
                    let is_act = (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0;
                    let is_avail = p.targetInfo.targetAvailable.as_bool();
                    let pass_match = match pass {
                        0 => is_act,
                        1 => !is_act && is_avail,
                        _ => !is_act && !is_avail,
                    };
                    if !pass_match || !is_mtt_ccd_path(p) {
                        continue;
                    }
                    if desired.iter().any(|d| target_key(d) == target_key(p)) {
                        continue;
                    }
                    if !is_act {
                        all_already_active = false;
                    }
                    desired.push(*p);
                    desired_was_active.push(is_act);
                    mtt_added += 1;
                }
            }
            if mtt_added < need_mtt {
                all_already_active = false;
            }
        }

        if desired.is_empty() {
            return false;
        }

        // Check whether any two desired paths on the same adapter collide on `sourceInfo.id` (Clone).
        let mut has_same_adapter_source_collision = false;
        for i in 0..desired.len() {
            for j in (i + 1)..desired.len() {
                let ai = (
                    desired[i].sourceInfo.adapterId.HighPart,
                    desired[i].sourceInfo.adapterId.LowPart,
                );
                let aj = (
                    desired[j].sourceInfo.adapterId.HighPart,
                    desired[j].sourceInfo.adapterId.LowPart,
                );
                if ai == aj && desired[i].sourceInfo.id == desired[j].sourceInfo.id {
                    has_same_adapter_source_collision = true;
                }
            }
        }

        if all_already_active && !has_same_adapter_source_collision {
            return true;
        }

        // Assign distinct `sourceInfo.id` per source adapter so multi-head outputs extend instead of
        // cloning. CRITICAL: preserve existing `modeInfoIdx` (resolution + refresh + (0,0) origin)
        // on EVERY already-active Screen 1 path so Windows CCD NEVER resets Screen 1 to 1280x720 or
        // swaps Primary onto Screen 2! Only newly activated / reassigned paths use INVALID modeIdx.
        let mut used_sources: Vec<((i32, u32), u32)> = Vec::with_capacity(desired.len());
        let mut any_kept_mode = false;
        let modes_len = modes.len() as u32;
        for (idx, p) in desired.iter_mut().enumerate() {
            let akey = (
                p.sourceInfo.adapterId.HighPart,
                p.sourceInfo.adapterId.LowPart,
            );
            let cur_sid = p.sourceInfo.id;
            let chosen_sid = if !used_sources.contains(&(akey, cur_sid)) {
                cur_sid
            } else {
                (0u32..16)
                    .find(|&sid| !used_sources.contains(&(akey, sid)))
                    .unwrap_or(cur_sid)
            };
            let sid_changed = chosen_sid != cur_sid;
            used_sources.push((akey, chosen_sid));
            p.sourceInfo.id = chosen_sid;
            p.flags |= DISPLAYCONFIG_PATH_ACTIVE_FLAG;

            let src_mode_idx = unsafe { p.sourceInfo.Anonymous.modeInfoIdx };
            let tgt_mode_idx = unsafe { p.targetInfo.Anonymous.modeInfoIdx };
            let keep_existing_mode = desired_was_active[idx]
                && !sid_changed
                && src_mode_idx < modes_len
                && (tgt_mode_idx < modes_len
                    || tgt_mode_idx == DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL);
            if keep_existing_mode {
                any_kept_mode = true;
            } else {
                p.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                p.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
            }
        }

        // Only persist back to Windows' CCD database when shrinking MttVDD back to 0 (restoring
        // real displays); temporary virtual-screen layouts must NEVER overwrite the OS database.
        let mut sdc_flags = SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES;
        if target_mtt_count == 0 {
            sdc_flags |= SDC_SAVE_TO_DATABASE;
        }
        let rc = if any_kept_mode && !modes.is_empty() {
            let r = call_set_display_config_with_modes(
                desired.len() as u32,
                desired.as_ptr() as *const c_void,
                modes.len() as u32,
                modes.as_ptr() as *const c_void,
                sdc_flags,
            );
            if r != 0 {
                tracing::debug!(
                    "CCD mode-preserving SetDisplayConfig returned {r}; retrying with fresh CCD mode solve"
                );
                for p in &mut desired {
                    p.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                    p.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                }
                call_set_display_config(
                    desired.len() as u32,
                    desired.as_ptr() as *const c_void,
                    sdc_flags,
                )
            } else {
                0
            }
        } else {
            call_set_display_config(
                desired.len() as u32,
                desired.as_ptr() as *const c_void,
                sdc_flags,
            )
        };
        if rc == 0 {
            tracing::info!(
                "enforced multi-screen preserved Extend topology via CCD SetDisplayConfig (active_paths={}, mtt_target={target_mtt_count}, preserved_modes={any_kept_mode})",
                desired.len()
            );
            return true;
        }
        tracing::debug!("CCD preserved-extend SetDisplayConfig returned {rc}");
        false
    }

    pub fn activate_vdd_in_ccd(extend_with_existing: bool) -> bool {
        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        let ok = unsafe {
            GetDisplayConfigBufferSizes(QDC_ALL_PATHS, &mut path_count, &mut mode_count)
                == ERROR_SUCCESS
        };
        if !ok || path_count == 0 {
            return extend_with_existing && ensure_extend_topology();
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        let queried = unsafe {
            QueryDisplayConfig(
                QDC_ALL_PATHS,
                &mut path_count,
                paths.as_mut_ptr(),
                &mut mode_count,
                modes.as_mut_ptr(),
                None,
            ) == ERROR_SUCCESS
        };
        if !queried {
            return extend_with_existing && ensure_extend_topology();
        }
        paths.truncate(path_count as usize);
        modes.truncate(mode_count as usize);

        let active_paths: Vec<DISPLAYCONFIG_PATH_INFO> = paths
            .iter()
            .copied()
            .filter(|p| (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0)
            .collect();

        if active_paths.iter().any(is_mtt_ccd_path) {
            return true;
        }

        // Prefer an inactive MTT VDD target that reports `targetAvailable == true`.
        let candidate = paths
            .iter()
            .copied()
            .find(|p| {
                (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) == 0
                    && p.targetInfo.targetAvailable.as_bool()
                    && is_mtt_ccd_path(p)
            })
            .or_else(|| {
                paths.iter().copied().find(|p| {
                    (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) == 0 && is_mtt_ccd_path(p)
                })
            });

        if let Some(mut vdd_path) = candidate {
            let adapter_key = (
                vdd_path.sourceInfo.adapterId.HighPart,
                vdd_path.sourceInfo.adapterId.LowPart,
            );
            let mut desired: Vec<DISPLAYCONFIG_PATH_INFO> = if extend_with_existing {
                active_paths
            } else {
                Vec::new()
            };
            let free_source_id = (0u32..16)
                .find(|&sid| {
                    !desired.iter().any(|p| {
                        (
                            p.sourceInfo.adapterId.HighPart,
                            p.sourceInfo.adapterId.LowPart,
                        ) == adapter_key
                            && p.sourceInfo.id == sid
                    })
                })
                .unwrap_or(vdd_path.sourceInfo.id);

            vdd_path.sourceInfo.id = free_source_id;
            vdd_path.flags |= DISPLAYCONFIG_PATH_ACTIVE_FLAG;
            vdd_path.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
            vdd_path.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
            desired.push(vdd_path);

            // NEVER pass `SDC_SAVE_TO_DATABASE` when activating a temporary session virtual display:
            // persisting a virtual-only layout into Windows' CCD topology DB causes Windows to keep
            // the physical monitor detached or secondary when the user later powers the monitor on!
            let sdc_flags = SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES;
            let rc = if extend_with_existing && !modes.is_empty() {
                let r = call_set_display_config_with_modes(
                    desired.len() as u32,
                    desired.as_ptr() as *const c_void,
                    modes.len() as u32,
                    modes.as_ptr() as *const c_void,
                    sdc_flags,
                );
                if r != 0 {
                    for p in &mut desired {
                        p.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                        p.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                    }
                    call_set_display_config(
                        desired.len() as u32,
                        desired.as_ptr() as *const c_void,
                        sdc_flags,
                    )
                } else {
                    0
                }
            } else {
                for p in &mut desired {
                    p.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                    p.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                }
                call_set_display_config(
                    desired.len() as u32,
                    desired.as_ptr() as *const c_void,
                    sdc_flags,
                )
            };
            if rc == 0 {
                tracing::info!(
                    "activated unattached MttVDD target via CCD SetDisplayConfig (paths={})",
                    desired.len()
                );
                return true;
            }
            tracing::debug!("CCD explicit MttVDD path activation returned {rc}; falling back");
        }

        if extend_with_existing {
            ensure_extend_topology()
        } else {
            false
        }
    }

    /// Checks whether another remote software's virtual display driver (e.g. UU GameViewer,
    /// MuMu, ToDesk, Sunlogin, Parsec, DeskIn) already exposes a ready virtual monitor target
    /// (`targetAvailable == true`) in Windows CCD and activates it dynamically (without saving to
    /// Windows' CCD topology DB) so AetherDesk can reuse it directly instead of creating a
    /// conflicting `MttVDD` display.
    pub fn activate_existing_third_party_virtual_in_ccd(
        extend_with_existing: bool,
    ) -> Option<VddDisplayInfo> {
        // Fast path: already attached in GDI.
        if let Some(live) = list_displays().into_iter().find(|d| {
            d.attached && d.width > 0 && d.height > 0 && d.owner.is_third_party_virtual()
        }) {
            return Some(live.to_vdd_info());
        }

        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        let ok = unsafe {
            GetDisplayConfigBufferSizes(QDC_ALL_PATHS, &mut path_count, &mut mode_count)
                == ERROR_SUCCESS
        };
        if !ok || path_count == 0 {
            return None;
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        let queried = unsafe {
            QueryDisplayConfig(
                QDC_ALL_PATHS,
                &mut path_count,
                paths.as_mut_ptr(),
                &mut mode_count,
                modes.as_mut_ptr(),
                None,
            ) == ERROR_SUCCESS
        };
        if !queried {
            return None;
        }
        paths.truncate(path_count as usize);
        modes.truncate(mode_count as usize);

        // Strictly require `targetAvailable == true` so idle/unplugged third-party adapters that
        // currently have 0 virtual monitors are skipped cleanly.
        let mut candidate = paths.iter().copied().find(|p| {
            (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) == 0
                && p.targetInfo.targetAvailable.as_bool()
                && is_third_party_virtual_ccd_path(p)
        })?;

        let active_paths: Vec<DISPLAYCONFIG_PATH_INFO> = paths
            .iter()
            .copied()
            .filter(|p| (p.flags & DISPLAYCONFIG_PATH_ACTIVE_FLAG) != 0)
            .collect();
        let adapter_key = (
            candidate.sourceInfo.adapterId.HighPart,
            candidate.sourceInfo.adapterId.LowPart,
        );
        let mut desired: Vec<DISPLAYCONFIG_PATH_INFO> = if extend_with_existing {
            active_paths
        } else {
            Vec::new()
        };
        let free_source_id = (0u32..16)
            .find(|&sid| {
                !desired.iter().any(|p| {
                    (
                        p.sourceInfo.adapterId.HighPart,
                        p.sourceInfo.adapterId.LowPart,
                    ) == adapter_key
                        && p.sourceInfo.id == sid
                })
            })
            .unwrap_or(candidate.sourceInfo.id);

        candidate.sourceInfo.id = free_source_id;
        candidate.flags |= DISPLAYCONFIG_PATH_ACTIVE_FLAG;
        candidate.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
        candidate.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
        desired.push(candidate);

        let sdc_flags = SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES;
        let rc = if extend_with_existing && !modes.is_empty() {
            let r = call_set_display_config_with_modes(
                desired.len() as u32,
                desired.as_ptr() as *const c_void,
                modes.len() as u32,
                modes.as_ptr() as *const c_void,
                sdc_flags,
            );
            if r != 0 {
                for p in &mut desired {
                    p.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                    p.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                }
                call_set_display_config(
                    desired.len() as u32,
                    desired.as_ptr() as *const c_void,
                    sdc_flags,
                )
            } else {
                0
            }
        } else {
            for p in &mut desired {
                p.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                p.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
            }
            call_set_display_config(
                desired.len() as u32,
                desired.as_ptr() as *const c_void,
                sdc_flags,
            )
        };
        if rc != 0 {
            tracing::debug!(
                "CCD activation of existing third-party virtual target returned {rc}; will fall back"
            );
            return None;
        }

        for _ in 0..6 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if let Some(found) = list_displays().into_iter().find(|d| {
                d.attached && d.width > 0 && d.height > 0 && d.owner.is_third_party_virtual()
            }) {
                tracing::info!(
                    "activated existing third-party virtual display {} ({}, {}x{}@{}Hz) via CCD",
                    found.device_name,
                    found.device_string,
                    found.width,
                    found.height,
                    found.refresh_hz
                );
                return Some(found.to_vdd_info());
            }
        }
        None
    }
}

#[cfg(target_os = "windows")]
pub(crate) use win_ccd::ConsoleImpersonationGuard;

/// Lists all currently connected real physical monitor targets reporting `targetAvailable == true`
/// in Windows CCD (`QDC_ALL_PATHS`), even if Windows has not attached them to the desktop yet.
#[cfg(target_os = "windows")]
pub fn list_available_physical_ccd_targets() -> Vec<(i32, u32, u32)> {
    win_ccd::list_available_physical_ccd_targets()
}

#[cfg(not(target_os = "windows"))]
pub fn list_available_physical_ccd_targets() -> Vec<(i32, u32, u32)> {
    Vec::new()
}

/// Ensures every connected real physical monitor is ACTIVE in Windows CCD (excluding MttVDD) and
/// owns Primary `(0, 0)` so Windows desktop, UAC, Winlogon, and `Ctrl+Alt+Del` never render onto
/// an invisible virtual screen. Returns the active physical GDI device name when present.
#[cfg(target_os = "windows")]
pub fn ensure_physical_display_active_and_primary() -> Option<String> {
    win_ccd::ensure_physical_display_active_and_primary()
}

#[cfg(target_os = "macos")]
pub fn ensure_physical_display_active_and_primary() -> Option<String> {
    crate::macos::ensure_physical_display_primary()
}

#[cfg(target_os = "linux")]
pub fn ensure_physical_display_active_and_primary() -> Option<String> {
    crate::niri::ensure_physical_output_awake()
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
pub fn ensure_physical_display_active_and_primary() -> Option<String> {
    list_displays()
        .into_iter()
        .find(|d| d.attached && d.width > 0 && d.height > 0 && d.owner == DisplayOwner::Physical)
        .map(|d| d.device_name)
}

/// While an extended virtual screen (`+ 虚拟屏`) coexists with a real physical monitor, verifies
/// that the physical monitor still owns Primary `(0, 0)` (preventing `Ctrl+Alt+Del` black screen).
pub fn ensure_physical_primary_if_present() -> bool {
    let live = list_displays();
    let Some(phys) = live
        .iter()
        .find(|d| d.attached && d.width > 0 && d.height > 0 && d.owner == DisplayOwner::Physical)
    else {
        return false;
    };
    let mtt_stole_primary = live
        .iter()
        .any(|d| d.attached && d.owner == DisplayOwner::Mtt && d.is_primary);
    if phys.is_primary && !mtt_stole_primary {
        return true;
    }
    let expected = VddResolution::clamped(phys.width, phys.height, phys.refresh_hz.max(60));
    restore_display_mode_and_primary(&phys.device_name, expected, true)
}

/// Switches multi-monitor Windows desktop topology to **Extend** (`SDC_TOPOLOGY_EXTEND | SDC_APPLY`)
/// so a newly hot-plugged second virtual display is never trapped in `PC screen only` (detached)
/// or `Duplicate` (resolution-locked to a 1080p physical screen).
#[cfg(target_os = "windows")]
pub fn ensure_extend_topology() -> bool {
    win_ccd::ensure_extend_topology()
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_extend_topology() -> bool {
    false
}

/// Explicitly activates an unattached `MttVDD` display target via Windows CCD (`QDC_ALL_PATHS` ->
/// `SetDisplayConfig`), retrying with active console user impersonation if called from `SYSTEM`.
#[cfg(target_os = "windows")]
pub fn activate_vdd_in_ccd(extend_with_existing: bool) -> bool {
    win_ccd::activate_vdd_in_ccd(extend_with_existing)
}

#[cfg(not(target_os = "windows"))]
pub fn activate_vdd_in_ccd(_extend_with_existing: bool) -> bool {
    false
}

/// If another remote software's virtual display already exposes a ready CCD target
/// (`targetAvailable == true`), activates and returns it so AetherDesk reuses the existing virtual
/// screen instead of creating a conflicting `MttVDD` display.
#[cfg(target_os = "windows")]
pub fn activate_existing_third_party_virtual_in_ccd(
    extend_with_existing: bool,
) -> Option<VddDisplayInfo> {
    win_ccd::activate_existing_third_party_virtual_in_ccd(extend_with_existing)
}

#[cfg(not(target_os = "windows"))]
pub fn activate_existing_third_party_virtual_in_ccd(
    _extend_with_existing: bool,
) -> Option<VddDisplayInfo> {
    None
}

/// Returns an already-attached virtual display (another remote software's virtual display such as
/// UU GameViewer / MuMu / ToDesk / Oray / Parsec / DeskIn, or an already-active `MttVDD`) so
/// AetherDesk can reuse it directly instead of creating a conflicting virtual display.
///
/// Preference order among attached virtual displays (`width > 0 && height > 0`):
/// 1. A virtual display different from `prefer_different_from` (preferring third-party virtual
///    screens over `MttVDD`, and non-primary before primary so Screen 1 stays undisturbed).
/// 2. Any attached virtual display (including `prefer_different_from` itself when the caller is
///    already streaming an existing virtual screen and requests "+ 虚拟屏").
pub fn find_existing_virtual_display(
    displays: &[DisplayEntry],
    prefer_different_from: Option<&str>,
) -> Option<DisplayEntry> {
    let virtuals: Vec<&DisplayEntry> = displays
        .iter()
        .filter(|d| d.attached && d.width > 0 && d.height > 0 && d.owner.is_virtual())
        .collect();
    if virtuals.is_empty() {
        return None;
    }
    let is_diff = |d: &&DisplayEntry| {
        prefer_different_from.is_none_or(|cur| !d.device_name.eq_ignore_ascii_case(cur))
    };
    let pick_best = |pool: &[&DisplayEntry]| -> Option<DisplayEntry> {
        pool.iter()
            .copied()
            .find(|d| d.owner.is_third_party_virtual() && !d.is_primary)
            .or_else(|| pool.iter().copied().find(|d| d.owner.is_third_party_virtual()))
            .or_else(|| pool.iter().copied().find(|d| !d.is_primary))
            .or_else(|| pool.first().copied())
            .cloned()
    };
    let different: Vec<&DisplayEntry> = virtuals.iter().copied().filter(is_diff).collect();
    if !different.is_empty() {
        return pick_best(&different);
    }
    pick_best(&virtuals)
}

/// Preserves all pre-existing Screen 1 targets in `snap` while activating `target_mtt_count`
/// `MttVDD` virtual displays in **Extend** mode.
#[cfg(target_os = "windows")]
pub fn ensure_preserved_extend_in_ccd(snap: &PreTopologySnapshot, target_mtt_count: u32) -> bool {
    win_ccd::ensure_preserved_extend_in_ccd(snap, target_mtt_count)
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_preserved_extend_in_ccd(_snap: &PreTopologySnapshot, _target_mtt_count: u32) -> bool {
    false
}

/// Lists all currently attached `Virtual-Display-Driver` (`root\mttvdd`) displays.
pub fn list_vdd_displays() -> Vec<VddDisplayInfo> {
    list_displays()
        .iter()
        .filter(|d| d.attached && d.owner == DisplayOwner::Mtt)
        .map(DisplayEntry::to_vdd_info)
        .collect()
}

/// Lists every display mode `device_name` currently advertises to Windows.
#[cfg(target_os = "windows")]
pub fn list_supported_modes(device_name: &str) -> Vec<VddResolution> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        EnumDisplaySettingsExW, DEVMODEW, ENUM_DISPLAY_SETTINGS_FLAGS, ENUM_DISPLAY_SETTINGS_MODE,
    };

    let wide_name: Vec<u16> = device_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out: Vec<VddResolution> = Vec::new();
    let mut mode_idx = 0u32;
    loop {
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe {
            EnumDisplaySettingsExW(
                PCWSTR(wide_name.as_ptr()),
                ENUM_DISPLAY_SETTINGS_MODE(mode_idx),
                &mut dm,
                ENUM_DISPLAY_SETTINGS_FLAGS(0),
            )
        }
        .as_bool();
        if !ok {
            break;
        }
        mode_idx += 1;
        let m = VddResolution {
            width: dm.dmPelsWidth,
            height: dm.dmPelsHeight,
            refresh_hz: dm.dmDisplayFrequency,
        };
        if m.width > 0 && m.height > 0 && !out.contains(&m) {
            out.push(m);
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
pub fn list_supported_modes(_device_name: &str) -> Vec<VddResolution> {
    Vec::new()
}

/// Picks the advertised mode closest to `requested`: exact match first, then same aspect ratio
/// (within 3%), then nearest pixel area (log scale), then nearest refresh rate.
///
/// Example: `1574x886` snaps to `1600x900`, `4096x2304` snaps to `3840x2160`.
pub fn pick_nearest_mode(modes: &[VddResolution], requested: VddResolution) -> Option<VddResolution> {
    if requested.width == 0 || requested.height == 0 {
        return None;
    }
    let req_ar = f64::from(requested.width) / f64::from(requested.height);
    let req_area = f64::from(requested.width) * f64::from(requested.height);
    modes
        .iter()
        .copied()
        .filter(|m| m.width > 0 && m.height > 0)
        .min_by(|a, b| {
            let key = |m: &VddResolution| {
                let exact_dims = m.width == requested.width && m.height == requested.height;
                let ar = f64::from(m.width) / f64::from(m.height);
                let ar_off = ((ar - req_ar) / req_ar).abs() > 0.03;
                let area = f64::from(m.width) * f64::from(m.height);
                let area_diff = (area / req_area).ln().abs();
                let hz_diff = m.refresh_hz.abs_diff(requested.refresh_hz);
                (!exact_dims, ar_off, area_diff, hz_diff)
            };
            let (ea, aa, da, ha) = key(a);
            let (eb, ab, db, hb) = key(b);
            ea.cmp(&eb)
                .then(aa.cmp(&ab))
                .then(da.partial_cmp(&db).unwrap_or(std::cmp::Ordering::Equal))
                .then(ha.cmp(&hb))
        })
}

/// Snaps `requested` to the closest mode `device_name` actually supports (no driver reload).
pub fn snap_to_supported_mode(device_name: &str, requested: VddResolution) -> Option<VddResolution> {
    pick_nearest_mode(&list_supported_modes(device_name), requested)
}

/// Applies `mode` AND an optional desktop Extend position `(extend_x, 0)` to `device_name` via
/// `ChangeDisplaySettingsExW`, breaking any cross-adapter `(0, 0)` Duplicate/Clone lock without
/// modifying Screen 1.
#[cfg(target_os = "windows")]
pub fn apply_extended_display_mode(
    device_name: &str,
    mode: VddResolution,
    extend_x: Option<i32>,
) -> Result<(), VddError> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        ChangeDisplaySettingsExW, EnumDisplaySettingsExW, CDS_NORESET, CDS_TYPE,
        CDS_UPDATEREGISTRY, DEVMODEW, DISP_CHANGE_SUCCESSFUL, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT,
        DM_PELSWIDTH, DM_POSITION, ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_FLAGS,
    };

    // When invoked from `AetherDeskSvc` (`NT AUTHORITY\SYSTEM`), impersonate the logged-in console
    // user first so `ChangeDisplaySettingsExW(..., CDS_UPDATEREGISTRY)` updates the user's real
    // desktop mode; on Windows Lock Screen (`WinSta0\Winlogon`), impersonating a non-SYSTEM user
    // can fail, so drop impersonation and retry as `SYSTEM` on the active input desktop.
    let mut imp = ConsoleImpersonationGuard::try_impersonate();

    if let Some(pos_x) = extend_x {
        let wide_name: Vec<u16> = device_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let try_apply_extend = |wide_name: &[u16]| -> bool {
            let mut dm = DEVMODEW {
                dmSize: std::mem::size_of::<DEVMODEW>() as u16,
                ..Default::default()
            };
            let ok = unsafe {
                EnumDisplaySettingsExW(
                    PCWSTR(wide_name.as_ptr()),
                    ENUM_CURRENT_SETTINGS,
                    &mut dm,
                    ENUM_DISPLAY_SETTINGS_FLAGS(0),
                )
            }
            .as_bool();
            if !ok {
                return false;
            }
            dm.Anonymous1.Anonymous2.dmPosition.x = pos_x;
            dm.Anonymous1.Anonymous2.dmPosition.y = 0;
            dm.dmPelsWidth = mode.width;
            dm.dmPelsHeight = mode.height;
            dm.dmDisplayFrequency = mode.refresh_hz;
            dm.dmFields = DM_POSITION | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;

            let staged = unsafe {
                ChangeDisplaySettingsExW(
                    PCWSTR(wide_name.as_ptr()),
                    Some(&dm),
                    None,
                    CDS_UPDATEREGISTRY | CDS_NORESET,
                    None,
                )
            };
            if staged == DISP_CHANGE_SUCCESSFUL {
                let committed = unsafe {
                    ChangeDisplaySettingsExW(PCWSTR::null(), None, None, CDS_TYPE(0), None)
                };
                if committed == DISP_CHANGE_SUCCESSFUL {
                    return true;
                }
            }

            let direct = unsafe {
                ChangeDisplaySettingsExW(
                    PCWSTR(wide_name.as_ptr()),
                    Some(&dm),
                    None,
                    CDS_UPDATEREGISTRY,
                    None,
                )
            };
            if direct == DISP_CHANGE_SUCCESSFUL {
                return true;
            }
            let dynamic = unsafe {
                ChangeDisplaySettingsExW(
                    PCWSTR(wide_name.as_ptr()),
                    Some(&dm),
                    None,
                    CDS_TYPE(0),
                    None,
                )
            };
            dynamic == DISP_CHANGE_SUCCESSFUL
        };

        if try_apply_extend(&wide_name) {
            return Ok(());
        }
        if imp.take().is_some() {
            win_ccd::bind_thread_to_input_desktop_best_effort();
            if try_apply_extend(&wide_name) {
                return Ok(());
            }
            return apply_display_mode(device_name, mode);
        }
    }
    drop(imp);
    apply_display_mode(device_name, mode)
}

#[cfg(not(target_os = "windows"))]
pub fn apply_extended_display_mode(
    device_name: &str,
    mode: VddResolution,
    _extend_x: Option<i32>,
) -> Result<(), VddError> {
    apply_display_mode(device_name, mode)
}

/// Applies `mode` to `device_name` via `ChangeDisplaySettingsExW`.
#[cfg(target_os = "windows")]
pub fn apply_display_mode(device_name: &str, mode: VddResolution) -> Result<(), VddError> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        ChangeDisplaySettingsExW, EnumDisplaySettingsExW, CDS_TYPE, CDS_UPDATEREGISTRY, DEVMODEW,
        DISP_CHANGE_SUCCESSFUL, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT, DM_PELSWIDTH,
        ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_FLAGS,
    };

    let mut imp = ConsoleImpersonationGuard::try_impersonate();

    let wide_name: Vec<u16> = device_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let try_apply_mode = |wide_name: &[u16]| -> Result<(), String> {
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe {
            EnumDisplaySettingsExW(
                PCWSTR(wide_name.as_ptr()),
                ENUM_CURRENT_SETTINGS,
                &mut dm,
                ENUM_DISPLAY_SETTINGS_FLAGS(0),
            )
        }
        .as_bool();
        if !ok {
            return Err(format!("EnumDisplaySettingsExW failed for {device_name}"));
        }

        dm.dmPelsWidth = mode.width;
        dm.dmPelsHeight = mode.height;
        dm.dmDisplayFrequency = mode.refresh_hz;
        dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;

        let res = unsafe {
            ChangeDisplaySettingsExW(
                PCWSTR(wide_name.as_ptr()),
                Some(&dm),
                None,
                CDS_UPDATEREGISTRY,
                None,
            )
        };
        if res == DISP_CHANGE_SUCCESSFUL {
            return Ok(());
        }

        dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
        let res2 = unsafe {
            ChangeDisplaySettingsExW(
                PCWSTR(wide_name.as_ptr()),
                Some(&dm),
                None,
                CDS_UPDATEREGISTRY,
                None,
            )
        };
        if res2 == DISP_CHANGE_SUCCESSFUL {
            return Ok(());
        }

        let res3 = unsafe {
            ChangeDisplaySettingsExW(
                PCWSTR(wide_name.as_ptr()),
                Some(&dm),
                None,
                CDS_TYPE(0),
                None,
            )
        };
        if res3 == DISP_CHANGE_SUCCESSFUL {
            return Ok(());
        }

        Err(format!(
            "ChangeDisplaySettingsExW({device_name}, {mode}) returned {:?}",
            res2
        ))
    };

    match try_apply_mode(&wide_name) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if imp.take().is_some() {
                // On Lock Screen (`WinSta0\Winlogon`), impersonating the non-SYSTEM user fails
                // `ChangeDisplaySettingsExW`; revert to `SYSTEM`, bind to the active input desktop,
                // and retry so monitor-off MttVDD takes full 2K/4K resolution immediately.
                win_ccd::bind_thread_to_input_desktop_best_effort();
                if try_apply_mode(&wide_name).is_ok() {
                    return Ok(());
                }
            }
            Err(VddError::DisplayModeFailed(first_err))
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn apply_display_mode(_device_name: &str, _mode: VddResolution) -> Result<(), VddError> {
    Err(VddError::UnsupportedPlatform)
}

/// Ensures `device_name` (Screen 1) still matches `expected_mode` and — when `must_be_primary`
/// is true — still owns Primary `(0, 0)` origin. Strict no-op (zero Win32 calls, zero flicker)
/// whenever Screen 1 is already intact; restores Screen 1 immediately if Windows CCD/PnP dropped
/// it to `1280x720` or swapped Primary onto a newly hot-plugged virtual monitor.
#[cfg(target_os = "windows")]
pub fn restore_display_mode_and_primary(
    device_name: &str,
    expected_mode: VddResolution,
    must_be_primary: bool,
) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        ChangeDisplaySettingsExW, EnumDisplaySettingsExW, CDS_NORESET, CDS_TYPE,
        CDS_UPDATEREGISTRY, DEVMODEW, DISP_CHANGE_SUCCESSFUL, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT,
        DM_PELSWIDTH, DM_POSITION, ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_FLAGS,
    };

    const CDS_SET_PRIMARY_FLAG: CDS_TYPE = CDS_TYPE(0x0000_0010);

    let mut imp = ConsoleImpersonationGuard::try_impersonate();

    let live = list_displays();
    let Some(entry) = live
        .iter()
        .find(|d| d.attached && d.device_name.eq_ignore_ascii_case(device_name))
    else {
        return false;
    };
    let origin = display_origin(device_name);
    let mode_ok = entry.width == expected_mode.width
        && entry.height == expected_mode.height
        && (expected_mode.refresh_hz == 0 || entry.refresh_hz == expected_mode.refresh_hz);
    let primary_ok = !must_be_primary || (entry.is_primary && origin == Some((0, 0)));
    if mode_ok && primary_ok {
        return true;
    }

    let target = snap_to_supported_mode(device_name, expected_mode).unwrap_or(expected_mode);
    tracing::warn!(
        "Screen 1 ({device_name}) altered by Windows/PnP (live={}x{}@{}Hz primary={} origin={origin:?}); restoring {} (primary={must_be_primary})",
        entry.width,
        entry.height,
        entry.refresh_hz,
        entry.is_primary,
        target
    );

    let try_promote_primary = |persist_reg: bool| -> bool {
        let base_flags = if persist_reg {
            CDS_UPDATEREGISTRY | CDS_NORESET
        } else {
            CDS_NORESET
        };
        let pri_flags = if persist_reg {
            CDS_UPDATEREGISTRY | CDS_SET_PRIMARY_FLAG | CDS_NORESET
        } else {
            CDS_SET_PRIMARY_FLAG | CDS_NORESET
        };
        // Stage moving any other display sitting at (0, 0) to the right of Screen 1 first, then
        // re-anchor Screen 1 at (0, 0) with `CDS_SET_PRIMARY` + original resolution, then commit!
        let mut next_x = target.width as i32;
        for other in &live {
            if !other.attached
                || other.width == 0
                || other.height == 0
                || other.device_name.eq_ignore_ascii_case(device_name)
            {
                continue;
            }
            if display_origin(&other.device_name) == Some((0, 0)) || other.is_primary {
                let owide: Vec<u16> = other
                    .device_name
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let mut odm = DEVMODEW {
                    dmSize: std::mem::size_of::<DEVMODEW>() as u16,
                    ..Default::default()
                };
                let ok = unsafe {
                    EnumDisplaySettingsExW(
                        PCWSTR(owide.as_ptr()),
                        ENUM_CURRENT_SETTINGS,
                        &mut odm,
                        ENUM_DISPLAY_SETTINGS_FLAGS(0),
                    )
                }
                .as_bool();
                if ok {
                    odm.Anonymous1.Anonymous2.dmPosition.x = next_x;
                    odm.Anonymous1.Anonymous2.dmPosition.y = 0;
                    odm.dmFields = DM_POSITION;
                    let _ = unsafe {
                        ChangeDisplaySettingsExW(
                            PCWSTR(owide.as_ptr()),
                            Some(&odm),
                            None,
                            base_flags,
                            None,
                        )
                    };
                    next_x = next_x.saturating_add(other.width as i32);
                }
            }
        }

        let wide_name: Vec<u16> = device_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let ok = unsafe {
            EnumDisplaySettingsExW(
                PCWSTR(wide_name.as_ptr()),
                ENUM_CURRENT_SETTINGS,
                &mut dm,
                ENUM_DISPLAY_SETTINGS_FLAGS(0),
            )
        }
        .as_bool();
        if !ok {
            return false;
        }
        dm.Anonymous1.Anonymous2.dmPosition.x = 0;
        dm.Anonymous1.Anonymous2.dmPosition.y = 0;
        dm.dmPelsWidth = target.width;
        dm.dmPelsHeight = target.height;
        dm.dmDisplayFrequency = target.refresh_hz;
        for fields in [
            DM_POSITION | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY,
            DM_POSITION | DM_PELSWIDTH | DM_PELSHEIGHT,
            DM_POSITION,
        ] {
            dm.dmFields = fields;
            let staged = unsafe {
                ChangeDisplaySettingsExW(
                    PCWSTR(wide_name.as_ptr()),
                    Some(&dm),
                    None,
                    pri_flags,
                    None,
                )
            };
            if staged == DISP_CHANGE_SUCCESSFUL {
                let committed = unsafe {
                    ChangeDisplaySettingsExW(PCWSTR::null(), None, None, CDS_TYPE(0), None)
                };
                if committed == DISP_CHANGE_SUCCESSFUL {
                    return true;
                }
            }
        }
        false
    };

    if must_be_primary && (!entry.is_primary || origin != Some((0, 0))) {
        if try_promote_primary(true) || try_promote_primary(false) {
            return true;
        }
        if imp.take().is_some() {
            // On Lock Screen (`WinSta0\Winlogon`), impersonating the non-SYSTEM user fails
            // `ChangeDisplaySettingsExW`; revert to `SYSTEM`, bind to the active input desktop,
            // and retry promoting the physical monitor to Primary `(0, 0)`!
            win_ccd::bind_thread_to_input_desktop_best_effort();
            if try_promote_primary(true) || try_promote_primary(false) {
                return true;
            }
        }
    }

    drop(imp);
    apply_display_mode(device_name, target).is_ok()
}

#[cfg(target_os = "macos")]
pub fn restore_display_mode_and_primary(
    _device_name: &str,
    _expected_mode: VddResolution,
    must_be_primary: bool,
) -> bool {
    if must_be_primary {
        crate::macos::ensure_physical_display_primary().is_some()
    } else {
        true
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn restore_display_mode_and_primary(
    _device_name: &str,
    _expected_mode: VddResolution,
    _must_be_primary: bool,
) -> bool {
    true
}

#[cfg(target_os = "windows")]
fn utf16_cstr_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_upstream_vdd_device_names() {
        assert!(is_vdd_device_string("VDD by MTT"));
        assert!(is_vdd_device_string("Virtual Display Driver"));
        assert!(is_vdd_device_string("Virtual Display Driver (HDR)"));
        assert!(!is_vdd_device_string("NVIDIA GeForce RTX 4090"));
        assert!(!is_vdd_device_string("GameViewer Virtual Display Adapter"));
        assert!(!is_vdd_device_string("IddCx Sample Display"));
    }

    #[test]
    fn classifies_by_adapter_hardware_id() {
        // Exact topology observed on the dev host (EnumDisplayDevicesW).
        assert_eq!(
            classify_display(r"root\mttvdd", "Virtual Display Driver"),
            DisplayOwner::Mtt
        );
        assert_eq!(
            classify_display(r"Root\GameViewerIddDriver", "GameViewer Virtual Display Adapter"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer)
        );
        assert_eq!(
            classify_display(
                r"PCI\VEN_1002&DEV_67DF&SUBSYS_2372148C&REV_C7",
                "Radeon (TM) RX 480 Graphics"
            ),
            DisplayOwner::Physical
        );
        assert_eq!(
            classify_display(r"Root\Parsec\VDA", "Parsec Virtual Display Adapter"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::Parsec)
        );
        assert_eq!(
            classify_display(r"usbmmidd", "USB Mobile Monitor Virtual Display"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::Amyuni)
        );
        assert_eq!(
            classify_display(r"Root\SomeNewIdd", "Unknown Display"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::OtherVirtual)
        );
        assert_eq!(
            classify_display(r"ROOT\BasicDisplay", "Microsoft Basic Display Adapter"),
            DisplayOwner::Physical
        );
        // Legacy fallback when the hardware ID is unavailable.
        assert_eq!(classify_display("", "VDD by MTT"), DisplayOwner::Mtt);
        // MTT VDD v23.x uses `root\iddsampledriver` hardware ID with MTT device strings.
        assert_eq!(
            classify_display(r"root\iddsampledriver\0000", "VDD by MTT"),
            DisplayOwner::Mtt
        );
        assert_eq!(
            classify_display(r"ROOT\iddsampledriver\0001", "Virtual Display Driver"),
            DisplayOwner::Mtt
        );
        // Generic third-party IddSampleDriver without MTT device string stays ThirdPartyVirtual.
        assert_eq!(
            classify_display(r"root\iddsampledriver\0002", "Generic Sample Display"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::IddSample)
        );
    }

    #[test]
    fn snaps_to_nearest_supported_mode() {
        let m = |w, h, hz| VddResolution {
            width: w,
            height: h,
            refresh_hz: hz,
        };
        let modes = vec![
            m(1280, 720, 60),
            m(1600, 900, 60),
            m(1920, 1080, 60),
            m(1920, 1080, 120),
            m(1920, 1200, 60),
            m(2560, 1440, 60),
            m(3840, 2160, 60),
            m(3440, 1440, 60),
        ];
        assert_eq!(pick_nearest_mode(&modes, m(1574, 886, 60)), Some(m(1600, 900, 60)));
        assert_eq!(pick_nearest_mode(&modes, m(4096, 2304, 60)), Some(m(3840, 2160, 60)));
        assert_eq!(pick_nearest_mode(&modes, m(1920, 1080, 120)), Some(m(1920, 1080, 120)));
        assert_eq!(pick_nearest_mode(&modes, m(1920, 1080, 144)), Some(m(1920, 1080, 120)));
        assert_eq!(pick_nearest_mode(&modes, m(1900, 1188, 60)), Some(m(1920, 1200, 60)));
        assert_eq!(pick_nearest_mode(&modes, m(3400, 1420, 60)), Some(m(3440, 1440, 60)));
        assert_eq!(pick_nearest_mode(&[], m(1920, 1080, 60)), None);
    }

    fn mk_entry(
        name: &str,
        owner: DisplayOwner,
        is_primary: bool,
        w: u32,
        h: u32,
    ) -> DisplayEntry {
        DisplayEntry {
            device_name: name.into(),
            device_string: "Display".into(),
            adapter_device_id: String::new(),
            owner,
            attached: true,
            is_primary,
            has_monitor: true,
            width: w,
            height: h,
            refresh_hz: 60,
        }
    }

    #[test]
    fn select_second_vdd_never_picks_screen1_even_after_mtt_pnp_rename() {
        // Case 1: Physical Screen 1 + new MttVDD Screen 2.
        let live_phys = vec![
            mk_entry(r"\\.\DISPLAY1", DisplayOwner::Physical, true, 1920, 1080),
            mk_entry(r"\\.\DISPLAY2", DisplayOwner::Mtt, false, 1280, 720),
        ];
        let picked = select_second_vdd_candidate(&live_phys, &[], Some(r"\\.\DISPLAY1"), 1)
            .expect("must select DISPLAY2");
        assert_eq!(picked.device_name, r"\\.\DISPLAY2");
        assert!(!picked.is_primary);

        // Case 2: Screen 1 is MttVDD (DISPLAY51); PnP restart renamed displays to DISPLAY52
        // (Primary Screen 1) and DISPLAY53 (Secondary Screen 2). Must pick DISPLAY53, NEVER DISPLAY52!
        let live_renamed = vec![
            mk_entry(r"\\.\DISPLAY52", DisplayOwner::Mtt, true, 1920, 1080),
            mk_entry(r"\\.\DISPLAY53", DisplayOwner::Mtt, false, 1280, 720),
        ];
        let pre = vec![r"\\.\DISPLAY51".to_string()];
        let picked2 = select_second_vdd_candidate(&live_renamed, &pre, Some(r"\\.\DISPLAY51"), 2)
            .expect("must select non-primary DISPLAY53");
        assert_eq!(picked2.device_name, r"\\.\DISPLAY53");
        assert!(!picked2.is_primary);

        // Case 3: Transient 1-display PnP state (only renamed Screen 1 present so far) must return None.
        let live_transient = vec![mk_entry(
            r"\\.\DISPLAY52",
            DisplayOwner::Mtt,
            true,
            1280,
            720,
        )];
        assert_eq!(
            select_second_vdd_candidate(&live_transient, &pre, Some(r"\\.\DISPLAY51"), 2),
            None
        );

        // Case 4: UU Remote Screen 1 + MttVDD Screen 2 that momentarily stole Primary.
        let live_stolen = vec![
            mk_entry(
                r"\\.\DISPLAY35",
                DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer),
                false,
                2560,
                1440,
            ),
            mk_entry(r"\\.\DISPLAY36", DisplayOwner::Mtt, true, 1280, 720),
        ];
        let picked4 = select_second_vdd_candidate(&live_stolen, &[], Some(r"\\.\DISPLAY35"), 1)
            .expect("must identify DISPLAY36 even when CCD swapped primary");
        assert_eq!(picked4.device_name, r"\\.\DISPLAY36");
    }

    #[test]
    fn find_surviving_primary_excludes_second_vdd_and_handles_rename() {
        let live = vec![
            mk_entry(r"\\.\DISPLAY52", DisplayOwner::Mtt, true, 1280, 720),
            mk_entry(r"\\.\DISPLAY53", DisplayOwner::Mtt, false, 3840, 2160),
        ];
        assert_eq!(
            find_surviving_primary_device(&live, Some(r"\\.\DISPLAY51"), Some(r"\\.\DISPLAY53"))
                .as_deref(),
            Some(r"\\.\DISPLAY52")
        );
    }

    #[test]
    fn detects_newly_returned_physical_monitor_without_false_triggering_fake_online_hdmi() {
        // Case 1: DisplayPort monitor was off at VDD takeover (empty baseline).
        let empty_base = PhysicalMonitorSnapshot::default();
        let mtt_only = vec![mk_entry(r"\\.\DISPLAY2", DisplayOwner::Mtt, true, 2560, 1440)];
        assert!(!has_newly_returned_physical_monitor(&empty_base, &mtt_only, &[]));

        // User powers physical monitor ON -> CCD reports targetAvailable even before GDI attaches!
        assert!(has_newly_returned_physical_monitor(
            &empty_base,
            &mtt_only,
            &[(0, 100, 1)]
        ));
        // Or GDI attaches it as secondary:
        let with_phys = vec![
            mk_entry(r"\\.\DISPLAY2", DisplayOwner::Mtt, true, 2560, 1440),
            mk_entry(r"\\.\DISPLAY1", DisplayOwner::Physical, false, 2560, 1440),
        ];
        assert!(has_newly_returned_physical_monitor(&empty_base, &with_phys, &[]));

        // Case 2: Fake-online HDMI monitor was ALREADY attached & available at takeover.
        let hdmi_base = PhysicalMonitorSnapshot {
            attached_physical_devices: vec![r"\\.\DISPLAY1".into()],
            available_physical_ccd_targets: vec![(0, 100, 1)],
        };
        assert!(!has_newly_returned_physical_monitor(
            &hdmi_base,
            &with_phys,
            &[(0, 100, 1)]
        ));
        // Plugging in a second real monitor still triggers!
        assert!(has_newly_returned_physical_monitor(
            &hdmi_base,
            &with_phys,
            &[(0, 100, 1), (0, 100, 2)]
        ));
    }

    #[test]
    fn classifies_modern_remote_vdds_and_reuses_existing_virtual_display() {
        assert_eq!(
            classify_display(r"ROOT\DISPLAY\0002", "MuMu Virtual Display Adapter"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::MuMu)
        );
        assert_eq!(
            classify_display("", "ToDesk Virtual Display Adapter"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::ToDesk)
        );
        assert_eq!(
            classify_display("", "DeskIn Virtual Display"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::DeskIn)
        );
        assert_eq!(
            classify_display("", "RustDesk Virtual Display"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::RemoteVdd)
        );
        assert_eq!(
            classify_display("", "SomeVendor Indirect Display"),
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::OtherVirtual)
        );
        assert!(DisplayOwner::Mtt.is_virtual());
        assert!(!DisplayOwner::Mtt.is_third_party_virtual());
        assert!(DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer).is_virtual());
        assert!(DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer).is_third_party_virtual());
        assert!(!DisplayOwner::Physical.is_virtual());

        // Case 1: Physical Screen 1 + UU GameViewer Screen 2 -> reuse UU GameViewer Screen 2.
        let phys_and_uu = vec![
            mk_entry(r"\\.\DISPLAY1", DisplayOwner::Physical, true, 2560, 1440),
            mk_entry(
                r"\\.\DISPLAY35",
                DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer),
                false,
                2560,
                1440,
            ),
        ];
        let picked = find_existing_virtual_display(&phys_and_uu, Some(r"\\.\DISPLAY1"))
            .expect("must reuse existing UU GameViewer virtual screen");
        assert_eq!(picked.device_name, r"\\.\DISPLAY35");

        // Case 2: Already streaming UU GameViewer Screen 1 alone -> reuse it instead of spawning MttVDD.
        let uu_only = vec![mk_entry(
            r"\\.\DISPLAY35",
            DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer),
            true,
            2560,
            1440,
        )];
        let picked_same = find_existing_virtual_display(&uu_only, Some(r"\\.\DISPLAY35"))
            .expect("must reuse active UU GameViewer display rather than creating a conflict");
        assert_eq!(picked_same.device_name, r"\\.\DISPLAY35");

        // Case 3: Physical display only -> returns None so MttVDD can be created cleanly.
        let phys_only = vec![mk_entry(
            r"\\.\DISPLAY1",
            DisplayOwner::Physical,
            true,
            2560,
            1440,
        )];
        assert_eq!(find_existing_virtual_display(&phys_only, Some(r"\\.\DISPLAY1")), None);

        // Case 4: Both MttVDD and third-party virtual present -> prefer third-party non-primary.
        let both_virtual = vec![
            mk_entry(r"\\.\DISPLAY1", DisplayOwner::Physical, true, 1920, 1080),
            mk_entry(r"\\.\DISPLAY2", DisplayOwner::Mtt, false, 1920, 1080),
            mk_entry(
                r"\\.\DISPLAY35",
                DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::ToDesk),
                false,
                1920,
                1080,
            ),
        ];
        let picked_tp = find_existing_virtual_display(&both_virtual, Some(r"\\.\DISPLAY1"))
            .expect("must pick third-party virtual display");
        assert_eq!(picked_tp.device_name, r"\\.\DISPLAY35");
    }
}
