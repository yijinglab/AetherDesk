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
    /// Oray Sunlogin (`OrayIddDriver`).
    Oray,
    ToDesk,
    /// Parsec Virtual Display Adapter (`Root\Parsec\VDA`).
    Parsec,
    /// SudoMaker Virtual Display Adapter (Apollo / Sunshine forks).
    SudoVda,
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

const THIRD_PARTY_VDD_KEYWORDS: &[(&str, ThirdPartyVdd)] = &[
    ("gameviewer", ThirdPartyVdd::GameViewer),
    ("oray", ThirdPartyVdd::Oray),
    ("sunlogin", ThirdPartyVdd::Oray),
    ("todesk", ThirdPartyVdd::ToDesk),
    ("parsec", ThirdPartyVdd::Parsec),
    ("sudovda", ThirdPartyVdd::SudoVda),
    ("sudomaker", ThirdPartyVdd::SudoVda),
    ("usbmmidd", ThirdPartyVdd::Amyuni),
    ("amyuni", ThirdPartyVdd::Amyuni),
    ("usbmobilemonitor", ThirdPartyVdd::Amyuni),
    ("usb mobile monitor", ThirdPartyVdd::Amyuni),
    ("spacedesk", ThirdPartyVdd::Spacedesk),
    ("iddsampledriver", ThirdPartyVdd::IddSample),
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

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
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
pub fn current_mode(_device_name: &str) -> Option<(u32, u32, u32)> {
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
    const SDC_TOPOLOGY_EXTEND: u32 = 0x0000_0004;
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

    struct ConsoleImpersonationGuard {
        token: *mut c_void,
    }

    impl ConsoleImpersonationGuard {
        fn try_impersonate() -> Option<Self> {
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

    fn call_set_display_config(
        num_paths: u32,
        paths_ptr: *const c_void,
        flags: u32,
    ) -> i32 {
        let rc = unsafe { SetDisplayConfig(num_paths, paths_ptr, 0, std::ptr::null(), flags) };
        if rc == ERROR_ACCESS_DENIED_I32 {
            if let Some(_imp) = ConsoleImpersonationGuard::try_impersonate() {
                return unsafe {
                    SetDisplayConfig(num_paths, paths_ptr, 0, std::ptr::null(), flags)
                };
            }
        }
        rc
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

    pub fn ensure_extend_topology() -> bool {
        call_set_display_config(0, std::ptr::null(), SDC_TOPOLOGY_EXTEND | SDC_APPLY) == 0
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
            desired.push(vdd_path);

            // Reset mode indices to INVALID on all supplied paths since mode_info_array is NULL
            // and Windows CCD (`SDC_ALLOW_CHANGES`) computes valid desktop/target modes fresh.
            for p in &mut desired {
                p.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
                p.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID_VAL;
            }

            let rc = call_set_display_config(
                desired.len() as u32,
                desired.as_ptr() as *const c_void,
                SDC_APPLY
                    | SDC_USE_SUPPLIED_DISPLAY_CONFIG
                    | SDC_ALLOW_CHANGES
                    | SDC_SAVE_TO_DATABASE,
            );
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

/// Applies `mode` to `device_name` via `ChangeDisplaySettingsExW`.
#[cfg(target_os = "windows")]
pub fn apply_display_mode(device_name: &str, mode: VddResolution) -> Result<(), VddError> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        ChangeDisplaySettingsExW, EnumDisplaySettingsExW, CDS_UPDATEREGISTRY, DEVMODEW,
        DISP_CHANGE_SUCCESSFUL, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT, DM_PELSWIDTH,
        ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_FLAGS,
    };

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
        return Err(VddError::DisplayModeFailed(format!(
            "EnumDisplaySettingsExW failed for {device_name}"
        )));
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

    Err(VddError::DisplayModeFailed(format!(
        "ChangeDisplaySettingsExW({device_name}, {mode}) returned {:?}",
        res2
    )))
}

#[cfg(not(target_os = "windows"))]
pub fn apply_display_mode(_device_name: &str, _mode: VddResolution) -> Result<(), VddError> {
    Err(VddError::UnsupportedPlatform)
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
}
