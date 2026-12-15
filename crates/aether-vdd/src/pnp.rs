//! Safe Windows PnP device restart for `VirtualDrivers/Virtual-Display-Driver` (`MttVDD`).
//!
//! Upstream `MttVDD/Driver.cpp::ReloadDriver(HANDLE hPipe)` mistakenly passes the Win32 named
//! pipe `HANDLE` into `WdfObjectGet_IndirectDeviceContextWrapper(hPipe)`, which crashes
//! `WUDFHost.exe` and leaves the virtual display adapter in Device Manager Code 43.
//!
//! Instead of sending pipe commands that invoke `ReloadDriver`, we edit `vdd_settings.xml`
//! directly and restart/enable/disable the display device via Windows' built-in `pnputil.exe`.

use crate::VddError;

/// Observed Windows PnP state of the `Virtual Display Driver` (`MttVDD`) display device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VddDeviceState {
    /// No `MttVDD` PnP device exists in the Display class.
    NotInstalled,
    /// `MttVDD` is installed and soft-disabled (`CONFIGFLAG_DISABLED` / Problem 22): zero virtual
    /// monitors, zero `WUDFHost` load, completely invisible to Windows boot / Winlogon.
    InstalledDisabled,
    /// `MttVDD` is installed and enabled.
    InstalledEnabled,
}

/// Parses `pnputil /enum-devices /class Display` output and returns all matching
/// `(instance_id, text_indicates_disabled)` tuples for `Virtual Display Driver` / `MttVDD`.
pub fn parse_all_vdd_devices(output: &str) -> Vec<(String, bool)> {
    let mut results = Vec::new();
    let mut current_id: Option<String> = None;
    let mut is_vdd = false;
    let mut is_disabled = false;

    let flush = |id: &mut Option<String>,
                 vdd: &mut bool,
                 disabled: &mut bool,
                 out: &mut Vec<(String, bool)>| {
        if *vdd {
            if let Some(inst) = id.take() {
                out.push((inst, *disabled));
            }
        } else {
            *id = None;
        }
        *vdd = false;
        *disabled = false;
    };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush(&mut current_id, &mut is_vdd, &mut is_disabled, &mut results);
            continue;
        }
        if let Some((key, val)) = line.split_once(':') {
            let val = val.trim();
            let key_lower = key.to_ascii_lowercase();
            let val_upper = val.to_ascii_uppercase();
            if key_lower.contains("instance id")
                || key.contains("实例 ID")
                || key.contains("实例ID")
                || val_upper.starts_with(r"ROOT\DISPLAY\")
                || val_upper.starts_with(r"ROOT\")
                || val_upper.starts_with(r"PCI\")
            {
                if current_id.is_some() {
                    flush(&mut current_id, &mut is_vdd, &mut is_disabled, &mut results);
                }
                current_id = Some(val.to_string());
                continue;
            }
            let val_lower = val.to_ascii_lowercase();
            if current_id.is_some()
                && (val_lower.contains("virtual display driver")
                    || val_lower.contains("mttvdd")
                    || val_lower.contains("vdd by mtt"))
            {
                is_vdd = true;
            }
            if current_id.is_some()
                && (val_lower.contains("disabled")
                    || val.contains("已禁用")
                    || val_lower.contains("code 22")
                    || val_lower.contains("(22)"))
            {
                is_disabled = true;
            }
        }
    }
    flush(&mut current_id, &mut is_vdd, &mut is_disabled, &mut results);
    results
}

/// Parses `pnputil /enum-devices /class Display` output and returns the first
/// `(instance_id, text_indicates_disabled)` matching `Virtual Display Driver` / `MttVDD`.
pub fn parse_vdd_device_info(output: &str) -> Option<(String, bool)> {
    parse_all_vdd_devices(output).into_iter().next()
}

/// Parses `pnputil /enum-devices /class Display` output and returns the first Instance ID
/// matching `Virtual Display Driver` / `MttVDD`.
pub fn parse_vdd_instance_id(output: &str) -> Option<String> {
    parse_vdd_device_info(output).map(|(id, _)| id)
}

/// Parses `pnputil /enum-drivers` output and returns all published OEM INF names (e.g. `oem42.inf`)
/// belonging to `MttVDD` / `Virtual Display Driver`.
pub fn parse_vdd_published_infs(output: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut published: Option<String> = None;
    let mut is_vdd = false;

    let flush = |pub_name: &mut Option<String>, vdd: &mut bool, out: &mut Vec<String>| {
        if *vdd {
            if let Some(name) = pub_name.take() {
                if !out.iter().any(|e| e.eq_ignore_ascii_case(&name)) {
                    out.push(name);
                }
            }
        } else {
            *pub_name = None;
        }
        *vdd = false;
    };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush(&mut published, &mut is_vdd, &mut results);
            continue;
        }
        if let Some((_key, val)) = line.split_once(':') {
            let val = val.trim();
            let val_lower = val.to_ascii_lowercase();
            if val_lower.starts_with("oem") && val_lower.ends_with(".inf") {
                if published.is_some() {
                    flush(&mut published, &mut is_vdd, &mut results);
                }
                published = Some(val.to_string());
                continue;
            }
            if val_lower.contains("mttvdd.inf")
                || val_lower.contains("virtualdisplaydriver.inf")
                || val_lower.contains("mikethetech")
                || val_lower.contains("virtual display driver")
            {
                is_vdd = true;
            }
        }
    }
    flush(&mut published, &mut is_vdd, &mut results);
    results
}

#[cfg(target_os = "windows")]
fn query_devnode_disabled_cfgmgr32(instance_id: &str) -> Option<bool> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: isize) -> i32;
    }
    type LocateFn = unsafe extern "system" fn(*mut u32, *const u16, u32) -> u32;
    type StatusFn = unsafe extern "system" fn(*mut u32, *mut u32, u32, u32) -> u32;

    const CR_SUCCESS: u32 = 0;
    const CM_LOCATE_DEVNODE_NORMAL: u32 = 0;
    const DN_HAS_PROBLEM: u32 = 0x0000_0400;
    const CM_PROB_DISABLED: u32 = 22;

    let dll_w: Vec<u16> = "cfgmgr32.dll\0".encode_utf16().collect();
    let hmod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if hmod == 0 {
        return None;
    }
    let result = unsafe {
        let p_loc = GetProcAddress(hmod, b"CM_Locate_DevNodeW\0".as_ptr());
        let p_stat = GetProcAddress(hmod, b"CM_Get_DevNode_Status\0".as_ptr());
        if p_loc.is_null() || p_stat.is_null() {
            None
        } else {
            let locate: LocateFn = std::mem::transmute(p_loc);
            let get_status: StatusFn = std::mem::transmute(p_stat);
            let id_w: Vec<u16> = instance_id
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut devinst: u32 = 0;
            if locate(&mut devinst, id_w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS {
                let mut status: u32 = 0;
                let mut problem: u32 = 0;
                if get_status(&mut status, &mut problem, devinst, 0) == CR_SUCCESS {
                    Some((status & DN_HAS_PROBLEM) != 0 && problem == CM_PROB_DISABLED)
                } else {
                    None
                }
            } else {
                None
            }
        }
    };
    unsafe {
        let _ = FreeLibrary(hmod);
    }
    result
}

/// Disables a Windows PnP devnode directly via `cfgmgr32.dll::CM_Disable_DevNode` (first polite,
/// then absolute with UI suppressed) so an AetherDesk virtual display can be cleanly disabled even
/// if `pnputil /disable-device` returned exit code 3010 (`ERROR_SUCCESS_REBOOT_REQUIRED`) during
/// a transient WDDM/DXGI handle release race.
#[cfg(target_os = "windows")]
fn disable_devnode_cfgmgr32(instance_id: &str) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: isize) -> i32;
    }
    type LocateFn = unsafe extern "system" fn(*mut u32, *const u16, u32) -> u32;
    type DisableFn = unsafe extern "system" fn(u32, u32) -> u32;

    const CR_SUCCESS: u32 = 0;
    const CM_LOCATE_DEVNODE_NORMAL: u32 = 0;
    const CM_DISABLE_POLITE: u32 = 0x0000_0000;
    const CM_DISABLE_ABSOLUTE: u32 = 0x0000_0001;
    const CM_DISABLE_UI_NOT_OK: u32 = 0x0000_0004;

    let dll_w: Vec<u16> = "cfgmgr32.dll\0".encode_utf16().collect();
    let hmod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if hmod == 0 {
        return false;
    }
    let ok = unsafe {
        let p_loc = GetProcAddress(hmod, b"CM_Locate_DevNodeW\0".as_ptr());
        let p_dis = GetProcAddress(hmod, b"CM_Disable_DevNode\0".as_ptr());
        if p_loc.is_null() || p_dis.is_null() {
            false
        } else {
            let locate: LocateFn = std::mem::transmute(p_loc);
            let disable: DisableFn = std::mem::transmute(p_dis);
            let id_w: Vec<u16> = instance_id
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut devinst: u32 = 0;
            if locate(&mut devinst, id_w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS {
                let cr1 = disable(devinst, CM_DISABLE_POLITE | CM_DISABLE_UI_NOT_OK);
                if cr1 == CR_SUCCESS {
                    true
                } else {
                    disable(devinst, CM_DISABLE_ABSOLUTE | CM_DISABLE_UI_NOT_OK) == CR_SUCCESS
                }
            } else {
                false
            }
        }
    };
    unsafe {
        let _ = FreeLibrary(hmod);
    }
    ok
}

#[cfg(target_os = "windows")]
pub fn find_all_vdd_instance_ids() -> Result<Vec<String>, VddError> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new("pnputil")
        .args(["/enum-devices", "/class", "Display"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("failed to run pnputil: {e}")))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_all_vdd_devices(&stdout)
        .into_iter()
        .map(|(id, _)| id)
        .collect())
}

#[cfg(not(target_os = "windows"))]
pub fn find_all_vdd_instance_ids() -> Result<Vec<String>, VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(target_os = "windows")]
pub fn query_vdd_device_state() -> VddDeviceState {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(out) = Command::new("pnputil")
        .args(["/enum-devices", "/class", "Display"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return VddDeviceState::NotInstalled;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let Some((instance_id, text_disabled)) = parse_vdd_device_info(&stdout) else {
        return VddDeviceState::NotInstalled;
    };
    let disabled = query_devnode_disabled_cfgmgr32(&instance_id).unwrap_or(text_disabled);
    if disabled {
        VddDeviceState::InstalledDisabled
    } else {
        VddDeviceState::InstalledEnabled
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_vdd_device_state() -> VddDeviceState {
    VddDeviceState::NotInstalled
}

#[cfg(target_os = "windows")]
pub fn enable_vdd_device() -> Result<(), VddError> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let instance_id = find_vdd_instance_id()?;
    let enable = Command::new("pnputil")
        .args(["/enable-device", &instance_id])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("pnputil /enable-device failed: {e}")))?;
    if enable.status.success() {
        Ok(())
    } else {
        Err(VddError::PnpControl(format!(
            "pnputil /enable-device {} failed: {}",
            instance_id,
            String::from_utf8_lossy(&enable.stdout).trim()
        )))
    }
}

#[cfg(not(target_os = "windows"))]
pub fn enable_vdd_device() -> Result<(), VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(target_os = "windows")]
pub fn disable_vdd_device() -> Result<bool, VddError> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let ids = find_all_vdd_instance_ids()?;
    if ids.is_empty() {
        return Ok(false);
    }
    let mut any_ok = false;
    let mut last_err = None;
    for instance_id in ids {
        if query_devnode_disabled_cfgmgr32(&instance_id) == Some(true) {
            any_ok = true;
            continue;
        }
        let mut disabled_ok = false;
        for attempt in 0..3 {
            match Command::new("pnputil")
                .args(["/disable-device", &instance_id])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(out) if out.status.success() => {
                    std::thread::sleep(std::time::Duration::from_millis(120));
                    if query_devnode_disabled_cfgmgr32(&instance_id).unwrap_or(true) {
                        disabled_ok = true;
                        break;
                    }
                }
                Ok(out) => {
                    let code = out.status.code().unwrap_or(-1);
                    last_err = Some(format!(
                        "pnputil /disable-device {} exited {code}: {}",
                        instance_id,
                        String::from_utf8_lossy(&out.stdout).trim()
                    ));
                }
                Err(e) => {
                    last_err = Some(format!("pnputil /disable-device {instance_id} failed: {e}"));
                }
            }

            if disable_devnode_cfgmgr32(&instance_id) {
                std::thread::sleep(std::time::Duration::from_millis(120));
                if query_devnode_disabled_cfgmgr32(&instance_id).unwrap_or(true) {
                    disabled_ok = true;
                    break;
                }
            }
            if attempt < 2 {
                std::thread::sleep(std::time::Duration::from_millis(260));
            }
        }
        if disabled_ok {
            any_ok = true;
        }
    }
    if any_ok {
        Ok(true)
    } else if let Some(msg) = last_err {
        Err(VddError::PnpControl(msg))
    } else {
        Ok(false)
    }
}

#[cfg(not(target_os = "windows"))]
pub fn disable_vdd_device() -> Result<bool, VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(target_os = "windows")]
pub fn remove_vdd_device() -> Result<usize, VddError> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let ids = find_all_vdd_instance_ids()?;
    let mut removed = 0usize;
    for instance_id in ids {
        let out = Command::new("pnputil")
            .args(["/remove-device", &instance_id])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| VddError::PnpControl(format!("pnputil /remove-device failed: {e}")))?;
        if out.status.success() {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(not(target_os = "windows"))]
pub fn remove_vdd_device() -> Result<usize, VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(target_os = "windows")]
pub fn uninstall_vdd_driver_packages() -> Result<usize, VddError> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new("pnputil")
        .args(["/enum-drivers"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("pnputil /enum-drivers failed: {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let infs = parse_vdd_published_infs(&stdout);
    let mut removed = 0usize;
    for oem_inf in infs {
        let del = Command::new("pnputil")
            .args(["/delete-driver", &oem_inf, "/uninstall", "/force"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(d) = del {
            if d.status.success() {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

#[cfg(not(target_os = "windows"))]
pub fn uninstall_vdd_driver_packages() -> Result<usize, VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(target_os = "windows")]
pub fn find_vdd_instance_id() -> Result<String, VddError> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new("pnputil")
        .args(["/enum-devices", "/class", "Display"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("failed to run pnputil: {e}")))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_vdd_instance_id(&stdout).ok_or_else(|| {
        VddError::PnpControl(
            "Virtual Display Driver device not found in Display class (install MttVDD first)".into(),
        )
    })
}

#[cfg(not(target_os = "windows"))]
pub fn find_vdd_instance_id() -> Result<String, VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(target_os = "windows")]
pub fn restart_vdd_device() -> Result<(), VddError> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let instance_id = find_vdd_instance_id()?;

    let restart = Command::new("pnputil")
        .args(["/restart-device", &instance_id])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("pnputil /restart-device failed: {e}")))?;
    if restart.status.success() {
        return Ok(());
    }

    let _ = Command::new("pnputil")
        .args(["/disable-device", &instance_id])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    std::thread::sleep(std::time::Duration::from_millis(250));
    let enable = Command::new("pnputil")
        .args(["/enable-device", &instance_id])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("pnputil /enable-device failed: {e}")))?;
    if enable.status.success() {
        Ok(())
    } else {
        Err(VddError::PnpControl(format!(
            "pnputil /enable-device {} failed: {}",
            instance_id,
            String::from_utf8_lossy(&enable.stdout).trim()
        )))
    }
}

#[cfg(not(target_os = "windows"))]
pub fn restart_vdd_device() -> Result<(), VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_english_and_chinese_pnputil_output() {
        let en = r#"
Microsoft PnP Utility

Instance ID:                PCI\VEN_1002&DEV_67DF\4&1234
Device Description:         Radeon (TM) RX 480 Graphics
Class Name:                 Display

Instance ID:                ROOT\DISPLAY\0001
Device Description:         Virtual Display Driver
Class Name:                 Display
Status:                     Problem (Code 43)
"#;
        assert_eq!(parse_vdd_instance_id(en).as_deref(), Some(r"ROOT\DISPLAY\0001"));

        let zh = r#"
Microsoft PnP 实用程序

实例 ID:                ROOT\DISPLAY\0002
设备描述:               Virtual Display Driver
类名:                   Display
"#;
        assert_eq!(parse_vdd_instance_id(zh).as_deref(), Some(r"ROOT\DISPLAY\0002"));

        // Chinese Windows GBK console output decoded via from_utf8_lossy replaces Chinese labels with U+FFFD
        let zh_gbk_lossy = "\n\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD} ID:                PCI\\VEN_1002&DEV_67DF\\4&1234\n\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}:               Radeon (TM) RX 480 Graphics\n\n\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD} ID:                ROOT\\DISPLAY\\0001\n\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}:               Virtual Display Driver\n";
        assert_eq!(
            parse_vdd_instance_id(zh_gbk_lossy).as_deref(),
            Some(r"ROOT\DISPLAY\0001")
        );
    }

    #[test]
    fn parses_vdd_disabled_state_and_published_infs() {
        let disabled_en = r#"
Instance ID:                ROOT\DISPLAY\0001
Device Description:         Virtual Display Driver
Class Name:                 Display
Status:                     Disabled
"#;
        assert_eq!(
            parse_vdd_device_info(disabled_en),
            Some((r"ROOT\DISPLAY\0001".to_string(), true))
        );

        let enabled_en = r#"
Instance ID:                ROOT\DISPLAY\0001
Device Description:         Virtual Display Driver
Class Name:                 Display
Status:                     Started
"#;
        assert_eq!(
            parse_vdd_device_info(enabled_en),
            Some((r"ROOT\DISPLAY\0001".to_string(), false))
        );

        let drivers_out = r#"
Published Name:     oem14.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA

Published Name:     oem27.inf
Original Name:      mttvdd.inf
Provider Name:      MikeTheTech
Class Name:         Display
"#;
        assert_eq!(parse_vdd_published_infs(drivers_out), vec!["oem27.inf"]);
    }
}
