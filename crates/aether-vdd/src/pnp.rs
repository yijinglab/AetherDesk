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
mod win_pnp {
    use std::path::PathBuf;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct WinGuid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    /// Windows `Display` device setup class GUID `{4D36E968-E325-11CE-BFC1-08002BE10318}`.
    const GUID_DEVCLASS_DISPLAY: WinGuid = WinGuid {
        data1: 0x4D36_E968,
        data2: 0xE325,
        data3: 0x11CE,
        data4: [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18],
    };

    #[repr(C)]
    struct SpDevinfoData {
        cb_size: u32,
        class_guid: WinGuid,
        dev_inst: u32,
        reserved: usize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<SpDevinfoData>() == 32);

    #[link(name = "setupapi")]
    extern "system" {
        fn SetupDiGetClassDevsW(
            class_guid: *const WinGuid,
            enumerator: *const u16,
            hwnd_parent: isize,
            flags: u32,
        ) -> isize;
        fn SetupDiEnumDeviceInfo(
            device_info_set: isize,
            member_index: u32,
            device_info_data: *mut SpDevinfoData,
        ) -> i32;
        fn SetupDiGetDeviceRegistryPropertyW(
            device_info_set: isize,
            device_info_data: *mut SpDevinfoData,
            property: u32,
            property_reg_data_type: *mut u32,
            property_buffer: *mut u8,
            property_buffer_size: u32,
            required_size: *mut u32,
        ) -> i32;
        fn SetupDiGetDeviceInstanceIdW(
            device_info_set: isize,
            device_info_data: *mut SpDevinfoData,
            device_instance_id: *mut u16,
            device_instance_id_size: u32,
            required_size: *mut u32,
        ) -> i32;
        fn SetupDiDestroyDeviceInfoList(device_info_set: isize) -> i32;
    }

    #[link(name = "cfgmgr32")]
    extern "system" {
        fn CM_Locate_DevNodeW(
            pdn_dev_inst: *mut u32,
            p_device_id: *const u16,
            ul_flags: u32,
        ) -> u32;
        fn CM_Get_DevNode_Status(
            pul_status: *mut u32,
            pul_problem_number: *mut u32,
            dn_dev_inst: u32,
            ul_flags: u32,
        ) -> u32;
        fn CM_Enable_DevNode(dn_dev_inst: u32, ul_flags: u32) -> u32;
        fn CM_Disable_DevNode(dn_dev_inst: u32, ul_flags: u32) -> u32;
    }

    const SPDRP_DEVICEDESC: u32 = 0x0000_0000;
    const SPDRP_HARDWAREID: u32 = 0x0000_0001;
    const CR_SUCCESS: u32 = 0;
    const CM_LOCATE_DEVNODE_NORMAL: u32 = 0;
    const DN_HAS_PROBLEM: u32 = 0x0000_0400;
    const CM_PROB_DISABLED: u32 = 22;
    const CM_DISABLE_POLITE: u32 = 0x0000_0000;
    const CM_DISABLE_ABSOLUTE: u32 = 0x0000_0001;
    const CM_DISABLE_UI_NOT_OK: u32 = 0x0000_0004;

    #[derive(Debug, Clone)]
    pub(crate) struct NativeVddDevice {
        pub instance_id: String,
        pub is_disabled: bool,
        pub problem_code: Option<u32>,
    }

    pub(crate) fn pnputil_exe_path() -> PathBuf {
        let sys_root = std::env::var_os("SystemRoot")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let full = sys_root.join("System32").join("pnputil.exe");
        if full.exists() {
            full
        } else {
            PathBuf::from("pnputil.exe")
        }
    }

    fn read_reg_prop_u16(dev_set: isize, dev_data: &mut SpDevinfoData, prop: u32) -> Option<Vec<u16>> {
        let mut buf = vec![0u16; 512];
        let mut reg_type: u32 = 0;
        let mut req_bytes: u32 = 0;
        let ok = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_set,
                dev_data,
                prop,
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                (buf.len() * 2) as u32,
                &mut req_bytes,
            )
        };
        if ok == 0 {
            return None;
        }
        let u16_len = ((req_bytes as usize) / 2).min(buf.len());
        buf.truncate(u16_len);
        Some(buf)
    }

    fn is_mttvdd_devnode(dev_set: isize, dev_data: &mut SpDevinfoData) -> bool {
        if let Some(hwid_buf) = read_reg_prop_u16(dev_set, dev_data, SPDRP_HARDWAREID) {
            for part in hwid_buf.split(|&c| c == 0) {
                if part.is_empty() {
                    break;
                }
                let s = String::from_utf16_lossy(part).to_ascii_lowercase();
                if s.contains("mttvdd") {
                    return true;
                }
            }
        }
        if let Some(desc_buf) = read_reg_prop_u16(dev_set, dev_data, SPDRP_DEVICEDESC) {
            let end = desc_buf.iter().position(|&c| c == 0).unwrap_or(desc_buf.len());
            let s = String::from_utf16_lossy(&desc_buf[..end]).to_ascii_lowercase();
            if s.contains("virtual display driver")
                || s.contains("mttvdd")
                || s.contains("vdd by mtt")
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn query_devnode_status(instance_id: &str) -> Option<(bool, Option<u32>)> {
        let id_w: Vec<u16> = instance_id
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut devinst: u32 = 0;
        let rc = unsafe { CM_Locate_DevNodeW(&mut devinst, id_w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) };
        if rc != CR_SUCCESS {
            return None;
        }
        let mut status: u32 = 0;
        let mut problem: u32 = 0;
        if unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, devinst, 0) } != CR_SUCCESS {
            return None;
        }
        let has_problem = (status & DN_HAS_PROBLEM) != 0;
        if has_problem && problem == CM_PROB_DISABLED {
            Some((true, None))
        } else if has_problem && problem != 0 {
            Some((false, Some(problem)))
        } else {
            Some((false, None))
        }
    }

    /// Enumerates live (enabled, soft-disabled, or problem) `MttVDD` devnodes directly via Win32
    /// SetupAPI + CfgMgr32 — zero child-process spawning and completely independent of OS locale.
    pub(crate) fn enumerate_live_vdd_devices() -> Vec<NativeVddDevice> {
        let mut out = Vec::new();
        let dev_set =
            unsafe { SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, std::ptr::null(), 0, 0) };
        if dev_set == -1 || dev_set == 0 {
            return out;
        }

        let mut idx = 0u32;
        loop {
            let mut dev_data = SpDevinfoData {
                cb_size: std::mem::size_of::<SpDevinfoData>() as u32,
                class_guid: GUID_DEVCLASS_DISPLAY,
                dev_inst: 0,
                reserved: 0,
            };
            if unsafe { SetupDiEnumDeviceInfo(dev_set, idx, &mut dev_data) } == 0 {
                break;
            }
            idx += 1;
            if !is_mttvdd_devnode(dev_set, &mut dev_data) {
                continue;
            }
            let mut id_buf = [0u16; 512];
            let mut req_chars: u32 = 0;
            if unsafe {
                SetupDiGetDeviceInstanceIdW(
                    dev_set,
                    &mut dev_data,
                    id_buf.as_mut_ptr(),
                    id_buf.len() as u32,
                    &mut req_chars,
                )
            } == 0
            {
                continue;
            }
            let end = id_buf.iter().position(|&c| c == 0).unwrap_or(id_buf.len());
            let instance_id = String::from_utf16_lossy(&id_buf[..end]).trim().to_string();
            if instance_id.is_empty() {
                continue;
            }
            // Only keep live devnodes present in the PnP tree (filters out removed ghost entries).
            if let Some((is_disabled, problem_code)) = query_devnode_status(&instance_id) {
                out.push(NativeVddDevice {
                    instance_id,
                    is_disabled,
                    problem_code,
                });
            }
        }

        unsafe {
            let _ = SetupDiDestroyDeviceInfoList(dev_set);
        }
        out
    }

    pub(crate) fn enable_devnode(instance_id: &str) -> bool {
        let id_w: Vec<u16> = instance_id
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut devinst: u32 = 0;
        if unsafe { CM_Locate_DevNodeW(&mut devinst, id_w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
            != CR_SUCCESS
        {
            return false;
        }
        unsafe { CM_Enable_DevNode(devinst, 0) == CR_SUCCESS }
    }

    pub(crate) fn disable_devnode(instance_id: &str) -> bool {
        let id_w: Vec<u16> = instance_id
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut devinst: u32 = 0;
        if unsafe { CM_Locate_DevNodeW(&mut devinst, id_w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
            != CR_SUCCESS
        {
            return false;
        }
        let cr1 = unsafe { CM_Disable_DevNode(devinst, CM_DISABLE_POLITE | CM_DISABLE_UI_NOT_OK) };
        if cr1 == CR_SUCCESS {
            true
        } else {
            unsafe {
                CM_Disable_DevNode(devinst, CM_DISABLE_ABSOLUTE | CM_DISABLE_UI_NOT_OK)
                    == CR_SUCCESS
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub fn pnputil_exe_path() -> std::path::PathBuf {
    win_pnp::pnputil_exe_path()
}

#[cfg(target_os = "windows")]
fn query_devnode_disabled_cfgmgr32(instance_id: &str) -> Option<bool> {
    win_pnp::query_devnode_status(instance_id).map(|(disabled, _)| disabled)
}

#[cfg(target_os = "windows")]
fn disable_devnode_cfgmgr32(instance_id: &str) -> bool {
    win_pnp::disable_devnode(instance_id)
}

/// Returns the non-disabled Win32 PnP problem code (e.g. `43`) on the `MttVDD` devnode if it is
/// currently faulted, or `None` when healthy / cleanly disabled / not installed.
#[cfg(target_os = "windows")]
pub fn query_vdd_problem_code() -> Option<u32> {
    win_pnp::enumerate_live_vdd_devices()
        .into_iter()
        .find_map(|d| d.problem_code)
}

#[cfg(not(target_os = "windows"))]
pub fn query_vdd_problem_code() -> Option<u32> {
    None
}

#[cfg(target_os = "windows")]
pub fn find_all_vdd_instance_ids() -> Result<Vec<String>, VddError> {
    let native: Vec<String> = win_pnp::enumerate_live_vdd_devices()
        .into_iter()
        .map(|d| d.instance_id)
        .collect();
    if !native.is_empty() {
        return Ok(native);
    }

    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new(win_pnp::pnputil_exe_path())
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
    if let Some(dev) = win_pnp::enumerate_live_vdd_devices().into_iter().next() {
        return if dev.is_disabled {
            VddDeviceState::InstalledDisabled
        } else {
            VddDeviceState::InstalledEnabled
        };
    }

    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(out) = Command::new(win_pnp::pnputil_exe_path())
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

    // Fast native path via CfgMgr32 (`CM_Enable_DevNode`); if the device is currently faulted
    // (e.g. Code 43 after an unclean WUDFHost exit), perform a clean disable -> enable cycle first.
    if let Some((_, Some(code))) = win_pnp::query_devnode_status(&instance_id) {
        tracing::warn!(
            "MttVDD devnode {} has PnP problem Code {}; recycling devnode before enabling",
            instance_id,
            code
        );
        let _ = win_pnp::disable_devnode(&instance_id);
        std::thread::sleep(std::time::Duration::from_millis(220));
    }

    if win_pnp::enable_devnode(&instance_id) {
        std::thread::sleep(std::time::Duration::from_millis(120));
        if matches!(
            win_pnp::query_devnode_status(&instance_id),
            Some((false, None))
        ) {
            return Ok(());
        }
    }

    let pnputil = win_pnp::pnputil_exe_path();
    let enable = Command::new(&pnputil)
        .args(["/enable-device", &instance_id])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("pnputil /enable-device failed: {e}")))?;
    if enable.status.success() {
        std::thread::sleep(std::time::Duration::from_millis(120));
        if matches!(
            win_pnp::query_devnode_status(&instance_id),
            Some((false, Some(_)))
        ) {
            let _ = Command::new(&pnputil)
                .args(["/restart-device", &instance_id])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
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
    let pnputil = win_pnp::pnputil_exe_path();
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
            if disable_devnode_cfgmgr32(&instance_id) {
                std::thread::sleep(std::time::Duration::from_millis(120));
                if query_devnode_disabled_cfgmgr32(&instance_id).unwrap_or(true) {
                    disabled_ok = true;
                    break;
                }
            }

            match Command::new(&pnputil)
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
    let pnputil = win_pnp::pnputil_exe_path();
    let ids = find_all_vdd_instance_ids()?;
    let mut removed = 0usize;
    for instance_id in ids {
        let out = Command::new(&pnputil)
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
    let pnputil = win_pnp::pnputil_exe_path();
    let out = Command::new(&pnputil)
        .args(["/enum-drivers"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("pnputil /enum-drivers failed: {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let infs = parse_vdd_published_infs(&stdout);
    let mut removed = 0usize;
    for oem_inf in infs {
        let del = Command::new(&pnputil)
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
    if let Some(dev) = win_pnp::enumerate_live_vdd_devices().into_iter().next() {
        return Ok(dev.instance_id);
    }

    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new(win_pnp::pnputil_exe_path())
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
    let pnputil = win_pnp::pnputil_exe_path();
    let instance_id = find_vdd_instance_id()?;

    if win_pnp::disable_devnode(&instance_id) {
        std::thread::sleep(std::time::Duration::from_millis(220));
        if win_pnp::enable_devnode(&instance_id) {
            std::thread::sleep(std::time::Duration::from_millis(120));
            if matches!(
                win_pnp::query_devnode_status(&instance_id),
                Some((false, None))
            ) {
                return Ok(());
            }
        }
    }

    let restart = Command::new(&pnputil)
        .args(["/restart-device", &instance_id])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| VddError::PnpControl(format!("pnputil /restart-device failed: {e}")))?;
    if restart.status.success() {
        return Ok(());
    }

    let _ = Command::new(&pnputil)
        .args(["/disable-device", &instance_id])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    std::thread::sleep(std::time::Duration::from_millis(250));
    let enable = Command::new(&pnputil)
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
