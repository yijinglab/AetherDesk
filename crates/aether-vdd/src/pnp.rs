//! Safe Windows PnP device restart for `VirtualDrivers/Virtual-Display-Driver` (`MttVDD`).
//!
//! Upstream `MttVDD/Driver.cpp::ReloadDriver(HANDLE hPipe)` mistakenly passes the Win32 named
//! pipe `HANDLE` into `WdfObjectGet_IndirectDeviceContextWrapper(hPipe)`, which crashes
//! `WUDFHost.exe` and leaves the virtual display adapter in Device Manager Code 43.
//!
//! Instead of sending pipe commands that invoke `ReloadDriver`, we edit `vdd_settings.xml`
//! directly and restart/enable/disable the display device via Windows' built-in `pnputil.exe`.

use crate::VddError;

/// Parses `pnputil /enum-devices /class Display` output and returns the first Instance ID
/// matching `Virtual Display Driver` / `MttVDD`.
pub fn parse_vdd_instance_id(output: &str) -> Option<String> {
    let mut current_id: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            current_id = None;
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
                current_id = Some(val.to_string());
                continue;
            }
            let val_lower = val.to_ascii_lowercase();
            if current_id.is_some()
                && (val_lower.contains("virtual display driver")
                    || val_lower.contains("mttvdd")
                    || val_lower.contains("vdd by mtt"))
            {
                return current_id;
            }
        }
    }
    None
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
}
