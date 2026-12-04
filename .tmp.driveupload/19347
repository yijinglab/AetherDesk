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

/// Returns `true` if a Windows `DISPLAY_DEVICEW.DeviceString` belongs to
/// `VirtualDrivers/Virtual-Display-Driver` (`MttVDD`).
pub fn is_vdd_device_string(device_string: &str) -> bool {
    let lower = device_string.to_ascii_lowercase();
    lower.contains("vdd by mtt")
        || lower.contains("virtual display driver")
        || lower.contains("mttvdd")
        || lower.contains("iddcx")
}

/// Lists all currently attached `Virtual-Display-Driver` displays.
#[cfg(target_os = "windows")]
pub fn list_vdd_displays() -> Vec<VddDisplayInfo> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        EnumDisplayDevicesW, EnumDisplaySettingsExW, DEVMODEW, DISPLAY_DEVICEW,
        DISPLAY_DEVICE_ATTACHED_TO_DESKTOP, DISPLAY_DEVICE_PRIMARY_DEVICE,
        ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_FLAGS,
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

        if (dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) == 0 {
            continue;
        }

        let dev_name = utf16_cstr_to_string(&dd.DeviceName);
        let dev_string = utf16_cstr_to_string(&dd.DeviceString);
        if !is_vdd_device_string(&dev_string) {
            continue;
        }

        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let wide_name: Vec<u16> = dev_name.encode_utf16().chain(std::iter::once(0)).collect();
        let has_mode = unsafe {
            EnumDisplaySettingsExW(
                PCWSTR(wide_name.as_ptr()),
                ENUM_CURRENT_SETTINGS,
                &mut dm,
                ENUM_DISPLAY_SETTINGS_FLAGS(0),
            )
        }
        .as_bool();

        let (width, height, refresh_hz) = if has_mode {
            (dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency)
        } else {
            (0, 0, 0)
        };

        out.push(VddDisplayInfo {
            device_name: dev_name,
            device_string: dev_string,
            width,
            height,
            refresh_hz,
            is_primary: (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0,
        });
    }

    out
}

#[cfg(not(target_os = "windows"))]
pub fn list_vdd_displays() -> Vec<VddDisplayInfo> {
    Vec::new()
}

/// Checks whether `device_name` currently advertises `mode` in Windows' display mode table.
#[cfg(target_os = "windows")]
pub fn supports_mode(device_name: &str, mode: VddResolution) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        EnumDisplaySettingsExW, DEVMODEW, ENUM_DISPLAY_SETTINGS_FLAGS,
        ENUM_DISPLAY_SETTINGS_MODE,
    };

    let wide_name: Vec<u16> = device_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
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

        if dm.dmPelsWidth == mode.width
            && dm.dmPelsHeight == mode.height
            && (dm.dmDisplayFrequency == mode.refresh_hz || mode.refresh_hz == 0)
        {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "windows"))]
pub fn supports_mode(_device_name: &str, _mode: VddResolution) -> bool {
    false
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
        assert!(is_vdd_device_string("Virtual Display Driver (HDR)"));
        assert!(!is_vdd_device_string("NVIDIA GeForce RTX 4090"));
    }
}
