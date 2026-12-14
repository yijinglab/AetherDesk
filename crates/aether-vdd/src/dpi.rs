//! Instant, no-logoff per-monitor DPI scaling via Windows `DisplayConfigGetDeviceInfo` (-3)
//! and `DisplayConfigSetDeviceInfo` (-4), plus automatic host/client scale computation.

use crate::VddError;

/// Standard Windows DPI scale percentage steps.
pub const DPI_SCALE_STEPS: &[u32] = &[100, 125, 150, 175, 200, 225, 250, 300, 350, 400];

/// Snaps an arbitrary percentage to the nearest valid Windows DPI step (`100..=400`).
pub fn snap_dpi_percent(percent: u32) -> u32 {
    let clamped = percent.clamp(100, 400);
    *DPI_SCALE_STEPS
        .iter()
        .min_by_key(|&&step| step.abs_diff(clamped))
        .unwrap_or(&100)
}

/// Computes the ideal host DPI scale percentage when streaming a host display of `host_width`
/// physical pixels into a client viewport of `client_logical_width` pixels.
///
/// Example: `3840` (4K host) -> `1920` (1080p client) => `200%`.
pub fn compute_auto_dpi_percent(host_width: u32, client_logical_width: u32) -> u32 {
    if host_width == 0 || client_logical_width == 0 {
        return 100;
    }
    let raw = ((host_width as f64 / client_logical_width as f64) * 100.0).round() as u32;
    snap_dpi_percent(raw)
}

/// Computes the Windows relative DPI scale value (`i32`) for `target_percent` given the
/// `min_scale_rel` returned by `DISPLAYCONFIG_DEVICE_INFO_GET_DPI_SCALE (-3)`.
///
/// In Windows' undocumented DPI API, `min_scale_rel` is the negative offset from the OS
/// recommended scale down to 100% (`DPI_SCALE_STEPS[0]`), so `recommended_idx = (-min_scale_rel)`.
pub fn target_percent_to_relative_scale(
    target_percent: u32,
    min_scale_rel: i32,
    max_scale_rel: i32,
) -> i32 {
    let snapped = snap_dpi_percent(target_percent);
    let target_idx = DPI_SCALE_STEPS
        .iter()
        .position(|&s| s == snapped)
        .unwrap_or(0) as i32;
    let recommended_idx = -min_scale_rel;
    let rel = target_idx - recommended_idx;
    rel.clamp(min_scale_rel, max_scale_rel)
}

/// Converts `(min_scale_rel, cur_scale_rel)` back to a human-readable DPI percentage.
pub fn relative_scale_to_percent(min_scale_rel: i32, cur_scale_rel: i32) -> u32 {
    let idx = (cur_scale_rel - min_scale_rel).max(0) as usize;
    DPI_SCALE_STEPS
        .get(idx)
        .copied()
        .unwrap_or(*DPI_SCALE_STEPS.last().unwrap_or(&100))
}

#[cfg(target_os = "windows")]
mod win_dpi {
    use super::*;
    use windows::Win32::Devices::Display::{
        DisplayConfigGetDeviceInfo, DisplayConfigSetDeviceInfo, GetDisplayConfigBufferSizes,
        QueryDisplayConfig, DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME,
        DISPLAYCONFIG_DEVICE_INFO_HEADER, DISPLAYCONFIG_DEVICE_INFO_TYPE, DISPLAYCONFIG_MODE_INFO,
        DISPLAYCONFIG_PATH_INFO, DISPLAYCONFIG_SOURCE_DEVICE_NAME, QDC_ONLY_ACTIVE_PATHS,
    };
    use windows::Win32::Foundation::{ERROR_SUCCESS, LUID};

    const DISPLAYCONFIG_DEVICE_INFO_GET_DPI_SCALE: i32 = -3;
    const DISPLAYCONFIG_DEVICE_INFO_SET_DPI_SCALE: i32 = -4;

    #[repr(C)]
    struct DisplayConfigSourceDpiScaleGet {
        header: DISPLAYCONFIG_DEVICE_INFO_HEADER,
        min_scale_rel: i32,
        cur_scale_rel: i32,
        max_scale_rel: i32,
    }

    #[repr(C)]
    struct DisplayConfigSourceDpiScaleSet {
        header: DISPLAYCONFIG_DEVICE_INFO_HEADER,
        scale_rel: i32,
    }

    fn find_source_id_for_device(device_name: &str) -> Result<(LUID, u32), VddError> {
        unsafe {
            let mut path_count = 0u32;
            let mut mode_count = 0u32;
            if GetDisplayConfigBufferSizes(
                QDC_ONLY_ACTIVE_PATHS,
                &mut path_count,
                &mut mode_count,
            ) != ERROR_SUCCESS
            {
                return Err(VddError::DpiFailed(
                    "GetDisplayConfigBufferSizes failed".into(),
                ));
            }
            let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
            let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
            if QueryDisplayConfig(
                QDC_ONLY_ACTIVE_PATHS,
                &mut path_count,
                paths.as_mut_ptr(),
                &mut mode_count,
                modes.as_mut_ptr(),
                None,
            ) != ERROR_SUCCESS
            {
                return Err(VddError::DpiFailed("QueryDisplayConfig failed".into()));
            }
            paths.truncate(path_count as usize);

            for path in &paths {
                let mut src_name = DISPLAYCONFIG_SOURCE_DEVICE_NAME {
                    header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                        r#type: DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME,
                        size: std::mem::size_of::<DISPLAYCONFIG_SOURCE_DEVICE_NAME>() as u32,
                        adapterId: path.sourceInfo.adapterId,
                        id: path.sourceInfo.id,
                    },
                    ..Default::default()
                };
                if DisplayConfigGetDeviceInfo(&mut src_name.header) == 0 {
                    let len = src_name
                        .viewGdiDeviceName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(src_name.viewGdiDeviceName.len());
                    let gdi = String::from_utf16_lossy(&src_name.viewGdiDeviceName[..len]);
                    if gdi.eq_ignore_ascii_case(device_name) {
                        return Ok((path.sourceInfo.adapterId, path.sourceInfo.id));
                    }
                }
            }
        }
        Err(VddError::DpiFailed(format!(
            "active DisplayConfig source not found for {device_name}"
        )))
    }

    fn query_dpi_scale(adapter_id: LUID, source_id: u32) -> Result<(i32, i32, i32), VddError> {
        let mut req = DisplayConfigSourceDpiScaleGet {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_TYPE(DISPLAYCONFIG_DEVICE_INFO_GET_DPI_SCALE),
                size: std::mem::size_of::<DisplayConfigSourceDpiScaleGet>() as u32,
                adapterId: adapter_id,
                id: source_id,
            },
            min_scale_rel: 0,
            cur_scale_rel: 0,
            max_scale_rel: 0,
        };
        let rc = unsafe { DisplayConfigGetDeviceInfo(&mut req.header) };
        if rc != 0 {
            return Err(VddError::DpiFailed(format!(
                "DisplayConfigGetDeviceInfo(GET_DPI_SCALE) returned {rc}"
            )));
        }
        Ok((req.min_scale_rel, req.cur_scale_rel, req.max_scale_rel))
    }

    pub fn get_dpi_percent(device_name: &str) -> Result<u32, VddError> {
        // Impersonate the active console user when running inside `AetherDeskSvc` (`SYSTEM`) so
        // `DisplayConfigGetDeviceInfo(-3)` reads the user's real HKCU per-monitor DPI scale.
        let _imp = crate::display::ConsoleImpersonationGuard::try_impersonate();
        let (adapter_id, source_id) = find_source_id_for_device(device_name)?;
        let (min_rel, cur_rel, _) = query_dpi_scale(adapter_id, source_id)?;
        Ok(relative_scale_to_percent(min_rel, cur_rel))
    }

    pub fn set_dpi_percent(device_name: &str, target_percent: u32) -> Result<u32, VddError> {
        let _imp = crate::display::ConsoleImpersonationGuard::try_impersonate();
        let (adapter_id, source_id) = find_source_id_for_device(device_name)?;
        let (min_rel, _, max_rel) = query_dpi_scale(adapter_id, source_id)?;
        let scale_rel = target_percent_to_relative_scale(target_percent, min_rel, max_rel);
        let req = DisplayConfigSourceDpiScaleSet {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_TYPE(DISPLAYCONFIG_DEVICE_INFO_SET_DPI_SCALE),
                size: std::mem::size_of::<DisplayConfigSourceDpiScaleSet>() as u32,
                adapterId: adapter_id,
                id: source_id,
            },
            scale_rel,
        };
        let rc = unsafe { DisplayConfigSetDeviceInfo(&req.header) };
        if rc != 0 {
            return Err(VddError::DpiFailed(format!(
                "DisplayConfigSetDeviceInfo(SET_DPI_SCALE) returned {rc}"
            )));
        }
        Ok(relative_scale_to_percent(min_rel, scale_rel))
    }
}

/// Reads the current DPI scale percentage (e.g. `100`, `150`, `200`) for `device_name`.
pub fn get_dpi_percent(device_name: &str) -> Result<u32, VddError> {
    #[cfg(target_os = "windows")]
    {
        win_dpi::get_dpi_percent(device_name)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = device_name;
        Err(VddError::UnsupportedPlatform)
    }
}

/// Applies a new DPI scale percentage (snapped to Windows' valid step table) without logging off.
pub fn set_dpi_percent(device_name: &str, target_percent: u32) -> Result<u32, VddError> {
    #[cfg(target_os = "windows")]
    {
        win_dpi::set_dpi_percent(device_name, target_percent)
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos::apply_dpi(device_name, target_percent)
    }
    #[cfg(target_os = "linux")]
    {
        crate::niri::apply_output_dpi(device_name, target_percent)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = (device_name, target_percent);
        Err(VddError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snaps_and_computes_auto_dpi() {
        assert_eq!(compute_auto_dpi_percent(3840, 1920), 200);
        assert_eq!(compute_auto_dpi_percent(2560, 1920), 125);
        assert_eq!(compute_auto_dpi_percent(1920, 1920), 100);
        assert_eq!(snap_dpi_percent(160), 150);
        assert_eq!(snap_dpi_percent(500), 400);
    }

    #[test]
    fn converts_relative_dpi_scale_accurately() {
        // Suppose Windows recommends 150% (index 2): min_rel = -2 (100%), max_rel = 4 (300%).
        assert_eq!(target_percent_to_relative_scale(100, -2, 4), -2);
        assert_eq!(target_percent_to_relative_scale(150, -2, 4), 0);
        assert_eq!(target_percent_to_relative_scale(200, -2, 4), 2);
        assert_eq!(relative_scale_to_percent(-2, 2), 200);
    }
}
