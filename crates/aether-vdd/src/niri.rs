//! Native Arch Linux / Wayland `niri` compositor output discovery and dynamic virtual display
//! lifecycle (`niri msg --json outputs`, `niri msg action create-virtual-output`,
//! `niri msg output <name> mode <WxH@Hz>`, `niri msg action remove-virtual-output`).

use crate::display::{DisplayEntry, DisplayOwner, VddDisplayInfo};
use crate::{VddError, VddResolution};
use serde::Deserialize;
use std::collections::HashMap;
use std::process::Command;
use std::sync::OnceLock;

pub const NIRI_VIRTUAL_OUTPUT_NAME: &str = "AetherVDD-1";

pub fn is_niri_active() -> bool {
    std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty())
}

pub fn supports_virtual_output() -> bool {
    static SUPPORTS: OnceLock<bool> = OnceLock::new();
    *SUPPORTS.get_or_init(|| {
        if !is_niri_active() {
            return false;
        }
        Command::new("niri")
            .args(["msg", "action", "--help"])
            .output()
            .ok()
            .is_some_and(|out| {
                let s = String::from_utf8_lossy(&out.stdout);
                let e = String::from_utf8_lossy(&out.stderr);
                s.contains("create-virtual-output") || e.contains("create-virtual-output")
            })
    })
}

#[derive(Deserialize)]
struct NiriMode {
    width: u32,
    height: u32,
    #[serde(default)]
    refresh_rate: u32,
}

#[derive(Deserialize)]
struct NiriOutput {
    name: String,
    #[serde(default)]
    make: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    modes: Vec<NiriMode>,
    #[serde(default)]
    current_mode: Option<usize>,
}

pub fn list_niri_displays() -> Vec<DisplayEntry> {
    if !is_niri_active() {
        return Vec::new();
    }
    let Ok(out) = Command::new("niri")
        .args(["msg", "--json", "outputs"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(map) = serde_json::from_slice::<HashMap<String, NiriOutput>>(&out.stdout) else {
        return Vec::new();
    };
    let mut items: Vec<NiriOutput> = map.into_values().collect();
    // Keep physical/primary outputs ahead of dynamically created `AetherVDD-*` virtual outputs so
    // Screen 1 always stays at index 0 when adding or deleting the second virtual screen.
    items.sort_by(|a, b| {
        let av = a.name.starts_with("AetherVDD");
        let bv = b.name.starts_with("AetherVDD");
        av.cmp(&bv).then_with(|| a.name.cmp(&b.name))
    });
    items
        .into_iter()
        .enumerate()
        .map(|(i, o)| {
            let mode = o
                .current_mode
                .and_then(|idx| o.modes.get(idx))
                .or_else(|| o.modes.first());
            let (w, h, hz) = mode
                .map(|m| {
                    let hz = if m.refresh_rate > 1000 {
                        (m.refresh_rate + 500) / 1000
                    } else if m.refresh_rate > 0 {
                        m.refresh_rate
                    } else {
                        60
                    };
                    (m.width, m.height, hz)
                })
                .unwrap_or((1920, 1080, 60));
            let is_aether_vdd = o.name.eq_ignore_ascii_case(NIRI_VIRTUAL_OUTPUT_NAME)
                || o.name.starts_with("AetherVDD");
            DisplayEntry {
                device_name: o.name.clone(),
                device_string: if is_aether_vdd {
                    "Niri Virtual Display".into()
                } else {
                    format!("{} {}", o.make, o.model).trim().to_string()
                },
                adapter_device_id: if is_aether_vdd {
                    "niri-virtual-output".into()
                } else {
                    "niri-wayland".into()
                },
                owner: if is_aether_vdd {
                    DisplayOwner::Mtt
                } else {
                    DisplayOwner::Physical
                },
                attached: true,
                is_primary: i == 0,
                has_monitor: true,
                width: w,
                height: h,
                refresh_hz: hz,
            }
        })
        .collect()
}

pub fn create_virtual_output(mode: VddResolution) -> Result<VddDisplayInfo, VddError> {
    create_virtual_output_excluding(mode, &[])
}

pub fn create_virtual_output_excluding(
    mode: VddResolution,
    existing_names: &[String],
) -> Result<VddDisplayInfo, VddError> {
    if !supports_virtual_output() {
        return Err(VddError::UnsupportedPlatform);
    }
    let out_name = (1u32..=8)
        .map(|n| format!("AetherVDD-{n}"))
        .find(|cand| {
            !existing_names
                .iter()
                .any(|ex| ex.eq_ignore_ascii_case(cand))
        })
        .unwrap_or_else(|| NIRI_VIRTUAL_OUTPUT_NAME.to_string());
    let status = Command::new("niri")
        .args([
            "msg",
            "action",
            "create-virtual-output",
            "--name",
            &out_name,
            "--width",
            &mode.width.to_string(),
            "--height",
            &mode.height.to_string(),
            "--refresh-rate",
            &mode.refresh_hz.to_string(),
        ])
        .status()
        .map_err(|e| VddError::DisplayModeFailed(format!("failed to invoke niri msg: {e}")))?;
    if !status.success() {
        return Err(VddError::DisplayModeFailed(format!(
            "niri create-virtual-output exited with {status}"
        )));
    }
    std::thread::sleep(std::time::Duration::from_millis(180));
    Ok(VddDisplayInfo {
        device_name: out_name,
        device_string: "Niri Virtual Display".to_string(),
        width: mode.width,
        height: mode.height,
        refresh_hz: mode.refresh_hz,
        is_primary: false,
    })
}

pub fn apply_output_mode(device_name: &str, mode: VddResolution) -> Result<(), VddError> {
    if !is_niri_active() {
        return Err(VddError::UnsupportedPlatform);
    }
    let mode_arg = format!("{}x{}@{}", mode.width, mode.height, mode.refresh_hz);
    let status = Command::new("niri")
        .args(["msg", "output", device_name, "mode", &mode_arg])
        .status()
        .map_err(|e| VddError::DisplayModeFailed(format!("niri output mode failed: {e}")))?;
    if !status.success() {
        return Err(VddError::DisplayModeFailed(format!(
            "niri msg output {device_name} mode {mode_arg} failed"
        )));
    }
    Ok(())
}

pub fn remove_virtual_output(device_name: &str) -> Result<(), VddError> {
    if !supports_virtual_output() {
        return Ok(());
    }
    let _ = Command::new("niri")
        .args(["msg", "action", "remove-virtual-output", device_name])
        .status();
    Ok(())
}
