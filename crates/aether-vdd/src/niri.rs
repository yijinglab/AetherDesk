//! Linux multi-backend virtual display lifecycle & output discovery for Arch Linux / Ubuntu:
//! 1. Native Wayland compositor virtual outputs:
//!    - `niri` (`niri msg [action] create-virtual-output` / `output <name> on|mode|scale|off`)
//!    - `Hyprland` (`hyprctl output create headless` / `keyword monitor` / `output remove`)
//!    - `Sway` (`swaymsg create_output` / `output <name> mode|scale|unplug`)
//! 2. Linux kernel `vkms` (Virtual Kernel Modesetting — ConfigFS on Linux 6.15+ or `modprobe vkms`)
//!    so upstream Arch Linux `niri`, KDE Plasma, and GNOME can hot-plug a real DRM `Virtual-*`
//!    output on demand.
//! 3. X11 `xrandr` disconnected-connector virtual output fallback.

use crate::display::{DisplayEntry, DisplayOwner, VddDisplayInfo};
use crate::{VddError, VddResolution};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const NIRI_VIRTUAL_OUTPUT_NAME: &str = "AetherVDD-1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NiriVirtualCli {
    None,
    /// `niri msg create-virtual-output ...`
    TopLevel,
    /// `niri msg action create-virtual-output ...`
    ActionSubcommand,
}

#[derive(Debug, Clone)]
enum CreatedLinuxVdd {
    NiriNative(NiriVirtualCli),
    NiriDormantVirtual,
    Hyprland,
    Sway,
    VkmsConfigFs(String),
    VkmsModule,
    X11Randr { mode_name: String },
}

fn active_linux_vdds() -> &'static Mutex<HashMap<String, CreatedLinuxVdd>> {
    static MAP: OnceLock<Mutex<HashMap<String, CreatedLinuxVdd>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn is_niri_active() -> bool {
    std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty())
}

pub fn is_hyprland_active() -> bool {
    std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some_and(|v| !v.is_empty())
}

pub fn is_sway_active() -> bool {
    std::env::var_os("SWAYSOCK").is_some_and(|v| !v.is_empty())
}

fn is_wayland_active() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || is_niri_active()
        || is_hyprland_active()
        || is_sway_active()
}

fn is_x11_active() -> bool {
    !is_wayland_active() && std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
}

fn niri_virtual_cli() -> NiriVirtualCli {
    static CLI: OnceLock<NiriVirtualCli> = OnceLock::new();
    *CLI.get_or_init(|| {
        if !is_niri_active() {
            return NiriVirtualCli::None;
        }
        let check = |args: &[&str]| {
            Command::new("niri")
                .args(args)
                .output()
                .ok()
                .is_some_and(|out| {
                    let s = String::from_utf8_lossy(&out.stdout);
                    let e = String::from_utf8_lossy(&out.stderr);
                    s.contains("create-virtual-output") || e.contains("create-virtual-output")
                })
        };
        if check(&["msg", "--help"]) {
            NiriVirtualCli::TopLevel
        } else if check(&["msg", "action", "--help"]) {
            NiriVirtualCli::ActionSubcommand
        } else {
            NiriVirtualCli::None
        }
    })
}

fn is_virtual_output_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("aethervdd")
        || lower.starts_with("headless-")
        || lower.starts_with("virtual-")
        || lower.starts_with("virtual")
}

/// Returns `true` whenever a Linux display backend can attempt virtual screen creation
/// (native compositor IPC, kernel `vkms`, or X11 `xrandr`).
pub fn supports_virtual_output() -> bool {
    is_niri_active() || is_hyprland_active() || is_sway_active() || is_wayland_active() || is_x11_active()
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

fn query_niri_outputs_raw() -> Vec<NiriOutput> {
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
    serde_json::from_slice::<HashMap<String, NiriOutput>>(&out.stdout)
        .map(|m| m.into_values().collect())
        .unwrap_or_default()
}

#[derive(Deserialize)]
struct HyprMonitor {
    name: String,
    #[serde(default)]
    description: String,
    width: u32,
    height: u32,
    #[serde(rename = "refreshRate", default)]
    refresh_rate: f64,
    #[serde(default)]
    disabled: bool,
}

fn list_hyprland_displays() -> Vec<DisplayEntry> {
    let Ok(out) = Command::new("hyprctl").args(["-j", "monitors"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(mut items) = serde_json::from_slice::<Vec<HyprMonitor>>(&out.stdout) else {
        return Vec::new();
    };
    let owned = active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    items.sort_by(|a, b| {
        let av = is_virtual_output_name(&a.name) || owned.iter().any(|k| k.eq_ignore_ascii_case(&a.name));
        let bv = is_virtual_output_name(&b.name) || owned.iter().any(|k| k.eq_ignore_ascii_case(&b.name));
        av.cmp(&bv).then_with(|| a.name.cmp(&b.name))
    });
    items
        .into_iter()
        .filter(|m| !m.disabled && m.width > 0 && m.height > 0)
        .enumerate()
        .map(|(i, m)| {
            let is_vdd = is_virtual_output_name(&m.name)
                || owned.iter().any(|k| k.eq_ignore_ascii_case(&m.name));
            let hz = if m.refresh_rate >= 24.0 && m.refresh_rate <= 240.0 {
                m.refresh_rate.round() as u32
            } else {
                60
            };
            DisplayEntry {
                device_name: m.name,
                device_string: if is_vdd {
                    "Hyprland Virtual Display".into()
                } else if m.description.is_empty() {
                    "Hyprland Display".into()
                } else {
                    m.description
                },
                adapter_device_id: if is_vdd {
                    "hyprland-headless".into()
                } else {
                    "hyprland-wayland".into()
                },
                owner: if is_vdd {
                    DisplayOwner::Mtt
                } else {
                    DisplayOwner::Physical
                },
                attached: true,
                is_primary: i == 0,
                has_monitor: true,
                width: m.width,
                height: m.height,
                refresh_hz: hz,
            }
        })
        .collect()
}

#[derive(Deserialize)]
struct SwayMode {
    width: u32,
    height: u32,
    #[serde(default)]
    refresh: u32,
}

#[derive(Deserialize)]
struct SwayOutput {
    name: String,
    #[serde(default)]
    make: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    active: bool,
    #[serde(default)]
    current_mode: Option<SwayMode>,
}

fn list_sway_displays() -> Vec<DisplayEntry> {
    let Ok(out) = Command::new("swaymsg").args(["-t", "get_outputs"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(mut items) = serde_json::from_slice::<Vec<SwayOutput>>(&out.stdout) else {
        return Vec::new();
    };
    let owned = active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    items.sort_by(|a, b| {
        let av = is_virtual_output_name(&a.name) || owned.iter().any(|k| k.eq_ignore_ascii_case(&a.name));
        let bv = is_virtual_output_name(&b.name) || owned.iter().any(|k| k.eq_ignore_ascii_case(&b.name));
        av.cmp(&bv).then_with(|| a.name.cmp(&b.name))
    });
    items
        .into_iter()
        .filter(|o| o.active)
        .enumerate()
        .map(|(i, o)| {
            let (w, h, hz) = o
                .current_mode
                .map(|m| {
                    let hz = if m.refresh > 1000 {
                        (m.refresh + 500) / 1000
                    } else if m.refresh > 0 {
                        m.refresh
                    } else {
                        60
                    };
                    (m.width, m.height, hz)
                })
                .unwrap_or((1920, 1080, 60));
            let is_vdd = is_virtual_output_name(&o.name)
                || owned.iter().any(|k| k.eq_ignore_ascii_case(&o.name));
            DisplayEntry {
                device_name: o.name,
                device_string: if is_vdd {
                    "Sway Virtual Display".into()
                } else {
                    format!("{} {}", o.make, o.model).trim().to_string()
                },
                adapter_device_id: if is_vdd {
                    "sway-headless".into()
                } else {
                    "sway-wayland".into()
                },
                owner: if is_vdd {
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

fn list_xrandr_displays() -> Vec<DisplayEntry> {
    let Ok(out) = Command::new("xrandr").args(["--listmonitors"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let owned = active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut out_vec = Vec::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let geom = parts[2];
        let name = parts[parts.len() - 1].to_string();
        let mut w = 1920u32;
        let mut h = 1080u32;
        if let Some((wp, rest)) = geom.split_once('/') {
            if let Ok(pw) = wp.parse::<u32>() {
                w = pw;
            }
            if let Some((_, after_x)) = rest.split_once('x') {
                if let Some((hp, _)) = after_x.split_once('/') {
                    if let Ok(ph) = hp.parse::<u32>() {
                        h = ph;
                    }
                }
            }
        }
        let is_vdd = owned.iter().any(|k| k.eq_ignore_ascii_case(&name))
            || is_virtual_output_name(&name);
        out_vec.push(DisplayEntry {
            device_name: name,
            device_string: if is_vdd {
                "X11 Virtual Display".into()
            } else {
                "X11 Display".into()
            },
            adapter_device_id: if is_vdd {
                "x11-xrandr-vdd".into()
            } else {
                "x11-xrandr".into()
            },
            owner: if is_vdd {
                DisplayOwner::Mtt
            } else {
                DisplayOwner::Physical
            },
            attached: true,
            is_primary: parts[1].contains('*'),
            has_monitor: true,
            width: w,
            height: h,
            refresh_hz: 60,
        });
    }
    out_vec.sort_by(|a, b| {
        let av = a.owner == DisplayOwner::Mtt;
        let bv = b.owner == DisplayOwner::Mtt;
        av.cmp(&bv).then_with(|| b.is_primary.cmp(&a.is_primary))
    });
    out_vec
}

pub fn list_niri_displays() -> Vec<DisplayEntry> {
    if is_niri_active() {
        let mut items = query_niri_outputs_raw();
        let owned = active_linux_vdds()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        // Keep physical/primary outputs ahead of dynamically created virtual outputs so Screen 1
        // always stays at index 0 when adding or deleting the second virtual screen.
        items.sort_by(|a, b| {
            let av = is_virtual_output_name(&a.name)
                || owned.iter().any(|k| k.eq_ignore_ascii_case(&a.name));
            let bv = is_virtual_output_name(&b.name)
                || owned.iter().any(|k| k.eq_ignore_ascii_case(&b.name));
            av.cmp(&bv).then_with(|| a.name.cmp(&b.name))
        });
        return items
            .into_iter()
            .filter(|o| o.current_mode.is_some())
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
                let is_aether_vdd = is_virtual_output_name(&o.name)
                    || owned.iter().any(|k| k.eq_ignore_ascii_case(&o.name));
                DisplayEntry {
                    device_name: o.name,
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
            .collect();
    }
    if is_hyprland_active() {
        let h = list_hyprland_displays();
        if !h.is_empty() {
            return h;
        }
    }
    if is_sway_active() {
        let s = list_sway_displays();
        if !s.is_empty() {
            return s;
        }
    }
    if is_x11_active() {
        return list_xrandr_displays();
    }
    Vec::new()
}

fn run_privileged_shell(script: &str) -> Result<String, String> {
    let is_root = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
        == Some(0);
    if is_root {
        let out = Command::new("sh")
            .args(["-c", script])
            .output()
            .map_err(|e| format!("sh failed: {e}"))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    // Try passwordless sudo first if configured, then native Arch/Wayland Polkit (`pkexec`).
    if let Ok(out) = Command::new("sudo")
        .args(["-n", "sh", "-c", script])
        .output()
    {
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    }
    let out = Command::new("pkexec")
        .args(["sh", "-c", script])
        .output()
        .map_err(|e| format!("无法调用 pkexec ({e})"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            format!("pkexec exited with {}", out.status)
        } else {
            err
        })
    }
}

fn try_create_vkms_virtual_display(
    mode: VddResolution,
    pre_names: &[String],
) -> Result<VddDisplayInfo, VddError> {
    let inst_name = (1u32..=8)
        .map(|n| format!("aether-vdd-{n}"))
        .find(|n| !Path::new(&format!("/sys/kernel/config/vkms/{n}")).exists())
        .unwrap_or_else(|| "aether-vdd-1".to_string());

    // Script creates a Linux 6.15+ VKMS ConfigFS virtual DRM connector when supported, or falls
    // back to loading the standard `vkms` kernel module (which exposes `Virtual-1`).
    let setup_script = format!(
        r#"set -e
if ! mountpoint -q /sys/kernel/config 2>/dev/null; then
  mount -t configfs none /sys/kernel/config 2>/dev/null || true
fi
modprobe vkms
if [ -d /sys/kernel/config/vkms ]; then
  DEV="/sys/kernel/config/vkms/{inst_name}"
  if [ -d "$DEV" ]; then
    echo 0 > "$DEV/enabled" 2>/dev/null || true
    rm -rf "$DEV" 2>/dev/null || true
  fi
  mkdir -p "$DEV/planes/plane0" "$DEV/planes/plane1" "$DEV/crtcs/crtc0" "$DEV/encoders/encoder0" "$DEV/connectors/connector0"
  echo 1 > "$DEV/planes/plane0/type"
  echo 2 > "$DEV/planes/plane1/type" 2>/dev/null || true
  ln -s "$DEV/crtcs/crtc0" "$DEV/planes/plane0/possible_crtcs/crtc0"
  ln -s "$DEV/crtcs/crtc0" "$DEV/planes/plane1/possible_crtcs/crtc0" 2>/dev/null || true
  ln -s "$DEV/crtcs/crtc0" "$DEV/encoders/encoder0/possible_crtcs/crtc0"
  ln -s "$DEV/encoders/encoder0" "$DEV/connectors/connector0/possible_encoders/encoder0"
  echo 1 > "$DEV/connectors/connector0/status" 2>/dev/null || true
  echo 1 > "$DEV/enabled"
  echo "VKMS_CONFIGFS"
else
  echo "VKMS_MODULE"
fi
"#
    );

    // If ConfigFS directory is already writable by current user (e.g. via udev rule), skip pkexec!
    let vkms_mode = if Path::new("/sys/kernel/config/vkms").exists()
        && std::fs::create_dir(format!("/sys/kernel/config/vkms/{inst_name}")).is_ok()
    {
        let _ = std::fs::remove_dir(format!("/sys/kernel/config/vkms/{inst_name}"));
        let out = Command::new("sh")
            .args(["-c", &setup_script])
            .output()
            .map_err(|e| VddError::DisplayModeFailed(format!("vkms setup failed: {e}")))?;
        if !out.status.success() {
            return Err(VddError::DisplayModeFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        run_privileged_shell(&setup_script).map_err(|e| {
            VddError::DisplayModeFailed(format!(
                "Arch Linux 创建虚拟屏需要加载内核 vkms 驱动 ({e})；若未运行 Polkit 弹窗代理，请先执行一次 `sudo modprobe vkms` 或升级支持 `create-virtual-output` 的 Niri"
            ))
        })?
    };

    let backend_tag = if vkms_mode.contains("VKMS_CONFIGFS") {
        CreatedLinuxVdd::VkmsConfigFs(inst_name.clone())
    } else {
        CreatedLinuxVdd::VkmsModule
    };

    // Wait up to 3.0s for the compositor (Niri / Hyprland / Sway / Wayland) to hot-plug the new
    // `Virtual-*` DRM output.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut found_name: Option<String> = None;
    while Instant::now() < deadline {
        if is_niri_active() {
            // Also wake up any newly attached output that Niri registered as `off`.
            for raw in query_niri_outputs_raw() {
                if !pre_names
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&raw.name))
                {
                    if raw.current_mode.is_none() {
                        let _ = Command::new("niri")
                            .args(["msg", "output", &raw.name, "on"])
                            .status();
                    }
                    found_name = Some(raw.name);
                    break;
                }
            }
        } else {
            let live = list_niri_displays();
            if let Some(entry) = live.iter().find(|d| {
                !pre_names
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&d.device_name))
            }) {
                found_name = Some(entry.device_name.clone());
            }
        }
        if found_name.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    let Some(dev_name) = found_name else {
        let _ = teardown_vkms_backend(&backend_tag);
        return Err(VddError::Timeout(
            "内核 vkms 已加载，但合成器未热插拔出 Virtual 输出（Niri 需支持二次 DRM 节点或使用支持 create-virtual-output 的版本）".into(),
        ));
    };

    active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(dev_name.clone(), backend_tag);

    let _ = apply_output_mode(&dev_name, mode);
    std::thread::sleep(Duration::from_millis(160));
    let (aw, ah, ahz) = list_niri_displays()
        .into_iter()
        .find(|d| d.device_name.eq_ignore_ascii_case(&dev_name))
        .map(|d| (d.width, d.height, d.refresh_hz))
        .unwrap_or((mode.width, mode.height, mode.refresh_hz));

    Ok(VddDisplayInfo {
        device_name: dev_name,
        device_string: "Linux VKMS Virtual Display".into(),
        width: aw,
        height: ah,
        refresh_hz: ahz,
        is_primary: false,
    })
}

fn teardown_vkms_backend(tag: &CreatedLinuxVdd) -> Result<(), String> {
    match tag {
        CreatedLinuxVdd::VkmsConfigFs(inst) => {
            let script = format!(
                r#"DEV="/sys/kernel/config/vkms/{inst}"
if [ -d "$DEV" ]; then
  echo 0 > "$DEV/enabled" 2>/dev/null || true
  rm -f "$DEV"/connectors/*/possible_encoders/* "$DEV"/encoders/*/possible_crtcs/* "$DEV"/planes/*/possible_crtcs/* 2>/dev/null || true
  rmdir "$DEV"/connectors/* "$DEV"/encoders/* "$DEV"/crtcs/* "$DEV"/planes/* "$DEV" 2>/dev/null || true
fi"#
            );
            if Path::new(&format!("/sys/kernel/config/vkms/{inst}")).exists() {
                if Command::new("sh")
                    .args(["-c", &script])
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    return Ok(());
                }
                let _ = run_privileged_shell(&script);
            }
            Ok(())
        }
        CreatedLinuxVdd::VkmsModule => {
            let _ = run_privileged_shell("modprobe -r vkms 2>/dev/null || true");
            Ok(())
        }
        _ => Ok(()),
    }
}

fn try_create_x11_xrandr_virtual(
    mode: VddResolution,
    pre_names: &[String],
) -> Result<VddDisplayInfo, VddError> {
    let q_out = Command::new("xrandr")
        .arg("--query")
        .output()
        .map_err(|e| VddError::DisplayModeFailed(format!("xrandr failed: {e}")))?;
    if !q_out.status.success() {
        return Err(VddError::DisplayModeFailed("xrandr --query failed".into()));
    }
    let text = String::from_utf8_lossy(&q_out.stdout);
    let mut free_conn: Option<String> = None;
    for line in text.lines() {
        if line.contains(" disconnected") {
            if let Some(name) = line.split_whitespace().next() {
                if !pre_names.iter().any(|p| p.eq_ignore_ascii_case(name)) {
                    free_conn = Some(name.to_string());
                    break;
                }
            }
        }
    }
    let Some(conn) = free_conn else {
        return Err(VddError::DisplayModeFailed(
            "X11 xrandr 未找到可用的空余虚拟/未连接显示端口".into(),
        ));
    };
    let cvt_out = Command::new("cvt")
        .args([
            &mode.width.to_string(),
            &mode.height.to_string(),
            &mode.refresh_hz.to_string(),
        ])
        .output()
        .map_err(|e| VddError::DisplayModeFailed(format!("cvt failed: {e}")))?;
    let cvt_txt = String::from_utf8_lossy(&cvt_out.stdout);
    let modeline = cvt_txt
        .lines()
        .find(|l| l.trim_start().starts_with("Modeline "))
        .ok_or_else(|| VddError::DisplayModeFailed("cvt returned no Modeline".into()))?;
    let tokens: Vec<String> = modeline
        .trim_start()
        .strip_prefix("Modeline ")
        .unwrap_or("")
        .split_whitespace()
        .map(|t| t.trim_matches('"').to_string())
        .collect();
    if tokens.len() < 10 {
        return Err(VddError::DisplayModeFailed("malformed cvt Modeline".into()));
    }
    let mode_name = format!("Aether_{}x{}_{}", mode.width, mode.height, mode.refresh_hz);
    let mut newmode_args = vec!["--newmode".to_string(), mode_name.clone()];
    newmode_args.extend(tokens[1..].iter().cloned());
    let _ = Command::new("xrandr").args(&newmode_args).status();
    let add_st = Command::new("xrandr")
        .args(["--addmode", &conn, &mode_name])
        .status()
        .map_err(|e| VddError::DisplayModeFailed(format!("xrandr --addmode failed: {e}")))?;
    if !add_st.success() {
        return Err(VddError::DisplayModeFailed(format!(
            "xrandr --addmode {conn} {mode_name} failed"
        )));
    }
    let primary = pre_names.first().cloned();
    let mut enable_args = vec![
        "--output".to_string(),
        conn.clone(),
        "--mode".to_string(),
        mode_name.clone(),
    ];
    if let Some(pri) = primary {
        enable_args.push("--right-of".into());
        enable_args.push(pri);
    }
    let en_st = Command::new("xrandr")
        .args(&enable_args)
        .status()
        .map_err(|e| VddError::DisplayModeFailed(format!("xrandr enable failed: {e}")))?;
    if !en_st.success() {
        return Err(VddError::DisplayModeFailed(format!(
            "xrandr failed to enable {conn}"
        )));
    }
    active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(conn.clone(), CreatedLinuxVdd::X11Randr { mode_name });
    std::thread::sleep(Duration::from_millis(160));
    Ok(VddDisplayInfo {
        device_name: conn,
        device_string: "X11 Virtual Display".into(),
        width: mode.width,
        height: mode.height,
        refresh_hz: mode.refresh_hz,
        is_primary: false,
    })
}

pub fn create_virtual_output(mode: VddResolution) -> Result<VddDisplayInfo, VddError> {
    create_virtual_output_excluding(mode, &[])
}

pub fn create_virtual_output_excluding(
    mode: VddResolution,
    existing_names: &[String],
) -> Result<VddDisplayInfo, VddError> {
    let mut pre_names: Vec<String> = list_niri_displays()
        .into_iter()
        .map(|d| d.device_name)
        .collect();
    for ex in existing_names {
        if !pre_names.iter().any(|p| p.eq_ignore_ascii_case(ex)) {
            pre_names.push(ex.clone());
        }
    }

    // 1. Niri native IPC (`create-virtual-output` or pre-loaded dormant `Virtual-*` output)
    if is_niri_active() {
        let cli = niri_virtual_cli();
        if cli != NiriVirtualCli::None {
            let out_name = (1u32..=8)
                .map(|n| format!("AetherVDD-{n}"))
                .find(|cand| !pre_names.iter().any(|ex| ex.eq_ignore_ascii_case(cand)))
                .unwrap_or_else(|| NIRI_VIRTUAL_OUTPUT_NAME.to_string());
            let mut args: Vec<String> = vec!["msg".into()];
            if cli == NiriVirtualCli::ActionSubcommand {
                args.push("action".into());
            }
            args.extend([
                "create-virtual-output".into(),
                "--name".into(),
                out_name.clone(),
                "--width".into(),
                mode.width.to_string(),
                "--height".into(),
                mode.height.to_string(),
                "--refresh-rate".into(),
                mode.refresh_hz.to_string(),
            ]);
            let status = Command::new("niri")
                .args(&args)
                .status()
                .map_err(|e| VddError::DisplayModeFailed(format!("failed to invoke niri msg: {e}")))?;
            if status.success() {
                active_linux_vdds()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(out_name.clone(), CreatedLinuxVdd::NiriNative(cli));
                std::thread::sleep(Duration::from_millis(180));
                return Ok(VddDisplayInfo {
                    device_name: out_name,
                    device_string: "Niri Virtual Display".to_string(),
                    width: mode.width,
                    height: mode.height,
                    refresh_hz: mode.refresh_hz,
                    is_primary: false,
                });
            }
        }
        // Check if a dormant (turned-off) `Virtual-*` output already exists in Niri (e.g. from
        // `vkms` loaded at boot) -> wake it instantly with ZERO root privilege!
        for raw in query_niri_outputs_raw() {
            if raw.current_mode.is_none() && is_virtual_output_name(&raw.name) {
                let st = Command::new("niri")
                    .args(["msg", "output", &raw.name, "on"])
                    .status();
                if st.is_ok_and(|s| s.success()) {
                    active_linux_vdds()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(raw.name.clone(), CreatedLinuxVdd::NiriDormantVirtual);
                    let _ = apply_output_mode(&raw.name, mode);
                    std::thread::sleep(Duration::from_millis(160));
                    let (aw, ah, ahz) = list_niri_displays()
                        .into_iter()
                        .find(|d| d.device_name.eq_ignore_ascii_case(&raw.name))
                        .map(|d| (d.width, d.height, d.refresh_hz))
                        .unwrap_or((mode.width, mode.height, mode.refresh_hz));
                    return Ok(VddDisplayInfo {
                        device_name: raw.name,
                        device_string: "Niri Virtual Display".into(),
                        width: aw,
                        height: ah,
                        refresh_hz: ahz,
                        is_primary: false,
                    });
                }
            }
        }
    }

    // 2. Hyprland native headless output (`hyprctl output create headless`)
    if is_hyprland_active() {
        let out_name = (1u32..=8)
            .map(|n| format!("AetherVDD-{n}"))
            .find(|cand| !pre_names.iter().any(|ex| ex.eq_ignore_ascii_case(cand)))
            .unwrap_or_else(|| NIRI_VIRTUAL_OUTPUT_NAME.to_string());
        let st = Command::new("hyprctl")
            .args(["output", "create", "headless", &out_name])
            .status()
            .map_err(|e| VddError::DisplayModeFailed(format!("hyprctl failed: {e}")))?;
        if st.success() {
            let rule = format!("{out_name},{}x{}@{},auto,1", mode.width, mode.height, mode.refresh_hz);
            let _ = Command::new("hyprctl")
                .args(["keyword", "monitor", &rule])
                .status();
            active_linux_vdds()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(out_name.clone(), CreatedLinuxVdd::Hyprland);
            std::thread::sleep(Duration::from_millis(180));
            return Ok(VddDisplayInfo {
                device_name: out_name,
                device_string: "Hyprland Virtual Display".into(),
                width: mode.width,
                height: mode.height,
                refresh_hz: mode.refresh_hz,
                is_primary: false,
            });
        }
    }

    // 3. Sway native headless output (`swaymsg create_output`)
    if is_sway_active() {
        let st = Command::new("swaymsg")
            .arg("create_output")
            .status()
            .map_err(|e| VddError::DisplayModeFailed(format!("swaymsg failed: {e}")))?;
        if st.success() {
            std::thread::sleep(Duration::from_millis(180));
            if let Some(created) = list_sway_displays().into_iter().find(|d| {
                !pre_names
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&d.device_name))
            }) {
                let name = created.device_name;
                active_linux_vdds()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(name.clone(), CreatedLinuxVdd::Sway);
                let _ = apply_output_mode(&name, mode);
                std::thread::sleep(Duration::from_millis(120));
                return Ok(VddDisplayInfo {
                    device_name: name,
                    device_string: "Sway Virtual Display".into(),
                    width: mode.width,
                    height: mode.height,
                    refresh_hz: mode.refresh_hz,
                    is_primary: false,
                });
            }
        }
    }

    // 4. Wayland kernel `vkms` fallback (upstream Arch Linux Niri / KDE / GNOME)
    if is_wayland_active() {
        return try_create_vkms_virtual_display(mode, &pre_names);
    }

    // 5. X11 `xrandr` fallback
    if is_x11_active() {
        return try_create_x11_xrandr_virtual(mode, &pre_names);
    }

    Err(VddError::DisplayModeFailed(
        "未检测到支持的 Linux Wayland/X11 显示环境，无法新建虚拟屏".into(),
    ))
}

pub fn apply_output_mode(device_name: &str, mode: VddResolution) -> Result<(), VddError> {
    let mode_arg = format!("{}x{}@{}", mode.width, mode.height, mode.refresh_hz);
    if is_niri_active() {
        // Try `--custom` first (required for arbitrary resolutions on VKMS / Virtual-* outputs),
        // then standard advertised `mode`.
        let custom_ok = Command::new("niri")
            .args(["msg", "output", device_name, "mode", "--custom", &mode_arg])
            .status()
            .is_ok_and(|s| s.success());
        if custom_ok {
            return Ok(());
        }
        let status = Command::new("niri")
            .args(["msg", "output", device_name, "mode", &mode_arg])
            .status()
            .map_err(|e| VddError::DisplayModeFailed(format!("niri output mode failed: {e}")))?;
        if status.success() {
            return Ok(());
        }
        return Err(VddError::DisplayModeFailed(format!(
            "niri msg output {device_name} mode {mode_arg} failed"
        )));
    }
    if is_hyprland_active() {
        let rule = format!("{device_name},{mode_arg},auto,1");
        let status = Command::new("hyprctl")
            .args(["keyword", "monitor", &rule])
            .status()
            .map_err(|e| VddError::DisplayModeFailed(format!("hyprctl monitor failed: {e}")))?;
        if status.success() {
            return Ok(());
        }
    }
    if is_sway_active() {
        let status = Command::new("swaymsg")
            .args(["output", device_name, "mode", &format!("{mode_arg}Hz")])
            .status()
            .map_err(|e| VddError::DisplayModeFailed(format!("swaymsg mode failed: {e}")))?;
        if status.success() {
            return Ok(());
        }
    }
    if Command::new("wlr-randr")
        .args(["--output", device_name, "--custom-mode", &mode_arg])
        .status()
        .is_ok_and(|s| s.success())
    {
        return Ok(());
    }
    Err(VddError::DisplayModeFailed(format!(
        "failed to apply {mode_arg} on {device_name}"
    )))
}

pub fn apply_output_dpi(device_name: &str, target_percent: u32) -> Result<u32, VddError> {
    let snapped = crate::dpi::snap_dpi_percent(target_percent);
    let scale = format!("{:.2}", snapped as f64 / 100.0);
    if is_niri_active() {
        let ok = Command::new("niri")
            .args(["msg", "output", device_name, "scale", &scale])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Ok(snapped);
        }
    }
    if is_sway_active() {
        let ok = Command::new("swaymsg")
            .args(["output", device_name, "scale", &scale])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Ok(snapped);
        }
    }
    if is_hyprland_active() {
        let rule = format!("{device_name},preferred,auto,{scale}");
        let ok = Command::new("hyprctl")
            .args(["keyword", "monitor", &rule])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Ok(snapped);
        }
    }
    Err(VddError::DpiFailed(format!(
        "failed to apply scale {scale} on {device_name}"
    )))
}

pub fn remove_virtual_output(device_name: &str) -> Result<(), VddError> {
    let tag = active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(device_name);
    match tag {
        Some(CreatedLinuxVdd::NiriNative(cli)) => {
            let mut args = vec!["msg"];
            if cli == NiriVirtualCli::ActionSubcommand {
                args.push("action");
            }
            args.extend(["remove-virtual-output", device_name]);
            let _ = Command::new("niri").args(args).status();
        }
        Some(CreatedLinuxVdd::NiriDormantVirtual) => {
            let _ = Command::new("niri")
                .args(["msg", "output", device_name, "off"])
                .status();
        }
        Some(CreatedLinuxVdd::Hyprland) => {
            let _ = Command::new("hyprctl")
                .args(["output", "remove", device_name])
                .status();
        }
        Some(CreatedLinuxVdd::Sway) => {
            let _ = Command::new("swaymsg")
                .args(["output", device_name, "unplug"])
                .status();
        }
        Some(vkms @ (CreatedLinuxVdd::VkmsConfigFs(_) | CreatedLinuxVdd::VkmsModule)) => {
            if is_niri_active() {
                let _ = Command::new("niri")
                    .args(["msg", "output", device_name, "off"])
                    .status();
            }
            let _ = teardown_vkms_backend(&vkms);
        }
        Some(CreatedLinuxVdd::X11Randr { mode_name }) => {
            let _ = Command::new("xrandr")
                .args(["--output", device_name, "--off"])
                .status();
            let _ = Command::new("xrandr")
                .args(["--delmode", device_name, &mode_name])
                .status();
            let _ = Command::new("xrandr")
                .args(["--rmmode", &mode_name])
                .status();
        }
        None => {
            // Best-effort cleanup if adopted from a previous run
            if is_niri_active() {
                let cli = niri_virtual_cli();
                if cli != NiriVirtualCli::None {
                    let mut args = vec!["msg"];
                    if cli == NiriVirtualCli::ActionSubcommand {
                        args.push("action");
                    }
                    args.extend(["remove-virtual-output", device_name]);
                    let _ = Command::new("niri").args(args).status();
                } else {
                    let _ = Command::new("niri")
                        .args(["msg", "output", device_name, "off"])
                        .status();
                }
            } else if is_hyprland_active() {
                let _ = Command::new("hyprctl")
                    .args(["output", "remove", device_name])
                    .status();
            } else if is_sway_active() {
                let _ = Command::new("swaymsg")
                    .args(["output", device_name, "unplug"])
                    .status();
            }
        }
    }
    Ok(())
}
