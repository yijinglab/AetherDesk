//! Linux multi-backend virtual display lifecycle & output discovery for Arch Linux / Ubuntu:
//! 1. Native Wayland compositor virtual outputs (ZERO root):
//!    - `niri` (`niri msg [action] create-virtual-output` / `output <name> on|mode|scale|off`)
//!    - `Hyprland` (`hyprctl output create headless` / `keyword monitor` / `output remove`)
//!    - `Sway` (`swaymsg create_output` / `output <name> mode|scale|unplug`)
//! 2. Primary hardware GPU unused DRM connector takeover (`edid_override` + `status=on`):
//!    - Works on real NVIDIA (`nvidia-drm`), AMD (`amdgpu`), and Intel (`i915`/`xe`) GPUs with
//!      100% native hardware rendering + NVENC/VAAPI and ZERO cross-GPU `vkms` DMA-buf failures!
//!    - Supports passwordless unattended monitor-off activation via the strictly validated root
//!      helper `/usr/local/lib/aetherdesk/drm-vdd-helper` (installed once in Settings or
//!      `install-linux.sh`), and prefers spare ports so turning the physical monitor back ON
//!      automatically restores physical display and cleanly resets the virtual connector.
//! 3. Linux kernel `vkms` (Virtual Kernel Modesetting) fallback for AMD/Intel/VM hosts with strict
//!    compositor `logical.is_some()` verification (never returns a zombie `Virtual-1` with no
//!    `wl_output`).
//! 4. X11 `xrandr` disconnected-connector virtual output fallback.

use crate::display::{DisplayEntry, DisplayOwner, VddDisplayInfo};
use crate::{VddError, VddResolution};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const NIRI_VIRTUAL_OUTPUT_NAME: &str = "AetherVDD-1";
pub const PORTAL_VIRTUAL_OUTPUT_NAME: &str = "PORTAL-VIRTUAL-1";
pub const DRM_VDD_HELPER_PATH: &str = "/usr/local/lib/aetherdesk/drm-vdd-helper";
pub const DRM_VDD_SUDOERS_PATH: &str = "/etc/sudoers.d/aetherdesk-vdd";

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
    /// Native zero-root GNOME Mutter / KDE Plasma 6.5+/6.8+ `org.freedesktop.portal.ScreenCast`
    /// `VIRTUAL (4)` monitor negotiated over PipeWire without kernel DRM/VKMS side effects.
    PortalVirtual {
        width: u32,
        height: u32,
        refresh_hz: u32,
        dpi_percent: u32,
    },
    DrmForcedConnector { card_num: u32, connector: String },
    VkmsConfigFs(String),
    VkmsModule,
    X11Randr { mode_name: String },
}

fn active_linux_vdds() -> &'static Mutex<HashMap<String, CreatedLinuxVdd>> {
    static MAP: OnceLock<Mutex<HashMap<String, CreatedLinuxVdd>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn legacy_active_vdd_state_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join("aetherdesk").join("linux_active_vdd.txt")
}

/// Stores live Linux virtual display state under `$XDG_RUNTIME_DIR` (boot-ephemeral `tmpfs` on
/// systemd/Arch Linux, wiped automatically on every reboot), falling back to `$XDG_DATA_HOME` with
/// an explicit `boot_id=` header when `$XDG_RUNTIME_DIR` is unavailable.
fn active_vdd_state_path() -> PathBuf {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
    {
        return runtime_dir.join("aetherdesk").join("linux_active_vdd.txt");
    }
    legacy_active_vdd_state_path()
}

fn parse_state_file_header<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    raw.lines().find_map(|line| {
        let (k, v) = line.trim().split_once('=')?;
        let val = v.trim();
        (k.trim() == key && !val.is_empty()).then_some(val)
    })
}

fn state_file_boot_id_mismatches(raw: &str, live_boot_id: Option<&str>) -> bool {
    match (parse_state_file_header(raw, "boot_id"), live_boot_id) {
        (Some(recorded), Some(live)) if !live.is_empty() => recorded != live,
        _ => false,
    }
}

fn is_state_file_from_previous_boot(raw: &str, path: &Path) -> bool {
    if state_file_boot_id_mismatches(raw, crate::host::current_linux_boot_id().as_deref()) {
        return true;
    }
    parse_state_file_header(raw, "boot_id").is_none()
        && crate::host::file_predates_current_linux_boot(path)
}

fn is_state_file_owned_by_live_process(raw: &str) -> bool {
    parse_state_file_header(raw, "pid")
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(crate::host::is_pid_alive)
}

fn persist_active_vdd_state() {
    let map = active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let path = active_vdd_state_path();
    let legacy = legacy_active_vdd_state_path();
    if map.is_empty() {
        let _ = std::fs::remove_file(&path);
        if legacy != path {
            let _ = std::fs::remove_file(&legacy);
        }
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut lines = Vec::with_capacity(map.len() + 2);
    if let Some(boot_id) = crate::host::current_linux_boot_id() {
        lines.push(format!("boot_id={boot_id}"));
    }
    lines.push(format!("pid={}", std::process::id()));
    for (name, kind) in map.iter() {
        match kind {
            CreatedLinuxVdd::DrmForcedConnector {
                card_num,
                connector,
            } => lines.push(format!("drm:{card_num}:{connector}")),
            CreatedLinuxVdd::VkmsConfigFs(inst) => lines.push(format!("vkms_cfg:{inst}:{name}")),
            CreatedLinuxVdd::VkmsModule => lines.push(format!("vkms_mod:{name}")),
            CreatedLinuxVdd::X11Randr { mode_name } => {
                lines.push(format!("x11:{name}:{mode_name}"))
            }
            CreatedLinuxVdd::NiriNative(_) => lines.push(format!("niri:{name}")),
            CreatedLinuxVdd::NiriDormantVirtual => lines.push(format!("niri_off:{name}")),
            CreatedLinuxVdd::Hyprland => lines.push(format!("hypr:{name}")),
            CreatedLinuxVdd::Sway => lines.push(format!("sway:{name}")),
            CreatedLinuxVdd::PortalVirtual { .. } => lines.push(format!("portal_vdd:{name}")),
        }
    }
    let _ = std::fs::write(&path, lines.join("\n") + "\n");
    if legacy != path {
        let _ = std::fs::remove_file(&legacy);
    }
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

/// True on Wayland compositors managed through `xdg-desktop-portal` (GNOME Mutter, KDE Plasma
/// 6.5+/6.8+, etc.) rather than direct wlroots/Niri IPC.
pub fn is_portal_wayland_desktop() -> bool {
    is_wayland_active() && !is_niri_active() && !is_hyprland_active() && !is_sway_active()
}

/// Ephemeral runtime descriptor file (`$XDG_RUNTIME_DIR/aetherdesk/portal_virtual_mode.json`)
/// sharing the requested Portal virtual monitor mode `(width, height, refresh_hz, dpi_percent)`
/// between `aether-vdd` and `aether-capture`'s PipeWire `ScreenCast` consumer.
pub fn portal_virtual_mode_path() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    base.join("aetherdesk").join("portal_virtual_mode.json")
}

fn write_portal_virtual_mode(width: u32, height: u32, refresh_hz: u32, dpi_percent: u32) {
    let path = portal_virtual_mode_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let body = serde_json::json!({
        "width": width,
        "height": height,
        "refresh_hz": refresh_hz,
        "dpi_percent": dpi_percent,
    });
    let _ = std::fs::write(path, body.to_string());
}

fn clear_portal_virtual_mode() {
    let _ = std::fs::remove_file(portal_virtual_mode_path());
}

/// Probes `org.freedesktop.portal.ScreenCast.AvailableSourceTypes` over session D-Bus to check
/// whether the active desktop portal (GNOME Mutter 45+ / KDE Plasma 6.5+/6.8+) supports native
/// zero-root virtual monitors (`VIRTUAL = 4`).
pub fn probe_portal_supports_virtual_display() -> bool {
    if !is_portal_wayland_desktop() {
        return false;
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return false;
    };
    rt.block_on(async {
        let Ok(conn) = zbus::Connection::session().await else {
            return false;
        };
        let Ok(proxy) = zbus::Proxy::new(
            &conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.ScreenCast",
        )
        .await
        else {
            return false;
        };
        match tokio::time::timeout(
            Duration::from_millis(800),
            proxy.get_property::<u32>("AvailableSourceTypes"),
        )
        .await
        {
            Ok(Ok(mask)) => (mask & 4) != 0,
            _ => false,
        }
    })
}

fn list_kscreen_doctor_displays() -> Vec<DisplayEntry> {
    let Ok(out) = Command::new("kscreen-doctor").arg("-j").output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return Vec::new();
    };
    let Some(outputs) = val.get("outputs").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut res = Vec::new();
    for (idx, item) in outputs.iter().enumerate() {
        if !item.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("KDE-Output")
            .to_string();
        let w = item
            .get("size")
            .and_then(|s| s.get("width"))
            .and_then(|v| v.as_u64())
            .unwrap_or(1920) as u32;
        let h = item
            .get("size")
            .and_then(|s| s.get("height"))
            .and_then(|v| v.as_u64())
            .unwrap_or(1080) as u32;
        let is_primary = item
            .get("primary")
            .and_then(|v| v.as_bool())
            .unwrap_or(idx == 0);
        res.push(DisplayEntry {
            device_name: name,
            device_string: "KDE Plasma Wayland Display".into(),
            adapter_device_id: "kde-wayland".into(),
            owner: DisplayOwner::Physical,
            attached: true,
            is_primary,
            has_monitor: true,
            width: w.max(640) & !1,
            height: h.max(480) & !1,
            refresh_hz: 60,
        });
    }
    res
}

fn is_process_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
        == Some(0)
}

/// Resolves the current non-root Linux username authoritatively via `id -un` (never trusting
/// mutable `$USER` / `$LOGNAME` before OS UID lookup) and rejects sudoers reserved keywords.
pub fn current_linux_username() -> String {
    let raw = Command::new("/usr/bin/id")
        .arg("-un")
        .output()
        .or_else(|_| Command::new("id").arg("-un").output())
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("USER")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "root"
        || trimmed.eq_ignore_ascii_case("ALL")
        || matches!(
            trimmed,
            "Defaults" | "User_Alias" | "Runas_Alias" | "Host_Alias" | "Cmnd_Alias"
        )
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return String::new();
    }
    trimmed.to_string()
}

fn probe_passwordless_helper_check() -> bool {
    if !Path::new(DRM_VDD_HELPER_PATH).exists() {
        return false;
    }
    // Exit `0` = updated helper's read-only `check` action succeeded as root;
    // Exit `2` = legacy v0.2.145 helper launched as root and returned argument-validation exit 2
    // (whereas `sudo -n` auth refusal exits `1` and `pkexec --disable-internal-agent` exits `127`).
    if let Ok(out) = Command::new("sudo")
        .args(["-n", DRM_VDD_HELPER_PATH, "check"])
        .output()
    {
        if matches!(out.status.code(), Some(0) | Some(2)) {
            return true;
        }
    }
    if let Ok(out) = Command::new("pkexec")
        .args(["--disable-internal-agent", DRM_VDD_HELPER_PATH, "check"])
        .output()
    {
        if matches!(out.status.code(), Some(0) | Some(2)) {
            return true;
        }
    }
    false
}

/// Returns `true` when the passwordless root helper `/usr/local/lib/aetherdesk/drm-vdd-helper`
/// is installed AND genuinely executable without a password via `sudo -n` or Polkit rules.
/// Note: never `stat("/etc/sudoers.d/...")` directly because `/etc/sudoers.d` is `0750 root:root`
/// on Arch Linux (returning `EACCES` for non-root users even when properly configured!).
pub fn is_drm_vdd_helper_installed() -> bool {
    if is_process_root() {
        return true;
    }
    probe_passwordless_helper_check()
}

/// Self-contained POSIX shell snippet (run as root via `pkexec` or `sudo`, taking `$1` as the
/// target username) that installs the strictly validated `/usr/local/lib/aetherdesk/drm-vdd-helper`,
/// `/etc/sudoers.d/aetherdesk-vdd`, and `/etc/polkit-1/rules.d/49-aetherdesk-vdd.rules` for
/// passwordless Linux hardware virtual displays (even with physical monitors off or unplugged).
pub fn drm_vdd_helper_install_shell_snippet() -> &'static str {
    concat!(
        "install -d -m 0755 /usr/local/lib/aetherdesk\n",
        "cat <<'AETHER_HELPER_EOF' > /usr/local/lib/aetherdesk/drm-vdd-helper\n",
        "#!/bin/sh\n",
        "set -eu\n",
        "ACTION=\"${1:-}\"\n",
        "if [ \"$ACTION\" = \"check\" ]; then\n",
        "  exit 0\n",
        "fi\n",
        "if [ \"$ACTION\" = \"vkms-disable\" ]; then\n",
        "  INST=\"${2:-}\"\n",
        "  case \"$INST\" in ''|*[!A-Za-z0-9-]*) exit 2 ;; esac\n",
        "  case \"$INST\" in aether-vdd-*) ;; *) exit 2 ;; esac\n",
        "  INST_NUM=\"${INST#aether-vdd-}\"\n",
        "  case \"$INST_NUM\" in ''|*[!0-9]*) exit 2 ;; esac\n",
        "  DEV=\"/sys/kernel/config/vkms/${INST}\"\n",
        "  if [ ! -L \"$DEV\" ] && [ -d \"$DEV\" ]; then\n",
        "    printf '0\\n' > \"$DEV/enabled\" 2>/dev/null || true\n",
        "    rm -f \"$DEV\"/connectors/*/possible_encoders/* \"$DEV\"/encoders/*/possible_crtcs/* \"$DEV\"/planes/*/possible_crtcs/* 2>/dev/null || true\n",
        "    rmdir \"$DEV\"/connectors/* 2>/dev/null || true\n",
        "    rmdir \"$DEV\"/encoders/* 2>/dev/null || true\n",
        "    rmdir \"$DEV\"/crtcs/* 2>/dev/null || true\n",
        "    rmdir \"$DEV\"/planes/* 2>/dev/null || true\n",
        "    rmdir \"$DEV\" 2>/dev/null || true\n",
        "  fi\n",
        "  exit 0\n",
        "fi\n",
        "if [ \"$ACTION\" = \"vkms-unload\" ]; then\n",
        "  modprobe -r vkms 2>/dev/null || true\n",
        "  exit 0\n",
        "fi\n",
        "CARD=\"${2:-}\"\n",
        "CONN=\"${3:-}\"\n",
        "EDID=\"${4:-}\"\n",
        "case \"$CARD\" in ''|*[!0-9]*) exit 2 ;; esac\n",
        "case \"$CONN\" in *[!A-Za-z0-9-]*) exit 2 ;; esac\n",
        "case \"$CONN\" in HDMI-A-[0-9]*|DP-[0-9]*|DVI-D-[0-9]*|DVI-I-[0-9]*|VGA-[0-9]*) ;; *) exit 2 ;; esac\n",
        "if [ -n \"$EDID\" ]; then\n",
        "  case \"$EDID\" in /tmp/aetherdesk-edid-*.bin) ;; *) exit 2 ;; esac\n",
        "  EDID_BASE=\"${EDID#/tmp/}\"\n",
        "  case \"$EDID_BASE\" in */*|*..*|*[!A-Za-z0-9_.-]*) exit 2 ;; esac\n",
        "  [ ! -L \"$EDID\" ] && [ -f \"$EDID\" ] || exit 2\n",
        "fi\n",
        "STATUS=\"/sys/class/drm/card${CARD}-${CONN}/status\"\n",
        "[ -e \"$STATUS\" ] || exit 3\n",
        "if ! mountpoint -q /sys/kernel/debug 2>/dev/null; then\n",
        "  mount -t debugfs none /sys/kernel/debug 2>/dev/null || true\n",
        "fi\n",
        "EDID_NODE=\"/sys/kernel/debug/dri/${CARD}/${CONN}/edid_override\"\n",
        "TRIG_NODE=\"/sys/kernel/debug/dri/${CARD}/${CONN}/trigger_hotplug\"\n",
        "if [ \"$ACTION\" = \"enable\" ]; then\n",
        "  if [ -n \"$EDID\" ] && [ ! -L \"$EDID\" ] && [ -f \"$EDID\" ] && [ -e \"$EDID_NODE\" ]; then\n",
        "    dd if=\"$EDID\" of=\"$EDID_NODE\" bs=256 count=1 iflag=nofollow status=none 2>/dev/null || dd if=\"$EDID\" of=\"$EDID_NODE\" bs=256 count=1 status=none 2>/dev/null || true\n",
        "  fi\n",
        "  printf 'on\\n' > \"$STATUS\"\n",
        "  if [ -e \"$TRIG_NODE\" ]; then\n",
        "    printf '1\\n' > \"$TRIG_NODE\" 2>/dev/null || true\n",
        "  elif command -v udevadm >/dev/null 2>&1; then\n",
        "    udevadm trigger --action=change --subsystem-match=drm --sysname-match=\"card${CARD}\" 2>/dev/null || true\n",
        "  fi\n",
        "elif [ \"$ACTION\" = \"disable\" ]; then\n",
        "  [ -e \"$EDID_NODE\" ] && printf 'reset' > \"$EDID_NODE\" 2>/dev/null || true\n",
        "  printf 'detect\\n' > \"$STATUS\"\n",
        "  if [ -e \"$TRIG_NODE\" ]; then\n",
        "    printf '1\\n' > \"$TRIG_NODE\" 2>/dev/null || true\n",
        "  elif command -v udevadm >/dev/null 2>&1; then\n",
        "    udevadm trigger --action=change --subsystem-match=drm --sysname-match=\"card${CARD}\" 2>/dev/null || true\n",
        "  fi\n",
        "else\n",
        "  exit 2\n",
        "fi\n",
        "AETHER_HELPER_EOF\n",
        "chmod 0755 /usr/local/lib/aetherdesk/drm-vdd-helper\n",
        "chown root:root /usr/local/lib/aetherdesk/drm-vdd-helper\n",
        "if [ -d /etc/sudoers.d ]; then\n",
        "  {\n",
        "    printf 'Defaults!/usr/local/lib/aetherdesk/drm-vdd-helper !requiretty\\n'\n",
        "    printf '%%input ALL=(root) NOPASSWD: /usr/local/lib/aetherdesk/drm-vdd-helper\\n'\n",
        "    if [ -n \"${1:-}\" ]; then\n",
        "      case \"$1\" in *[!A-Za-z0-9._-]*) ;; *) printf '%s ALL=(root) NOPASSWD: /usr/local/lib/aetherdesk/drm-vdd-helper\\n' \"$1\" ;; esac\n",
        "    fi\n",
        "  } > /etc/sudoers.d/aetherdesk-vdd.tmp\n",
        "  chmod 0440 /etc/sudoers.d/aetherdesk-vdd.tmp\n",
        "  chown root:root /etc/sudoers.d/aetherdesk-vdd.tmp\n",
        "  if command -v visudo >/dev/null 2>&1; then visudo -cf /etc/sudoers.d/aetherdesk-vdd.tmp >/dev/null; fi\n",
        "  mv -f /etc/sudoers.d/aetherdesk-vdd.tmp /etc/sudoers.d/aetherdesk-vdd\n",
        "fi\n",
        "if [ -d /etc/polkit-1/rules.d ]; then\n",
        "  SAFE_USER=\"\"\n",
        "  if [ -n \"${1:-}\" ]; then\n",
        "    case \"$1\" in *[!A-Za-z0-9._-]*) ;; *) SAFE_USER=\"$1\" ;; esac\n",
        "  fi\n",
        "  {\n",
        "    printf 'polkit.addRule(function(action, subject) {\\n'\n",
        "    printf '  if (action.id == \"org.freedesktop.policykit.exec\" &&\\n'\n",
        "    printf '      action.lookup(\"program\") == \"/usr/local/lib/aetherdesk/drm-vdd-helper\") {\\n'\n",
        "    if [ -n \"$SAFE_USER\" ]; then\n",
        "      printf '    if (subject.user == \"%s\" || subject.isInGroup(\"input\") || subject.isInGroup(\"wheel\")) {\\n' \"$SAFE_USER\"\n",
        "    else\n",
        "      printf '    if (subject.isInGroup(\"input\") || subject.isInGroup(\"wheel\")) {\\n'\n",
        "    fi\n",
        "    printf '      return polkit.Result.YES;\\n'\n",
        "    printf '    }\\n'\n",
        "    printf '  }\\n'\n",
        "    printf '});\\n'\n",
        "  } > /etc/polkit-1/rules.d/49-aetherdesk-vdd.rules.tmp\n",
        "  chmod 0644 /etc/polkit-1/rules.d/49-aetherdesk-vdd.rules.tmp\n",
        "  chown root:root /etc/polkit-1/rules.d/49-aetherdesk-vdd.rules.tmp\n",
        "  mv -f /etc/polkit-1/rules.d/49-aetherdesk-vdd.rules.tmp /etc/polkit-1/rules.d/49-aetherdesk-vdd.rules\n",
        "fi\n"
    )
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
        || lower.starts_with("portal-virtual")
}

fn is_aether_virtual_model(model: &str) -> bool {
    model.trim().eq_ignore_ascii_case("AetherDesk")
}

/// Returns `true` whenever a Linux display backend can attempt virtual screen creation
/// (native compositor IPC, real-GPU DRM forced connector, kernel `vkms`, or X11 `xrandr`).
pub fn supports_virtual_output() -> bool {
    is_niri_active()
        || is_hyprland_active()
        || is_sway_active()
        || is_wayland_active()
        || is_x11_active()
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
    #[serde(default)]
    logical: Option<serde_json::Value>,
}

impl NiriOutput {
    /// True only when Niri actually initialized a DRM/Wayland output surface and registered a
    /// `wl_output` global (`current_mode` AND `logical` are both present). Outputs whose DRM
    /// compositor creation failed (such as `vkms` `Virtual-1` on NVIDIA primary GPUs) still appear
    /// in `niri msg --json outputs` with `logical: null` and MUST NOT be treated as active!
    fn is_active_wl_output(&self) -> bool {
        self.current_mode.is_some() && self.logical.is_some()
    }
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
        let av = is_virtual_output_name(&a.name)
            || owned.iter().any(|k| k.eq_ignore_ascii_case(&a.name));
        let bv = is_virtual_output_name(&b.name)
            || owned.iter().any(|k| k.eq_ignore_ascii_case(&b.name));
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
        let av = is_virtual_output_name(&a.name)
            || owned.iter().any(|k| k.eq_ignore_ascii_case(&a.name));
        let bv = is_virtual_output_name(&b.name)
            || owned.iter().any(|k| k.eq_ignore_ascii_case(&b.name));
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
                || is_aether_virtual_model(&a.model)
                || owned.iter().any(|k| k.eq_ignore_ascii_case(&a.name));
            let bv = is_virtual_output_name(&b.name)
                || is_aether_virtual_model(&b.model)
                || owned.iter().any(|k| k.eq_ignore_ascii_case(&b.name));
            av.cmp(&bv).then_with(|| a.name.cmp(&b.name))
        });
        return items
            .into_iter()
            .filter(NiriOutput::is_active_wl_output)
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
                    || is_aether_virtual_model(&o.model)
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
    if is_portal_wayland_desktop() {
        let mut entries = list_kscreen_doctor_displays();
        if entries.is_empty() {
            entries.push(DisplayEntry {
                device_name: "PORTAL-PIPEWIRE".into(),
                device_string: "Wayland Portal Primary Display".into(),
                adapter_device_id: "xdg-portal-wayland".into(),
                owner: DisplayOwner::Physical,
                attached: true,
                is_primary: true,
                has_monitor: true,
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            });
        }
        let portal_vdd = active_linux_vdds()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(PORTAL_VIRTUAL_OUTPUT_NAME)
            .cloned();
        if let Some(CreatedLinuxVdd::PortalVirtual {
            width,
            height,
            refresh_hz,
            ..
        }) = portal_vdd
        {
            entries.push(DisplayEntry {
                device_name: PORTAL_VIRTUAL_OUTPUT_NAME.into(),
                device_string: "Wayland Portal Virtual Display (GNOME / KDE)".into(),
                adapter_device_id: "xdg-portal-virtual".into(),
                owner: DisplayOwner::Mtt,
                attached: true,
                is_primary: false,
                has_monitor: true,
                width,
                height,
                refresh_hz,
            });
        }
        return entries;
    }
    Vec::new()
}

fn run_privileged_shell(script: &str, allow_interactive_pkexec: bool) -> Result<String, String> {
    if is_process_root() {
        let out = Command::new("sh")
            .args(["-c", script])
            .output()
            .map_err(|e| format!("sh failed: {e}"))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    // Try passwordless sudo first if configured.
    if let Ok(out) = Command::new("sudo")
        .args(["-n", "sh", "-c", script])
        .output()
    {
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    }
    if !allow_interactive_pkexec {
        return Err(
            "无物理显示器亮屏，无法弹出 Polkit 密码框；请亮屏后在被控端「设置 → 后台服务」点击「一键配置」一次（或执行 install-linux.sh）以启用关屏免密硬件虚拟屏"
                .into(),
        );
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

// ============================================================================
// Tier 2: Real Primary Hardware GPU Unused DRM Connector Takeover
// (`edid_override` + `/sys/class/drm/cardN-CONN/status = on`)
// ============================================================================

#[derive(Debug, Clone)]
struct DrmConnectorCandidate {
    card_num: u32,
    connector: String,
    driver: String,
    is_primary_card: bool,
    is_saved_physical: bool,
}

fn read_drm_card_driver(card_num: u32) -> String {
    let uevent_path = format!("/sys/class/drm/card{card_num}/device/uevent");
    if let Ok(text) = std::fs::read_to_string(&uevent_path) {
        for line in text.lines() {
            if let Some(drv) = line.strip_prefix("DRIVER=") {
                return drv.trim().to_ascii_lowercase();
            }
        }
    }
    String::new()
}

fn is_allowed_drm_virtual_connector(conn: &str) -> bool {
    let valid_chars = conn
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !valid_chars {
        return false;
    }
    let prefixes = ["HDMI-A-", "DP-", "DVI-D-", "DVI-I-", "VGA-"];
    prefixes.iter().any(|p| {
        conn.strip_prefix(p)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn connector_kind_priority(conn: &str) -> u8 {
    // Prefer HDMI-A (zero DP AUX link-training quirks on NVIDIA NVKMS), then DP, then DVI/VGA.
    if conn.starts_with("HDMI-A-") {
        0
    } else if conn.starts_with("DP-") {
        1
    } else if conn.starts_with("DVI-") {
        2
    } else {
        3
    }
}

fn is_hardware_gpu_driver(driver: &str) -> bool {
    matches!(
        driver,
        "nvidia" | "amdgpu" | "i915" | "xe" | "nouveau" | "radeon" | "virtio-pci" | "vmwgfx"
    )
}

fn find_drm_virtual_candidates(pre_names: &[String]) -> Vec<DrmConnectorCandidate> {
    let Ok(entries) = std::fs::read_dir("/sys/class/drm") else {
        return Vec::new();
    };
    let saved_phys = crate::host::load_saved_host_display_profile()
        .map(|p| p.source_device_name)
        .filter(|s| !s.is_empty());

    let mut all_conns: Vec<(u32, String, String, String)> = Vec::new();
    let mut connected_cards: Vec<u32> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("card") else {
            continue;
        };
        let Some((card_str, conn)) = rest.split_once('-') else {
            continue;
        };
        let Ok(card_num) = card_str.parse::<u32>() else {
            continue;
        };
        let driver = read_drm_card_driver(card_num);
        if driver == "vkms" || driver == "vgem" || driver == "simpledrm" {
            continue;
        }
        let status = std::fs::read_to_string(entry.path().join("status"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if status == "connected" && !connected_cards.contains(&card_num) {
            connected_cards.push(card_num);
        }
        all_conns.push((card_num, conn.to_string(), driver, status));
    }

    // Sort deterministically by `(card_num, connector)` so multi-GPU hosts never depend on
    // filesystem `read_dir` order when all physical monitors are powered off or unplugged.
    all_conns.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    connected_cards.sort_unstable();
    connected_cards.dedup();

    let saved_phys_card = saved_phys.as_deref().and_then(|phys| {
        all_conns
            .iter()
            .find(|(_, conn, drv, _)| {
                conn.eq_ignore_ascii_case(phys) && is_hardware_gpu_driver(drv)
            })
            .map(|(c, _, _, _)| *c)
    });

    let primary_card = connected_cards
        .first()
        .copied()
        .or(saved_phys_card)
        .or_else(|| {
            all_conns
                .iter()
                .find(|(_, _, drv, _)| drv == "nvidia")
                .map(|(c, _, _, _)| *c)
        })
        .or_else(|| {
            all_conns
                .iter()
                .find(|(_, _, drv, _)| is_hardware_gpu_driver(drv))
                .map(|(c, _, _, _)| *c)
        });

    let mut cands: Vec<DrmConnectorCandidate> = all_conns
        .into_iter()
        .filter(|(_, conn, _, status)| {
            status == "disconnected"
                && is_allowed_drm_virtual_connector(conn)
                && !pre_names.iter().any(|p| p.eq_ignore_ascii_case(conn))
        })
        .map(|(card_num, connector, driver, _)| {
            let is_saved_physical = saved_phys
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&connector));
            DrmConnectorCandidate {
                card_num,
                connector,
                driver,
                is_primary_card: primary_card == Some(card_num),
                is_saved_physical,
            }
        })
        .collect();

    cands.sort_by(|a, b| {
        // 1. Primary hardware GPU card first (same render node as Niri/Wayland!)
        b.is_primary_card
            .cmp(&a.is_primary_card)
            // 2. Known hardware GPU driver first
            .then_with(|| is_hardware_gpu_driver(&b.driver).cmp(&is_hardware_gpu_driver(&a.driver)))
            // 3. Spare ports NOT equal to the user's known physical monitor first (so physical
            //    monitor stays in `detect` mode and auto-recovers the instant it powers back ON!)
            .then_with(|| a.is_saved_physical.cmp(&b.is_saved_physical))
            // 4. HDMI-A before DP before DVI
            .then_with(|| {
                connector_kind_priority(&a.connector).cmp(&connector_kind_priority(&b.connector))
            })
            .then_with(|| a.connector.cmp(&b.connector))
    });
    cands
}

fn invoke_drm_vdd_helper(
    action: &str,
    card_num: u32,
    connector: &str,
    edid_path: Option<&Path>,
    allow_interactive_pkexec: bool,
) -> Result<(), String> {
    if !is_allowed_drm_virtual_connector(connector) {
        return Err(format!("invalid DRM connector name: {connector}"));
    }
    let card_s = card_num.to_string();
    let edid_s = edid_path
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    // 1. Fast path: passwordless root helper installed via Settings one-click setup, first
    //    `[+ 虚拟屏]` authorization, or `install-linux.sh` (`sudo -n` or Polkit rule).
    if Path::new(DRM_VDD_HELPER_PATH).exists() {
        let mut cmd = if is_process_root() {
            Command::new(DRM_VDD_HELPER_PATH)
        } else {
            let mut c = Command::new("sudo");
            c.args(["-n", DRM_VDD_HELPER_PATH]);
            c
        };
        cmd.args([action, &card_s, connector]);
        if !edid_s.is_empty() {
            cmd.arg(&edid_s);
        }
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                return Ok(());
            }
            if is_process_root() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
        }
        // Secondary passwordless fast path via Polkit rule (`--disable-internal-agent` never blocks
        // or pops a dialog on a powered-off monitor!).
        if !is_process_root() {
            let mut pk = Command::new("pkexec");
            pk.args(["--disable-internal-agent", DRM_VDD_HELPER_PATH, action, &card_s, connector]);
            if !edid_s.is_empty() {
                pk.arg(&edid_s);
            }
            if let Ok(out) = pk.output() {
                if out.status.success() {
                    return Ok(());
                }
            }
        }
    }

    // 2. One-shot interactive fallback (when a display is ON): install the permanent passwordless
    //    `drm-vdd-helper` + sudoers + Polkit rules AND execute the requested action in ONE single
    //    `pkexec` prompt so future `[+ 虚拟屏]` clicks AND monitor-off / cable-unplugged connects
    //    succeed automatically with zero password dialogs!
    let install_snippet = drm_vdd_helper_install_shell_snippet();
    let exec_line = if edid_s.is_empty() {
        format!("{DRM_VDD_HELPER_PATH} {action} {card_num} {connector}\n")
    } else {
        format!("{DRM_VDD_HELPER_PATH} {action} {card_num} {connector} '{edid_s}'\n")
    };
    let combined_script = format!("set -eu\n{install_snippet}{exec_line}");
    let user = current_linux_username();
    if is_process_root() {
        let out = Command::new("sh")
            .args(["-c", &combined_script, "_", &user])
            .output()
            .map_err(|e| format!("sh failed: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    if let Ok(out) = Command::new("sudo")
        .args(["-n", "sh", "-c", &combined_script, "_", &user])
        .output()
    {
        if out.status.success() {
            return Ok(());
        }
    }
    if !allow_interactive_pkexec {
        return Err(
            "无物理显示器亮屏，无法弹出 Polkit 密码框；请亮屏后在被控端「设置 → 后台服务」点击「一键配置」一次（或先在亮屏状态下点一次「+ 虚拟屏」授权）以启用关屏免密硬件虚拟屏"
                .into(),
        );
    }
    let out = Command::new("pkexec")
        .args(["sh", "-c", &combined_script, "_", &user])
        .output()
        .map_err(|e| format!("无法调用 pkexec ({e})"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            format!("pkexec exited with {}", out.status)
        } else {
            err
        })
    }
}

fn write_temp_edid_file(connector: &str, mode: VddResolution) -> Result<PathBuf, VddError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let bytes = crate::edid::build_edid_256(mode);
    let ts_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let safe_conn: String = connector
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let path = PathBuf::from(format!(
        "/tmp/aetherdesk-edid-{}-{ts_ns}-{safe_conn}.bin",
        std::process::id()
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&path)
        .map_err(|e| VddError::DisplayModeFailed(format!("failed to create temp EDID: {e}")))?;
    f.write_all(&bytes)
        .map_err(|e| VddError::DisplayModeFailed(format!("failed to write temp EDID: {e}")))?;
    Ok(path)
}

fn wait_for_compositor_output_active(
    expected_name: &str,
    timeout: Duration,
) -> Option<(u32, u32, u32)> {
    let deadline = Instant::now() + timeout;
    let mut woke_niri = false;
    if is_niri_active() {
        // Ensure Niri's `monitors_active` flag is ON so newly hot-plugged DRM outputs immediately
        // schedule a redraw (`tty.rs:1587`) even when the session previously had 0 powered monitors!
        let _ = Command::new("niri")
            .args(["msg", "action", "power-on-monitors"])
            .status();
    }
    while Instant::now() < deadline {
        if is_niri_active() {
            if let Some(raw) = query_niri_outputs_raw()
                .into_iter()
                .find(|o| o.name.eq_ignore_ascii_case(expected_name))
            {
                if raw.is_active_wl_output() {
                    let _ = Command::new("niri")
                        .args(["msg", "action", "power-on-monitors"])
                        .status();
                    let mode = raw
                        .current_mode
                        .and_then(|idx| raw.modes.get(idx))
                        .or_else(|| raw.modes.first());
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
                    return Some((w, h, hz));
                }
                if !woke_niri {
                    woke_niri = true;
                    let _ = Command::new("niri")
                        .args(["msg", "action", "power-on-monitors"])
                        .status();
                    let _ = Command::new("niri")
                        .args(["msg", "output", expected_name, "on"])
                        .status();
                }
            }
        } else if let Some(d) = list_niri_displays()
            .into_iter()
            .find(|d| d.device_name.eq_ignore_ascii_case(expected_name))
        {
            return Some((d.width, d.height, d.refresh_hz));
        } else {
            // Generic Wayland compositor (GNOME/KDE): verify DRM sysfs connector became enabled.
            if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if fname.ends_with(&format!("-{expected_name}")) {
                        let st = std::fs::read_to_string(entry.path().join("status"))
                            .unwrap_or_default();
                        let en = std::fs::read_to_string(entry.path().join("enabled"))
                            .unwrap_or_default();
                        if st.trim() == "connected" && en.trim() == "enabled" {
                            return Some((1920, 1080, 60));
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    None
}

fn try_create_drm_forced_virtual_display(
    mode: VddResolution,
    pre_names: &[String],
    allow_interactive_pkexec: bool,
) -> Result<VddDisplayInfo, VddError> {
    let candidates = find_drm_virtual_candidates(pre_names);
    if candidates.is_empty() {
        return Err(VddError::DisplayModeFailed(
            "未在主显卡上找到空闲 DRM 显示接口（HDMI/DP）".into(),
        ));
    }

    // Avoid prompting `pkexec` repeatedly: if only interactive `pkexec` is available, try at most
    // the top candidate; if root / `drm-vdd-helper` / `sudo -n` is available, try up to 6 ports
    // (covering all spare HDMI/DP ports plus last-resort saved physical connector fallback).
    let mut passwordless = is_drm_vdd_helper_installed()
        || Command::new("sudo")
            .args(["-n", "true"])
            .status()
            .is_ok_and(|s| s.success());
    let wait_timeout = if allow_interactive_pkexec {
        Duration::from_millis(3200)
    } else {
        // Cold-waking a 0-display NVIDIA GPU + Niri DRM modeset can take 1.5-3.5s.
        Duration::from_millis(4500)
    };
    let mut last_err = String::new();

    for (attempt_idx, cand) in candidates.into_iter().take(6).enumerate() {
        if attempt_idx >= 1 && !passwordless {
            break;
        }
        let edid_path = write_temp_edid_file(&cand.connector, mode)?;
        tracing::info!(
            "Linux DRM virtual display: enabling {} on card{} (driver={}, mode={mode})",
            cand.connector,
            cand.card_num,
            cand.driver
        );
        let enable_res = invoke_drm_vdd_helper(
            "enable",
            cand.card_num,
            &cand.connector,
            Some(&edid_path),
            allow_interactive_pkexec && attempt_idx == 0,
        );
        let _ = std::fs::remove_file(&edid_path);
        if let Err(err) = enable_res {
            last_err = err;
            if !passwordless {
                break;
            }
            continue;
        }
        if !passwordless {
            passwordless = is_drm_vdd_helper_installed();
        }

        if let Some((aw, ah, ahz)) =
            wait_for_compositor_output_active(&cand.connector, wait_timeout)
        {
            active_linux_vdds()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    cand.connector.clone(),
                    CreatedLinuxVdd::DrmForcedConnector {
                        card_num: cand.card_num,
                        connector: cand.connector.clone(),
                    },
                );
            persist_active_vdd_state();

            if aw != mode.width || ah != mode.height {
                let _ = apply_output_mode(&cand.connector, mode);
                std::thread::sleep(Duration::from_millis(160));
            }
            let (fw, fh, fhz) = list_niri_displays()
                .into_iter()
                .find(|d| d.device_name.eq_ignore_ascii_case(&cand.connector))
                .map(|d| (d.width, d.height, d.refresh_hz))
                .unwrap_or((aw, ah, ahz));
            tracing::info!(
                "Linux DRM hardware virtual display active on {} ({fw}x{fh}@{fhz}Hz)",
                cand.connector
            );
            return Ok(VddDisplayInfo {
                device_name: cand.connector,
                device_string: "Linux GPU Hardware Virtual Display".into(),
                width: fw,
                height: fh,
                refresh_hz: fhz,
                is_primary: false,
            });
        }

        tracing::warn!(
            "Linux DRM forced connector card{}-{} did not activate as a Wayland output; rolling back",
            cand.card_num,
            cand.connector
        );
        let _ = invoke_drm_vdd_helper("disable", cand.card_num, &cand.connector, None, false);
        last_err = format!(
            "显卡接口 {} 已尝试热插拔，但合成器未激活该输出",
            cand.connector
        );
    }

    Err(VddError::DisplayModeFailed(if last_err.is_empty() {
        "主显卡空闲接口虚拟屏激活失败".into()
    } else {
        last_err
    }))
}

fn is_allowed_vkms_instance_name(inst: &str) -> bool {
    inst.strip_prefix("aether-vdd-")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_saved_physical_output(connector: &str) -> bool {
    crate::host::load_saved_host_display_profile()
        .is_some_and(|p| p.source_device_name.eq_ignore_ascii_case(connector))
}

fn is_live_niri_output_virtual(device_name: &str) -> bool {
    if is_virtual_output_name(device_name) {
        return true;
    }
    query_niri_outputs_raw()
        .into_iter()
        .find(|o| o.name.eq_ignore_ascii_case(device_name))
        .is_some_and(|o| is_aether_virtual_model(&o.model))
}

/// Returns `true` when the compositor's primary hardware GPU is driven by `nvidia` (even when 0
/// unused disconnected ports exist on that card), so we skip useless cross-GPU `vkms` fallbacks.
fn is_nvidia_primary_gpu() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/class/drm") else {
        return false;
    };
    let saved_phys = crate::host::load_saved_host_display_profile()
        .map(|p| p.source_device_name)
        .filter(|s| !s.is_empty());

    let mut cards: Vec<(u32, String)> = Vec::new();
    let mut connected_cards: Vec<u32> = Vec::new();
    let mut saved_phys_card: Option<u32> = None;

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("card") else {
            continue;
        };
        if let Some((card_str, conn)) = rest.split_once('-') {
            let Ok(card_num) = card_str.parse::<u32>() else {
                continue;
            };
            let driver = read_drm_card_driver(card_num);
            if driver == "vkms" || driver == "vgem" || driver == "simpledrm" {
                continue;
            }
            if !cards.iter().any(|(c, _)| *c == card_num) {
                cards.push((card_num, driver.clone()));
            }
            let status = std::fs::read_to_string(entry.path().join("status"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if status == "connected" && !connected_cards.contains(&card_num) {
                connected_cards.push(card_num);
            }
            if saved_phys_card.is_none()
                && saved_phys
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(conn))
                && is_hardware_gpu_driver(&driver)
            {
                saved_phys_card = Some(card_num);
            }
        } else if let Ok(card_num) = rest.parse::<u32>() {
            let driver = read_drm_card_driver(card_num);
            if driver == "vkms" || driver == "vgem" || driver == "simpledrm" {
                continue;
            }
            if !cards.iter().any(|(c, _)| *c == card_num) {
                cards.push((card_num, driver));
            }
        }
    }

    cards.sort_by_key(|(c, _)| *c);
    connected_cards.sort_unstable();
    connected_cards.dedup();

    if let Some(primary) = connected_cards.first().copied().or(saved_phys_card) {
        return cards
            .iter()
            .find(|(c, _)| *c == primary)
            .is_some_and(|(_, d)| d == "nvidia");
    }
    let hw_cards: Vec<&(u32, String)> = cards
        .iter()
        .filter(|(_, d)| is_hardware_gpu_driver(d))
        .collect();
    !hw_cards.is_empty() && hw_cards.iter().all(|(_, d)| d == "nvidia")
}

fn invoke_drm_vdd_helper_vkms(args: &[&str]) -> bool {
    if !Path::new(DRM_VDD_HELPER_PATH).exists() {
        return false;
    }
    if is_process_root() {
        return Command::new(DRM_VDD_HELPER_PATH)
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success());
    }
    if Command::new("sudo")
        .arg("-n")
        .arg(DRM_VDD_HELPER_PATH)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return true;
    }
    Command::new("pkexec")
        .args(["--disable-internal-agent", DRM_VDD_HELPER_PATH])
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Cleans up any stale Linux virtual displays (forced DRM connectors, VKMS ConfigFS/module,
/// X11 RandR modes, or compositor virtual outputs) left behind by a crashed previous run in the
/// SAME OS boot. State files from a previous boot are discarded without touching live DRM or
/// compositor outputs (kernel DRM/VKMS state is already reset by reboot, and card indices may have
/// shifted).
pub fn cleanup_stale_drm_forced_connectors() -> bool {
    let primary = active_vdd_state_path();
    let legacy = legacy_active_vdd_state_path();
    let mut paths = vec![primary];
    if legacy != paths[0] {
        paths.push(legacy);
    }

    let mut cleaned = false;
    for path in paths {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        if is_state_file_from_previous_boot(&raw, &path) {
            tracing::info!(
                "discarding pre-boot Linux virtual display state file {} without touching live DRM/compositor outputs",
                path.display()
            );
            let _ = std::fs::remove_file(&path);
            continue;
        }
        if is_state_file_owned_by_live_process(&raw) {
            tracing::debug!(
                "skipping Linux virtual display state file {} owned by a live AetherDesk process",
                path.display()
            );
            continue;
        }
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("boot_id=")
                || trimmed.starts_with("pid=")
            {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("drm:") {
                if let Some((card_s, conn)) = rest.split_once(':') {
                    if let Ok(card_num) = card_s.parse::<u32>() {
                        if is_allowed_drm_virtual_connector(conn)
                            && invoke_drm_vdd_helper("disable", card_num, conn, None, false).is_ok()
                        {
                            tracing::info!(
                                "cleaned stale Linux DRM virtual connector card{card_num}-{conn}"
                            );
                            cleaned = true;
                        }
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("vkms_cfg:") {
                if let Some((inst, dev_name)) = rest.split_once(':') {
                    if is_niri_active()
                        && !dev_name.is_empty()
                        && is_live_niri_output_virtual(dev_name)
                    {
                        let _ = Command::new("niri")
                            .args(["msg", "output", dev_name, "off"])
                            .status();
                    }
                    if teardown_vkms_backend(&CreatedLinuxVdd::VkmsConfigFs(inst.to_string()))
                        .is_ok()
                    {
                        tracing::info!("cleaned stale Linux VKMS ConfigFS virtual display {inst}");
                        cleaned = true;
                    }
                }
            } else if let Some(dev_name) = trimmed.strip_prefix("vkms_mod:") {
                if is_niri_active()
                    && !dev_name.is_empty()
                    && is_live_niri_output_virtual(dev_name)
                {
                    let _ = Command::new("niri")
                        .args(["msg", "output", dev_name, "off"])
                        .status();
                }
                if teardown_vkms_backend(&CreatedLinuxVdd::VkmsModule).is_ok() {
                    tracing::info!("cleaned stale Linux VKMS module virtual display {dev_name}");
                    cleaned = true;
                }
            } else if let Some(rest) = trimmed.strip_prefix("x11:") {
                if let Some((dev_name, mode_name)) = rest.split_once(':') {
                    let _ = Command::new("xrandr")
                        .args(["--output", dev_name, "--off"])
                        .status();
                    let _ = Command::new("xrandr")
                        .args(["--delmode", dev_name, mode_name])
                        .status();
                    let _ = Command::new("xrandr")
                        .args(["--rmmode", mode_name])
                        .status();
                    cleaned = true;
                }
            } else if let Some(dev_name) = trimmed.strip_prefix("niri:") {
                if is_niri_active() {
                    let cli = niri_virtual_cli();
                    if cli != NiriVirtualCli::None {
                        let mut args = vec!["msg"];
                        if cli == NiriVirtualCli::ActionSubcommand {
                            args.push("action");
                        }
                        args.extend(["remove-virtual-output", dev_name]);
                        let _ = Command::new("niri").args(args).status();
                        cleaned = true;
                    } else if is_live_niri_output_virtual(dev_name) {
                        let _ = Command::new("niri")
                            .args(["msg", "output", dev_name, "off"])
                            .status();
                        cleaned = true;
                    }
                }
            } else if let Some(dev_name) = trimmed.strip_prefix("niri_off:") {
                if is_niri_active() && is_live_niri_output_virtual(dev_name) {
                    let _ = Command::new("niri")
                        .args(["msg", "output", dev_name, "off"])
                        .status();
                    cleaned = true;
                }
            } else if let Some(dev_name) = trimmed.strip_prefix("hypr:") {
                if is_hyprland_active() {
                    let _ = Command::new("hyprctl")
                        .args(["output", "remove", dev_name])
                        .status();
                    cleaned = true;
                }
            } else if let Some(dev_name) = trimmed.strip_prefix("sway:") {
                if is_sway_active() {
                    let _ = Command::new("swaymsg")
                        .args(["output", dev_name, "unplug"])
                        .status();
                    cleaned = true;
                }
            } else if trimmed.starts_with("portal_vdd:") {
                clear_portal_virtual_mode();
                cleaned = true;
            }
        }
        let _ = std::fs::remove_file(&path);
    }
    cleaned
}

// ============================================================================
// Tier 3: Kernel `vkms` Fallback (AMD/Intel/VM hosts — strictly verified!)
// ============================================================================

fn try_create_vkms_virtual_display(
    mode: VddResolution,
    pre_names: &[String],
    allow_interactive_pkexec: bool,
) -> Result<VddDisplayInfo, VddError> {
    let inst_name = (1u32..=8)
        .map(|n| format!("aether-vdd-{n}"))
        .find(|n| !Path::new(&format!("/sys/kernel/config/vkms/{n}")).exists())
        .unwrap_or_else(|| "aether-vdd-1".to_string());

    // Load `vkms` with `create_default_dev=0` on Linux 6.15+ so ConfigFS doesn't collide with a
    // duplicate default `Virtual-1` card; fall back to plain `modprobe vkms` on older kernels.
    let setup_script = format!(
        r#"set -e
if ! mountpoint -q /sys/kernel/config 2>/dev/null; then
  mount -t configfs none /sys/kernel/config 2>/dev/null || true
fi
if [ ! -d /sys/module/vkms ]; then
  modprobe vkms create_default_dev=0 2>/dev/null || modprobe vkms
fi
if [ -d /sys/kernel/config/vkms ]; then
  DEV="/sys/kernel/config/vkms/{inst_name}"
  if [ ! -L "$DEV" ] && [ -d "$DEV" ]; then
    printf '0\n' > "$DEV/enabled" 2>/dev/null || true
    rm -f "$DEV"/connectors/*/possible_encoders/* "$DEV"/encoders/*/possible_crtcs/* "$DEV"/planes/*/possible_crtcs/* 2>/dev/null || true
    rmdir "$DEV"/connectors/* 2>/dev/null || true
    rmdir "$DEV"/encoders/* 2>/dev/null || true
    rmdir "$DEV"/crtcs/* 2>/dev/null || true
    rmdir "$DEV"/planes/* 2>/dev/null || true
    rmdir "$DEV" 2>/dev/null || true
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
        run_privileged_shell(&setup_script, allow_interactive_pkexec).map_err(|e| {
            VddError::DisplayModeFailed(format!(
                "Arch Linux 创建虚拟屏需要加载内核驱动 ({e})"
            ))
        })?
    };

    let backend_tag = if vkms_mode.contains("VKMS_CONFIGFS") {
        CreatedLinuxVdd::VkmsConfigFs(inst_name.clone())
    } else {
        CreatedLinuxVdd::VkmsModule
    };

    // Wait up to 3.0s for the compositor to GENUINELY activate the new `Virtual-*` output as a
    // live Wayland `wl_output` (`current_mode.is_some() && logical.is_some()` on Niri!). Never
    // return a zombie `Virtual-1` whose DRM compositor creation failed (e.g. NVIDIA + vkms).
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut found_name: Option<String> = None;
    let mut woke_names: Vec<String> = Vec::new();
    while Instant::now() < deadline {
        if is_niri_active() {
            for raw in query_niri_outputs_raw() {
                if pre_names
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&raw.name))
                {
                    continue;
                }
                if raw.is_active_wl_output() {
                    found_name = Some(raw.name);
                    break;
                }
                if !woke_names
                    .iter()
                    .any(|w| w.eq_ignore_ascii_case(&raw.name))
                {
                    woke_names.push(raw.name.clone());
                    let _ = Command::new("niri")
                        .args(["msg", "output", &raw.name, "on"])
                        .status();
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
            "内核 vkms 未被合成器激活为可用 Wayland 输出（NVIDIA 主显卡与软件 vkms 无法跨卡渲染；请在被控端「设置 → 后台服务」点击「一键配置」以启用主显卡空闲 HDMI/DP 硬件虚拟屏）".into(),
        ));
    };

    active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(dev_name.clone(), backend_tag);
    persist_active_vdd_state();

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
            if !is_allowed_vkms_instance_name(inst) {
                return Err(format!("invalid VKMS instance name: {inst}"));
            }
            let dev_path = format!("/sys/kernel/config/vkms/{inst}");
            if !Path::new(&dev_path).exists() {
                return Ok(());
            }
            if invoke_drm_vdd_helper_vkms(&["vkms-disable", inst]) && !Path::new(&dev_path).exists()
            {
                return Ok(());
            }
            let script = format!(
                r#"DEV="/sys/kernel/config/vkms/{inst}"
if [ ! -L "$DEV" ] && [ -d "$DEV" ]; then
  printf '0\n' > "$DEV/enabled" 2>/dev/null || true
  rm -f "$DEV"/connectors/*/possible_encoders/* "$DEV"/encoders/*/possible_crtcs/* "$DEV"/planes/*/possible_crtcs/* 2>/dev/null || true
  rmdir "$DEV"/connectors/* 2>/dev/null || true
  rmdir "$DEV"/encoders/* 2>/dev/null || true
  rmdir "$DEV"/crtcs/* 2>/dev/null || true
  rmdir "$DEV"/planes/* 2>/dev/null || true
  rmdir "$DEV" 2>/dev/null || true
fi"#
            );
            if Command::new("sh")
                .args(["-c", &script])
                .status()
                .is_ok_and(|s| s.success())
                && !Path::new(&dev_path).exists()
            {
                return Ok(());
            }
            let _ = run_privileged_shell(&script, false);
            Ok(())
        }
        CreatedLinuxVdd::VkmsModule => {
            if !Path::new("/sys/module/vkms").exists() {
                return Ok(());
            }
            if invoke_drm_vdd_helper_vkms(&["vkms-unload"]) {
                return Ok(());
            }
            let _ = run_privileged_shell("modprobe -r vkms 2>/dev/null || true", false);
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
    persist_active_vdd_state();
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
    create_virtual_output_with_policy(mode, &[], true)
}

/// Strictly non-interactive virtual display creation for monitor-off / cable-unplugged / fake-online
/// HDMI recovery: NEVER invokes an interactive `pkexec` dialog on a black screen (which would hang
/// the capture thread indefinitely).
pub fn create_virtual_output_headless(mode: VddResolution) -> Result<VddDisplayInfo, VddError> {
    create_virtual_output_with_policy(mode, &[], false)
}

pub fn create_virtual_output_excluding(
    mode: VddResolution,
    existing_names: &[String],
) -> Result<VddDisplayInfo, VddError> {
    create_virtual_output_with_policy(mode, existing_names, true)
}

fn create_virtual_output_with_policy(
    mode: VddResolution,
    existing_names: &[String],
    allow_interactive_if_visible: bool,
) -> Result<VddDisplayInfo, VddError> {
    let live_displays = list_niri_displays();
    let has_visible_display = allow_interactive_if_visible && !live_displays.is_empty();
    let mut pre_names: Vec<String> = live_displays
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
                if let Some((aw, ah, ahz)) =
                    wait_for_compositor_output_active(&out_name, Duration::from_millis(2000))
                {
                    active_linux_vdds()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(out_name.clone(), CreatedLinuxVdd::NiriNative(cli));
                    persist_active_vdd_state();
                    return Ok(VddDisplayInfo {
                        device_name: out_name,
                        device_string: "Niri Virtual Display".to_string(),
                        width: aw,
                        height: ah,
                        refresh_hz: ahz,
                        is_primary: false,
                    });
                }
            }
        }
        // Check if a dormant (turned-off) `Virtual-*` or AetherDesk EDID output already exists in
        // Niri -> wake it with ZERO root privilege and verify it becomes an active `wl_output`!
        for raw in query_niri_outputs_raw() {
            if !raw.is_active_wl_output()
                && (is_virtual_output_name(&raw.name) || is_aether_virtual_model(&raw.model))
            {
                let st = Command::new("niri")
                    .args(["msg", "output", &raw.name, "on"])
                    .status();
                if st.is_ok_and(|s| s.success()) {
                    if let Some((aw, ah, ahz)) =
                        wait_for_compositor_output_active(&raw.name, Duration::from_millis(1200))
                    {
                        active_linux_vdds()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(raw.name.clone(), CreatedLinuxVdd::NiriDormantVirtual);
                        persist_active_vdd_state();
                        let _ = apply_output_mode(&raw.name, mode);
                        std::thread::sleep(Duration::from_millis(160));
                        let (fw, fh, fhz) = list_niri_displays()
                            .into_iter()
                            .find(|d| d.device_name.eq_ignore_ascii_case(&raw.name))
                            .map(|d| (d.width, d.height, d.refresh_hz))
                            .unwrap_or((aw, ah, ahz));
                        return Ok(VddDisplayInfo {
                            device_name: raw.name,
                            device_string: "Niri Virtual Display".into(),
                            width: fw,
                            height: fh,
                            refresh_hz: fhz,
                            is_primary: false,
                        });
                    }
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
            let rule = format!(
                "{out_name},{}x{}@{},auto,1",
                mode.width, mode.height, mode.refresh_hz
            );
            let _ = Command::new("hyprctl")
                .args(["keyword", "monitor", &rule])
                .status();
            active_linux_vdds()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(out_name.clone(), CreatedLinuxVdd::Hyprland);
            persist_active_vdd_state();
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
                persist_active_vdd_state();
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

    // 3.5 Native GNOME Mutter / KDE Plasma 6.5+/6.8+ zero-root xdg-desktop-portal ScreenCast
    //     VIRTUAL (type=4) monitor. Avoids root helpers and kernel DRM/VKMS completely.
    if is_portal_wayland_desktop() && probe_portal_supports_virtual_display() {
        let name = PORTAL_VIRTUAL_OUTPUT_NAME.to_string();
        active_linux_vdds()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name.clone(),
                CreatedLinuxVdd::PortalVirtual {
                    width: mode.width,
                    height: mode.height,
                    refresh_hz: mode.refresh_hz,
                    dpi_percent: 100,
                },
            );
        write_portal_virtual_mode(mode.width, mode.height, mode.refresh_hz, 100);
        persist_active_vdd_state();
        tracing::info!(
            "Linux GNOME/KDE Portal native virtual display registered ({name}: {}x{}@{}Hz, zero-root)",
            mode.width,
            mode.height,
            mode.refresh_hz
        );
        return Ok(VddDisplayInfo {
            device_name: name,
            device_string: "Wayland Portal Virtual Display (GNOME / KDE)".into(),
            width: mode.width,
            height: mode.height,
            refresh_hz: mode.refresh_hz,
            is_primary: false,
        });
    }

    // 4. Primary Hardware GPU Unused DRM Connector Takeover (`edid_override` + `status=on`):
    // Works natively on NVIDIA (`nvidia-drm`), AMD (`amdgpu`), and Intel (`i915`/`xe`) on the
    // compositor's own primary GPU with zero cross-GPU VKMS failures!
    if is_wayland_active() {
        match try_create_drm_forced_virtual_display(mode, &pre_names, has_visible_display) {
            Ok(info) => return Ok(info),
            Err(drm_err) => {
                tracing::warn!(
                    "Linux primary-GPU DRM forced connector virtual display failed ({drm_err}); checking vkms fallback"
                );
                // Only fall back to `vkms` if the compositor's primary hardware GPU isn't NVIDIA
                // (NVIDIA + software `vkms` cannot share DMA-bufs across cards and fails modeset).
                if !is_nvidia_primary_gpu() {
                    if let Ok(vkms_info) =
                        try_create_vkms_virtual_display(mode, &pre_names, has_visible_display)
                    {
                        return Ok(vkms_info);
                    }
                }
                return Err(drm_err);
            }
        }
    }

    // 5. X11 `xrandr` fallback
    if is_x11_active() {
        return try_create_x11_xrandr_virtual(mode, &pre_names);
    }

    Err(VddError::DisplayModeFailed(
        "未检测到支持的 Linux Wayland/X11 显示环境，无法新建虚拟屏".into(),
    ))
}

fn find_matching_niri_mode_string(device_name: &str, mode: VddResolution) -> Option<String> {
    let raw = query_niri_outputs_raw()
        .into_iter()
        .find(|o| o.name.eq_ignore_ascii_case(device_name))?;
    let target_mhz = mode.refresh_hz.saturating_mul(1000);
    let best = raw
        .modes
        .iter()
        .filter(|m| m.width == mode.width && m.height == mode.height)
        .min_by_key(|m| {
            let m_mhz = if m.refresh_rate > 1000 {
                m.refresh_rate
            } else {
                m.refresh_rate.saturating_mul(1000)
            };
            m_mhz.abs_diff(target_mhz)
        })?;
    if best.refresh_rate > 1000 {
        Some(format!(
            "{}x{}@{:.3}",
            best.width,
            best.height,
            best.refresh_rate as f64 / 1000.0
        ))
    } else if best.refresh_rate > 0 {
        Some(format!("{}x{}@{}", best.width, best.height, best.refresh_rate))
    } else {
        Some(format!("{}x{}", best.width, best.height))
    }
}

pub fn apply_output_mode(device_name: &str, mode: VddResolution) -> Result<(), VddError> {
    let mode_arg = format!("{}x{}@{}", mode.width, mode.height, mode.refresh_hz);
    let drm_tag = active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(device_name)
        .cloned();

    if device_name.eq_ignore_ascii_case(PORTAL_VIRTUAL_OUTPUT_NAME) {
        let dpi_keep = {
            let mut map = active_linux_vdds()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev_dpi = match map.get(PORTAL_VIRTUAL_OUTPUT_NAME) {
                Some(CreatedLinuxVdd::PortalVirtual { dpi_percent, .. }) => *dpi_percent,
                _ => 100,
            };
            map.insert(
                PORTAL_VIRTUAL_OUTPUT_NAME.to_string(),
                CreatedLinuxVdd::PortalVirtual {
                    width: mode.width,
                    height: mode.height,
                    refresh_hz: mode.refresh_hz,
                    dpi_percent: prev_dpi,
                },
            );
            prev_dpi
        };
        write_portal_virtual_mode(mode.width, mode.height, mode.refresh_hz, dpi_keep);
        for d in list_kscreen_doctor_displays() {
            if is_virtual_output_name(&d.device_name) {
                let spec = format!(
                    "output.{}.mode.{}x{}@{}",
                    d.device_name, mode.width, mode.height, mode.refresh_hz
                );
                let _ = Command::new("kscreen-doctor").arg(&spec).status();
            }
        }
        return Ok(());
    }

    if is_niri_active() {
        // 1. Prefer an exact advertised mode from `niri msg --json outputs` (standard DRM/EDID).
        if let Some(exact) = find_matching_niri_mode_string(device_name, mode) {
            if Command::new("niri")
                .args(["msg", "output", device_name, "mode", &exact])
                .status()
                .is_ok_and(|s| s.success())
            {
                return Ok(());
            }
        }
        // 2. For our forced DRM connector, update the EDID override dynamically so arbitrary
        //    resolutions (e.g. 2560x1600 or 3840x2160) become native Preferred DTD #1!
        if let Some(CreatedLinuxVdd::DrmForcedConnector {
            card_num,
            connector,
        }) = drm_tag
        {
            if let Ok(edid_path) = write_temp_edid_file(&connector, mode) {
                let res = invoke_drm_vdd_helper(
                    "enable",
                    card_num,
                    &connector,
                    Some(&edid_path),
                    false,
                );
                let _ = std::fs::remove_file(&edid_path);
                if res.is_ok() {
                    std::thread::sleep(Duration::from_millis(220));
                    if let Some(exact) = find_matching_niri_mode_string(device_name, mode) {
                        if Command::new("niri")
                            .args(["msg", "output", device_name, "mode", &exact])
                            .status()
                            .is_ok_and(|s| s.success())
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
        // 3. Fall back to plain `mode` then `--custom`.
        if Command::new("niri")
            .args(["msg", "output", device_name, "mode", &mode_arg])
            .status()
            .is_ok_and(|s| s.success())
        {
            return Ok(());
        }
        if Command::new("niri")
            .args(["msg", "output", device_name, "mode", "--custom", &mode_arg])
            .status()
            .is_ok_and(|s| s.success())
        {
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
    if device_name.eq_ignore_ascii_case(PORTAL_VIRTUAL_OUTPUT_NAME) {
        let updated = {
            let mut map = active_linux_vdds()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(CreatedLinuxVdd::PortalVirtual {
                width,
                height,
                refresh_hz,
                dpi_percent,
            }) = map.get_mut(PORTAL_VIRTUAL_OUTPUT_NAME)
            {
                *dpi_percent = snapped;
                Some((*width, *height, *refresh_hz))
            } else {
                None
            }
        };
        if let Some((w, h, hz)) = updated {
            write_portal_virtual_mode(w, h, hz, snapped);
        }
        for d in list_kscreen_doctor_displays() {
            if is_virtual_output_name(&d.device_name) {
                let spec = format!("output.{}.scale.{scale}", d.device_name);
                let _ = Command::new("kscreen-doctor").arg(&spec).status();
            }
        }
        return Ok(snapped);
    }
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
    persist_active_vdd_state();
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
            if is_live_niri_output_virtual(device_name) {
                let _ = Command::new("niri")
                    .args(["msg", "output", device_name, "off"])
                    .status();
            }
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
        Some(CreatedLinuxVdd::PortalVirtual { .. }) => {
            clear_portal_virtual_mode();
        }
        Some(CreatedLinuxVdd::DrmForcedConnector {
            card_num,
            connector,
        }) => {
            // Never mark the user's saved physical monitor connector `off` in Niri when falling
            // back to that connector: resetting `edid_override` + `status=detect` lets the real
            // monitor recover immediately without Niri holding it explicitly disabled.
            if is_niri_active() && !is_saved_physical_output(&connector) {
                let _ = Command::new("niri")
                    .args(["msg", "output", &connector, "off"])
                    .status();
            }
            if let Err(err) =
                invoke_drm_vdd_helper("disable", card_num, &connector, None, false)
            {
                tracing::warn!(
                    "failed to reset Linux DRM virtual connector card{card_num}-{connector}: {err}"
                );
            }
        }
        Some(vkms @ (CreatedLinuxVdd::VkmsConfigFs(_) | CreatedLinuxVdd::VkmsModule)) => {
            if is_niri_active() && is_live_niri_output_virtual(device_name) {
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
                } else if is_live_niri_output_virtual(device_name) {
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

/// Tears down every Linux virtual display owned by the current process and ensures connected
/// physical monitors are powered back ON. Invoked on graceful shutdown (`SIGTERM`/`SIGINT`/`SIGHUP`
/// or normal tray exit) so forced DRM connectors and `vkms` devices never outlive the host.
pub fn teardown_all_active_virtual_outputs() -> bool {
    let names: Vec<String> = active_linux_vdds()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect();
    if names.is_empty() {
        return false;
    }
    for name in &names {
        let _ = remove_virtual_output(name);
    }
    let _ = ensure_physical_output_awake();
    true
}

/// Ensures any connected real physical monitor on Linux (Wayland/Niri/Hyprland/Sway/X11) is
/// powered ON and mapped as an active output before tearing down a monitor-off virtual output.
pub fn ensure_physical_output_awake() -> Option<String> {
    if is_niri_active() {
        let _ = Command::new("niri")
            .args(["msg", "action", "power-on-monitors"])
            .status();
        let owned = active_linux_vdds()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let raw = query_niri_outputs_raw();
        let mut woke_any = false;
        for o in &raw {
            let is_vdd = is_virtual_output_name(&o.name)
                || is_aether_virtual_model(&o.model)
                || owned.iter().any(|k| k.eq_ignore_ascii_case(&o.name));
            if !is_vdd && !o.is_active_wl_output() {
                let _ = Command::new("niri")
                    .args(["msg", "output", &o.name, "on"])
                    .status();
                woke_any = true;
            }
        }
        if woke_any {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    list_niri_displays()
        .into_iter()
        .find(|d| d.attached && d.width > 0 && d.height > 0 && d.owner == DisplayOwner::Physical)
        .map(|d| d.device_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_drm_connector_names_strictly() {
        assert!(is_allowed_drm_virtual_connector("HDMI-A-1"));
        assert!(is_allowed_drm_virtual_connector("HDMI-A-2"));
        assert!(is_allowed_drm_virtual_connector("DP-1"));
        assert!(is_allowed_drm_virtual_connector("DP-3"));
        assert!(is_allowed_drm_virtual_connector("DVI-D-1"));
        assert!(!is_allowed_drm_virtual_connector("eDP-1"));
        assert!(!is_allowed_drm_virtual_connector("Virtual-1"));
        assert!(!is_allowed_drm_virtual_connector("DP-1;rm -rf /"));
        assert!(!is_allowed_drm_virtual_connector("../DP-1"));
        assert!(!is_allowed_drm_virtual_connector("DP-"));
    }

    #[test]
    fn niri_output_requires_both_current_mode_and_logical_to_be_active() {
        let zombie: NiriOutput = serde_json::from_str(
            r#"{"name":"Virtual-1","modes":[{"width":1024,"height":768,"refresh_rate":60000}],"current_mode":null,"logical":null}"#,
        )
        .unwrap();
        assert!(!zombie.is_active_wl_output());

        let half: NiriOutput = serde_json::from_str(
            r#"{"name":"Virtual-1","modes":[{"width":1920,"height":1080,"refresh_rate":60000}],"current_mode":0,"logical":null}"#,
        )
        .unwrap();
        assert!(!half.is_active_wl_output());

        let active: NiriOutput = serde_json::from_str(
            r#"{"name":"DP-1","modes":[{"width":2560,"height":1440,"refresh_rate":60000}],"current_mode":0,"logical":{"x":1920,"y":0,"width":2560,"height":1440}}"#,
        )
        .unwrap();
        assert!(active.is_active_wl_output());
    }

    #[test]
    fn validates_vkms_instance_names_strictly() {
        assert!(is_allowed_vkms_instance_name("aether-vdd-1"));
        assert!(is_allowed_vkms_instance_name("aether-vdd-12"));
        assert!(!is_allowed_vkms_instance_name("aether-vdd-"));
        assert!(!is_allowed_vkms_instance_name("aether-vdd-1a"));
        assert!(!is_allowed_vkms_instance_name("../aether-vdd-1"));
        assert!(!is_allowed_vkms_instance_name("aether-vdd-1;rm -rf /"));
        assert!(!is_allowed_vkms_instance_name("other-1"));
    }

    #[test]
    fn state_file_boot_id_and_helper_snippet_checks() {
        let state = "boot_id=11111111-2222-3333-4444-555555555555\npid=4242\ndrm:0:HDMI-A-1\n";
        assert_eq!(
            parse_state_file_header(state, "boot_id"),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(parse_state_file_header(state, "pid"), Some("4242"));
        assert!(!state_file_boot_id_mismatches(
            state,
            Some("11111111-2222-3333-4444-555555555555")
        ));
        assert!(state_file_boot_id_mismatches(
            state,
            Some("99999999-2222-3333-4444-555555555555")
        ));
        assert!(!state_file_boot_id_mismatches("drm:0:HDMI-A-1\n", Some("live-boot")));

        let snippet = drm_vdd_helper_install_shell_snippet();
        assert!(snippet.contains("vkms-disable"));
        assert!(snippet.contains("vkms-unload"));
        assert!(snippet.contains("iflag=nofollow"));
        assert!(snippet.contains("[ ! -L \"$EDID\" ]"));
    }

    #[test]
    fn recognizes_portal_virtual_output_and_runtime_mode_path() {
        assert!(is_virtual_output_name(PORTAL_VIRTUAL_OUTPUT_NAME));
        assert!(is_virtual_output_name("portal-virtual-1"));
        assert!(!is_virtual_output_name("DP-1"));
        assert!(portal_virtual_mode_path()
            .ends_with(std::path::Path::new("aetherdesk").join("portal_virtual_mode.json")));
    }
}
