//! Multi-tier Linux input injection supporting Arch Linux (Wayland + `niri`), Ubuntu (GNOME/KDE
//! Wayland & X11), Sway, Hyprland, and Lock Screens:
//! - Tier 1: Kernel `/dev/uinput` virtual absolute pointer + 105-key evdev keyboard (universal
//!   across Niri, GNOME, KDE, Sway, Hyprland, X11, and login/lock screens).
//! - Tier 2: `org.freedesktop.portal.RemoteDesktop` D-Bus (`NotifyPointerMotionAbsolute` /
//!   `NotifyPointerButton` / `NotifyPointerAxisDiscrete` / `NotifyKeyboardKeycode`) with
//!   `persist_mode = 2` restore token (zero-root Ubuntu GNOME / KDE Wayland).
//! - Tier 3: X11 `libXtst.so.6` (`XTestFakeMotionEvent` / `XTestFakeButtonEvent` /
//!   `XTestFakeKeyEvent`) via runtime `dlopen`.

#![allow(non_camel_case_types, dead_code)]

use crate::ClipboardBridge;
use aether_proto::{InputEvent, MouseButtonKind};
use anyhow::Context;
use serde::Deserialize;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::fs::OpenOptions;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Checks Linux input injection readiness for the Launcher settings badge.
pub fn check_linux_input_readiness() -> (bool, String) {
    let is_niri = std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty());
    let is_wayland =
        is_niri || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    if OpenOptions::new().write(true).open("/dev/uinput").is_ok() {
        return (
            true,
            if is_niri {
                "uinput + Niri Wayland 就绪".into()
            } else if is_wayland {
                "uinput + Wayland 就绪".into()
            } else {
                "uinput 内核注入就绪".into()
            },
        );
    }
    if is_wayland && !is_niri {
        return (true, "Wayland Portal 就绪（建议配置 uinput）".into());
    }
    if !is_wayland && std::env::var_os("DISPLAY").is_some() && XTestApi::load().is_some() {
        return (true, "X11 XTest 就绪".into());
    }
    (false, "需配置 /dev/uinput 权限".into())
}

pub fn lock_workstation_linux() -> bool {
    Command::new("loginctl")
        .arg("lock-session")
        .status()
        .is_ok_and(|s| s.success())
}

pub fn deliver_dropped_files_linux(
    staged_paths: &[PathBuf],
    remote_norm_pos: Option<(u16, u16)>,
    monitor_index: u32,
    monitor_rect: Option<(i32, i32, i32, i32)>,
    clipboard: Option<&ClipboardBridge>,
) -> String {
    if let Some(cb) = clipboard {
        cb.apply_remote_files(staged_paths.to_vec());
    }
    let mut inj = LinuxInjector::new();
    if let Some((nx, ny)) = remote_norm_pos {
        let _ = inj.inject(
            monitor_index,
            monitor_rect,
            &InputEvent::MouseMove {
                norm_x: nx,
                norm_y: ny,
            },
        );
        let _ = inj.inject(
            monitor_index,
            monitor_rect,
            &InputEvent::MouseButton {
                button: MouseButtonKind::Left,
                pressed: true,
                norm_x: nx,
                norm_y: ny,
            },
        );
        let _ = inj.inject(
            monitor_index,
            monitor_rect,
            &InputEvent::MouseButton {
                button: MouseButtonKind::Left,
                pressed: false,
                norm_x: nx,
                norm_y: ny,
            },
        );
        std::thread::sleep(Duration::from_millis(45));
    }
    // Synthesize Ctrl+V (PS/2 LeftCtrl=0x1D, V=0x2F)
    let _ = inj.inject(
        monitor_index,
        monitor_rect,
        &InputEvent::KeyScanCode {
            scan_code: 0x1D,
            extended: false,
            pressed: true,
        },
    );
    let _ = inj.inject(
        monitor_index,
        monitor_rect,
        &InputEvent::KeyScanCode {
            scan_code: 0x2F,
            extended: false,
            pressed: true,
        },
    );
    let _ = inj.inject(
        monitor_index,
        monitor_rect,
        &InputEvent::KeyScanCode {
            scan_code: 0x2F,
            extended: false,
            pressed: false,
        },
    );
    let _ = inj.inject(
        monitor_index,
        monitor_rect,
        &InputEvent::KeyScanCode {
            scan_code: 0x1D,
            extended: false,
            pressed: false,
        },
    );
    "Linux 目标窗口".to_string()
}

/// Translates IBM PC PS/2 Set-1 `(scan_code, extended)` directly to Linux `evdev` `KEY_*` codes.
pub fn ps2_set1_to_linux_evdev(scan_code: u16, extended: bool) -> Option<u16> {
    let sc = scan_code & 0xFF;
    if extended {
        let k = match sc {
            0x1C => 96,  // KEY_KPENTER
            0x1D => 97,  // KEY_RIGHTCTRL
            0x35 => 98,  // KEY_KPSLASH
            0x37 => 99,  // KEY_SYSRQ
            0x38 => 100, // KEY_RIGHTALT
            0x45 => 69,  // KEY_NUMLOCK
            0x47 => 102, // KEY_HOME
            0x48 => 103, // KEY_UP
            0x49 => 104, // KEY_PAGEUP
            0x4B => 105, // KEY_LEFT
            0x4D => 106, // KEY_RIGHT
            0x4F => 107, // KEY_END
            0x50 => 108, // KEY_DOWN
            0x51 => 109, // KEY_PAGEDOWN
            0x52 => 110, // KEY_INSERT
            0x53 => 111, // KEY_DELETE
            0x5B => 125, // KEY_LEFTMETA
            0x5C => 126, // KEY_RIGHTMETA
            0x5D => 127, // KEY_COMPOSE
            _ => return None,
        };
        Some(k)
    } else if (0x01..=0x58).contains(&sc) {
        Some(sc)
    } else {
        match sc {
            0x59 => 117, // KEY_KPEQUAL
            0x64 => 183, // KEY_F13
            0x65 => 184, // KEY_F14
            0x66 => 185, // KEY_F15
            0x67 => 186, // KEY_F16
            0x68 => 187, // KEY_F17
            0x69 => 188, // KEY_F18
            0x6A => 189, // KEY_F19
            0x6B => 190, // KEY_F20
            0x6C => 191, // KEY_F21
            0x6D => 192, // KEY_F22
            0x6E => 193, // KEY_F23
            0x76 => 194, // KEY_F24
            _ => return None,
        }
        .into()
    }
}

// ============================================================================
// Multi-monitor logical bounding box cache (Niri / XRandR)
// ============================================================================

#[derive(Deserialize)]
struct NiriLogical {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

#[derive(Deserialize)]
struct NiriOutput {
    #[serde(default)]
    logical: Option<NiriLogical>,
}

fn query_total_desktop_bounds() -> Option<(i32, i32, i32, i32)> {
    if std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty()) {
        if let Ok(out) = Command::new("niri")
            .args(["msg", "--json", "outputs"])
            .output()
        {
            if out.status.success() {
                if let Ok(map) = serde_json::from_slice::<HashMap<String, NiriOutput>>(&out.stdout)
                {
                    let mut min_x = i32::MAX;
                    let mut min_y = i32::MAX;
                    let mut max_x = i32::MIN;
                    let mut max_y = i32::MIN;
                    for o in map.into_values() {
                        if let Some(l) = o.logical {
                            min_x = min_x.min(l.x);
                            min_y = min_y.min(l.y);
                            max_x = max_x.max(l.x + l.width as i32);
                            max_y = max_y.max(l.y + l.height as i32);
                        }
                    }
                    if max_x > min_x && max_y > min_y {
                        return Some((min_x, min_y, max_x, max_y));
                    }
                }
            }
        }
    }
    None
}

// ============================================================================
// Tier 1: Kernel `/dev/uinput`
// ============================================================================

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;

const SYN_REPORT: u16 = 0x00;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const REL_HWHEEL: u16 = 0x06;
const REL_WHEEL: u16 = 0x08;
const REL_WHEEL_HI_RES: u16 = 0x0B;
const REL_HWHEEL_HI_RES: u16 = 0x0C;

const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;

const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;
const BTN_SIDE: u16 = 0x113;
const BTN_EXTRA: u16 = 0x114;

const INPUT_PROP_DIRECT: c_int = 0x01;
const BUS_USB: u16 = 0x03;

const UI_DEV_CREATE: u64 = 0x5501;
const UI_DEV_DESTROY: u64 = 0x5502;
const UI_DEV_SETUP: u64 = 0x405C_5503;
const UI_ABS_SETUP: u64 = 0x401C_5504;
const UI_SET_EVBIT: u64 = 0x4004_5564;
const UI_SET_KEYBIT: u64 = 0x4004_5565;
const UI_SET_RELBIT: u64 = 0x4004_5566;
const UI_SET_ABSBIT: u64 = 0x4004_5567;
const UI_SET_PROPBIT: u64 = 0x4004_556E;

#[repr(C)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
struct UinputSetup {
    id: InputId,
    name: [u8; 80],
    ff_effects_max: u32,
}

#[repr(C)]
struct InputAbsInfo {
    value: i32,
    minimum: i32,
    maximum: i32,
    fuzz: i32,
    flat: i32,
    resolution: i32,
}

#[repr(C)]
struct UinputAbsSetup {
    code: u16,
    _pad: u16,
    absinfo: InputAbsInfo,
}

#[repr(C)]
struct InputEventRaw {
    time: libc::timeval,
    type_: u16,
    code: u16,
    value: i32,
}

struct UinputInjector {
    fd: OwnedFd,
    cached_total_bounds: Option<(Instant, (i32, i32, i32, i32))>,
}

impl Drop for UinputInjector {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::ioctl(self.fd.as_raw_fd(), UI_DEV_DESTROY as libc::Ioctl);
        }
    }
}

impl UinputInjector {
    fn open() -> anyhow::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .open("/dev/uinput")
            .context("open /dev/uinput")?;
        let fd: OwnedFd = file.into();
        let raw = fd.as_raw_fd();
        unsafe {
            for ev in [EV_SYN, EV_KEY, EV_REL, EV_ABS] {
                if libc::ioctl(raw, UI_SET_EVBIT as libc::Ioctl, c_int::from(ev)) < 0 {
                    anyhow::bail!("UI_SET_EVBIT({ev}) failed");
                }
            }
            for key in 1u16..=248u16 {
                let _ = libc::ioctl(raw, UI_SET_KEYBIT as libc::Ioctl, c_int::from(key));
            }
            for btn in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA] {
                let _ = libc::ioctl(raw, UI_SET_KEYBIT as libc::Ioctl, c_int::from(btn));
            }
            for rel in [
                REL_X,
                REL_Y,
                REL_WHEEL,
                REL_HWHEEL,
                REL_WHEEL_HI_RES,
                REL_HWHEEL_HI_RES,
            ] {
                let _ = libc::ioctl(raw, UI_SET_RELBIT as libc::Ioctl, c_int::from(rel));
            }
            for abs in [ABS_X, ABS_Y] {
                let _ = libc::ioctl(raw, UI_SET_ABSBIT as libc::Ioctl, c_int::from(abs));
                let abs_setup = UinputAbsSetup {
                    code: abs,
                    _pad: 0,
                    absinfo: InputAbsInfo {
                        value: 0,
                        minimum: 0,
                        maximum: 65535,
                        fuzz: 0,
                        flat: 0,
                        resolution: 100,
                    },
                };
                if libc::ioctl(raw, UI_ABS_SETUP as libc::Ioctl, &abs_setup) < 0 {
                    anyhow::bail!("UI_ABS_SETUP({abs}) failed");
                }
            }
            let _ = libc::ioctl(raw, UI_SET_PROPBIT as libc::Ioctl, INPUT_PROP_DIRECT);

            let mut name = [0u8; 80];
            let label = b"AetherDesk Virtual Input";
            name[..label.len()].copy_from_slice(label);
            let setup = UinputSetup {
                id: InputId {
                    bustype: BUS_USB,
                    vendor: 0x1D6B,
                    product: 0xA37E,
                    version: 1,
                },
                name,
                ff_effects_max: 0,
            };
            if libc::ioctl(raw, UI_DEV_SETUP as libc::Ioctl, &setup) < 0 {
                anyhow::bail!("UI_DEV_SETUP failed");
            }
            if libc::ioctl(raw, UI_DEV_CREATE as libc::Ioctl) < 0 {
                anyhow::bail!("UI_DEV_CREATE failed");
            }
        }
        tracing::info!("Linux /dev/uinput virtual absolute pointer + keyboard injector ready");
        Ok(Self {
            fd,
            cached_total_bounds: None,
        })
    }

    fn emit(&self, type_: u16, code: u16, value: i32) {
        let ev = InputEventRaw {
            time: libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            type_,
            code,
            value,
        };
        unsafe {
            let _ = libc::write(
                self.fd.as_raw_fd(),
                (&ev as *const InputEventRaw) as *const c_void,
                std::mem::size_of::<InputEventRaw>(),
            );
        }
    }

    fn sync(&self) {
        self.emit(EV_SYN, SYN_REPORT, 0);
    }

    fn map_to_global_abs(
        &mut self,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        norm_x: u16,
        norm_y: u16,
    ) -> (i32, i32) {
        let Some((ml, mt, mr, mb)) = monitor_rect.filter(|&(l, t, r, b)| r > l && b > t) else {
            return (i32::from(norm_x), i32::from(norm_y));
        };
        let total = match self.cached_total_bounds {
            Some((at, bounds)) if at.elapsed() < Duration::from_millis(500) => Some(bounds),
            _ => {
                let fresh = query_total_desktop_bounds();
                if let Some(b) = fresh {
                    self.cached_total_bounds = Some((Instant::now(), b));
                }
                fresh
            }
        };
        let Some((tl, tt, tr, tb)) = total.filter(|&(l, t, r, b)| r > l && b > t) else {
            return (i32::from(norm_x), i32::from(norm_y));
        };
        let gx = f64::from(ml) + (f64::from(norm_x) / 65535.0) * f64::from(mr - ml);
        let gy = f64::from(mt) + (f64::from(norm_y) / 65535.0) * f64::from(mb - mt);
        let ax = (((gx - f64::from(tl)) / f64::from(tr - tl)) * 65535.0)
            .round()
            .clamp(0.0, 65535.0) as i32;
        let ay = (((gy - f64::from(tt)) / f64::from(tb - tt)) * 65535.0)
            .round()
            .clamp(0.0, 65535.0) as i32;
        (ax, ay)
    }

    fn inject(
        &mut self,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        event: &InputEvent,
    ) -> anyhow::Result<()> {
        match *event {
            InputEvent::MouseMove { norm_x, norm_y } => {
                let (ax, ay) = self.map_to_global_abs(monitor_rect, norm_x, norm_y);
                self.emit(EV_ABS, ABS_X, ax);
                self.emit(EV_ABS, ABS_Y, ay);
                self.sync();
            }
            InputEvent::MouseMoveRelative { dx, dy } => {
                if dx != 0 {
                    self.emit(EV_REL, REL_X, i32::from(dx));
                }
                if dy != 0 {
                    self.emit(EV_REL, REL_Y, i32::from(dy));
                }
                self.sync();
            }
            InputEvent::MouseButton {
                button,
                pressed,
                norm_x,
                norm_y,
            } => {
                let (ax, ay) = self.map_to_global_abs(monitor_rect, norm_x, norm_y);
                let btn = match button {
                    MouseButtonKind::Left => BTN_LEFT,
                    MouseButtonKind::Right => BTN_RIGHT,
                    MouseButtonKind::Middle => BTN_MIDDLE,
                    MouseButtonKind::Back => BTN_SIDE,
                    MouseButtonKind::Forward => BTN_EXTRA,
                };
                self.emit(EV_ABS, ABS_X, ax);
                self.emit(EV_ABS, ABS_Y, ay);
                self.emit(EV_KEY, btn, if pressed { 1 } else { 0 });
                self.sync();
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                if delta_y != 0 {
                    self.emit(EV_REL, REL_WHEEL_HI_RES, i32::from(delta_y));
                    let steps = delta_y / 120;
                    if steps != 0 {
                        self.emit(EV_REL, REL_WHEEL, i32::from(steps));
                    }
                }
                if delta_x != 0 {
                    self.emit(EV_REL, REL_HWHEEL_HI_RES, i32::from(delta_x));
                    let steps = delta_x / 120;
                    if steps != 0 {
                        self.emit(EV_REL, REL_HWHEEL, i32::from(steps));
                    }
                }
                self.sync();
            }
            InputEvent::KeyScanCode {
                scan_code,
                extended,
                pressed,
            } => {
                if let Some(key) = ps2_set1_to_linux_evdev(scan_code, extended) {
                    self.emit(EV_KEY, key, if pressed { 1 } else { 0 });
                    self.sync();
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// Tier 2: `org.freedesktop.portal.RemoteDesktop` D-Bus (Ubuntu GNOME / KDE Wayland)
// ============================================================================

fn rd_restore_token_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join("aetherdesk")
        .join("remotedesktop_restore_token.txt")
}

struct PortalRemoteDesktopInjector {
    rt: tokio::runtime::Runtime,
    conn: zbus::Connection,
    session_path: zbus::zvariant::OwnedObjectPath,
    last_xy: (f64, f64),
}

impl PortalRemoteDesktopInjector {
    fn open() -> anyhow::Result<Self> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (conn, session_path) = rt.block_on(Self::init_portal())?;
        tracing::info!("Linux xdg-desktop-portal RemoteDesktop input injector ready");
        Ok(Self {
            rt,
            conn,
            session_path,
            last_xy: (0.0, 0.0),
        })
    }

    async fn call_request<B: serde::Serialize + zbus::zvariant::DynamicType>(
        conn: &zbus::Connection,
        proxy: &zbus::Proxy<'_>,
        handle_token: &str,
        method: &str,
        body: &B,
    ) -> anyhow::Result<(u32, HashMap<String, zbus::zvariant::OwnedValue>)> {
        use futures_util::StreamExt;
        let sender = conn
            .unique_name()
            .context("missing D-Bus unique name")?
            .as_str()
            .trim_start_matches(':')
            .replace('.', "_");
        let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{handle_token}");
        let req = zbus::Proxy::new(
            conn,
            "org.freedesktop.portal.Desktop",
            path.as_str(),
            "org.freedesktop.portal.Request",
        )
        .await?;
        let mut stream = req.receive_signal("Response").await?;
        let _: zbus::zvariant::OwnedObjectPath = proxy.call(method, body).await?;
        let msg = tokio::time::timeout(Duration::from_secs(45), stream.next())
            .await
            .context("RemoteDesktop portal response timed out")?
            .context("RemoteDesktop portal stream ended")?;
        let parsed: (u32, HashMap<String, zbus::zvariant::OwnedValue>) = msg.body().deserialize()?;
        Ok(parsed)
    }

    async fn init_portal() -> anyhow::Result<(zbus::Connection, zbus::zvariant::OwnedObjectPath)> {
        use zbus::zvariant::{OwnedObjectPath, Value};
        let conn = zbus::Connection::session().await?;
        let proxy = zbus::Proxy::new(
            &conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.RemoteDesktop",
        )
        .await?;
        let pid = std::process::id();

        let tok1 = format!("aether_rd_c_{pid}");
        let mut o1: HashMap<&str, Value<'_>> = HashMap::new();
        o1.insert("handle_token", Value::from(tok1.as_str()));
        o1.insert("session_handle_token", Value::from(format!("aether_rd_s_{pid}")));
        let (c1, r1) = Self::call_request(&conn, &proxy, &tok1, "CreateSession", &(o1,)).await?;
        if c1 != 0 {
            anyhow::bail!("RemoteDesktop CreateSession failed (code={c1})");
        }
        let s_str = r1
            .get("session_handle")
            .and_then(|v| match &**v {
                Value::Str(s) => Some(s.to_string()),
                Value::ObjectPath(p) => Some(p.to_string()),
                _ => None,
            })
            .context("missing RemoteDesktop session_handle")?;
        let session_path = OwnedObjectPath::try_from(s_str)?;

        let saved_tok = std::fs::read_to_string(rd_restore_token_path())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let tok2 = format!("aether_rd_d_{pid}");
        let mut o2: HashMap<&str, Value<'_>> = HashMap::new();
        o2.insert("handle_token", Value::from(tok2.as_str()));
        o2.insert("types", Value::from(3u32)); // KEYBOARD (1) | POINTER (2)
        o2.insert("persist_mode", Value::from(2u32));
        if let Some(ref tok) = saved_tok {
            o2.insert("restore_token", Value::from(tok.as_str()));
        }
        let (c2, _) =
            Self::call_request(&conn, &proxy, &tok2, "SelectDevices", &(&session_path, o2)).await?;
        if c2 != 0 {
            anyhow::bail!("RemoteDesktop SelectDevices failed (code={c2})");
        }

        let tok3 = format!("aether_rd_st_{pid}");
        let mut o3: HashMap<&str, Value<'_>> = HashMap::new();
        o3.insert("handle_token", Value::from(tok3.as_str()));
        let (c3, r3) =
            Self::call_request(&conn, &proxy, &tok3, "Start", &(&session_path, "", o3)).await?;
        if c3 != 0 {
            anyhow::bail!("RemoteDesktop Start cancelled/rejected (code={c3})");
        }
        if let Some(tok) = r3
            .get("restore_token")
            .and_then(|v| match &**v {
                Value::Str(s) => Some(s.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
        {
            let p = rd_restore_token_path();
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(p, tok);
        }
        Ok((conn, session_path))
    }

    fn inject(
        &mut self,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        event: &InputEvent,
    ) -> anyhow::Result<()> {
        let (w, h) = monitor_rect
            .filter(|&(l, t, r, b)| r > l && b > t)
            .map(|(l, t, r, b)| (f64::from(r - l), f64::from(b - t)))
            .unwrap_or((1920.0, 1080.0));
        let ev = event.clone();
        let conn = self.conn.clone();
        let sess = self.session_path.clone();
        let last_xy = &mut self.last_xy;
        self.rt.block_on(async move {
            use zbus::zvariant::Value;
            let proxy = zbus::Proxy::new(
                &conn,
                "org.freedesktop.portal.Desktop",
                "/org/freedesktop/portal/desktop",
                "org.freedesktop.portal.RemoteDesktop",
            )
            .await?;
            let empty: HashMap<&str, Value<'_>> = HashMap::new();
            match ev {
                InputEvent::MouseMove { norm_x, norm_y } => {
                    let tx = (f64::from(norm_x) / 65535.0) * w;
                    let ty = (f64::from(norm_y) / 65535.0) * h;
                    let dx = tx - last_xy.0;
                    let dy = ty - last_xy.1;
                    *last_xy = (tx, ty);
                    let _: () = proxy
                        .call("NotifyPointerMotion", &(&sess, empty, dx, dy))
                        .await?;
                }
                InputEvent::MouseMoveRelative { dx, dy } => {
                    let _: () = proxy
                        .call(
                            "NotifyPointerMotion",
                            &(&sess, empty, f64::from(dx), f64::from(dy)),
                        )
                        .await?;
                }
                InputEvent::MouseButton {
                    button, pressed, ..
                } => {
                    let code: i32 = match button {
                        MouseButtonKind::Left => i32::from(BTN_LEFT),
                        MouseButtonKind::Right => i32::from(BTN_RIGHT),
                        MouseButtonKind::Middle => i32::from(BTN_MIDDLE),
                        MouseButtonKind::Back => i32::from(BTN_SIDE),
                        MouseButtonKind::Forward => i32::from(BTN_EXTRA),
                    };
                    let state: u32 = if pressed { 1 } else { 0 };
                    let _: () = proxy
                        .call("NotifyPointerButton", &(&sess, empty, code, state))
                        .await?;
                }
                InputEvent::MouseWheel { delta_x, delta_y } => {
                    if delta_y != 0 {
                        let steps = -(i32::from(delta_y) / 120).clamp(-10, 10);
                        let steps = if steps == 0 {
                            -i32::from(delta_y.signum())
                        } else {
                            steps
                        };
                        let _: () = proxy
                            .call(
                                "NotifyPointerAxisDiscrete",
                                &(&sess, HashMap::<&str, Value<'_>>::new(), 0u32, steps),
                            )
                            .await?;
                    }
                    if delta_x != 0 {
                        let steps = (i32::from(delta_x) / 120).clamp(-10, 10);
                        let steps = if steps == 0 {
                            i32::from(delta_x.signum())
                        } else {
                            steps
                        };
                        let _: () = proxy
                            .call("NotifyPointerAxisDiscrete", &(&sess, empty, 1u32, steps))
                            .await?;
                    }
                }
                InputEvent::KeyScanCode {
                    scan_code,
                    extended,
                    pressed,
                } => {
                    if let Some(evdev) = ps2_set1_to_linux_evdev(scan_code, extended) {
                        let state: u32 = if pressed { 1 } else { 0 };
                        let _: () = proxy
                            .call("NotifyKeyboardKeycode", &(&sess, empty, i32::from(evdev), state))
                            .await?;
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        })
    }
}

// ============================================================================
// Tier 3: X11 `libXtst.so.6` + `libX11.so.6`
// ============================================================================

struct XTestApi {
    _x11: *mut c_void,
    _xtst: *mut c_void,
    open_display: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    close_display: unsafe extern "C" fn(*mut c_void) -> c_int,
    default_screen: unsafe extern "C" fn(*mut c_void) -> c_int,
    display_width: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    display_height: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    flush: unsafe extern "C" fn(*mut c_void) -> c_int,
    fake_motion: unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, c_ulong) -> c_int,
    fake_rel_motion: unsafe extern "C" fn(*mut c_void, c_int, c_int, c_ulong) -> c_int,
    fake_button: unsafe extern "C" fn(*mut c_void, c_uint, c_int, c_ulong) -> c_int,
    fake_key: unsafe extern "C" fn(*mut c_void, c_uint, c_int, c_ulong) -> c_int,
}

unsafe impl Send for XTestApi {}
unsafe impl Sync for XTestApi {}

impl XTestApi {
    fn load() -> Option<&'static Self> {
        static API: OnceLock<Option<XTestApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let x11 = libc::dlopen(
                b"libX11.so.6\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            let xtst = libc::dlopen(
                b"libXtst.so.6\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if x11.is_null() || xtst.is_null() {
                return None;
            }
            macro_rules! sym {
                ($lib:expr, $n:literal) => {{
                    let p = libc::dlsym($lib, concat!($n, "\0").as_ptr() as *const c_char);
                    if p.is_null() {
                        return None;
                    }
                    std::mem::transmute(p)
                }};
            }
            Some(XTestApi {
                _x11: x11,
                _xtst: xtst,
                open_display: sym!(x11, "XOpenDisplay"),
                close_display: sym!(x11, "XCloseDisplay"),
                default_screen: sym!(x11, "XDefaultScreen"),
                display_width: sym!(x11, "XDisplayWidth"),
                display_height: sym!(x11, "XDisplayHeight"),
                flush: sym!(x11, "XFlush"),
                fake_motion: sym!(xtst, "XTestFakeMotionEvent"),
                fake_rel_motion: sym!(xtst, "XTestFakeRelativeMotionEvent"),
                fake_button: sym!(xtst, "XTestFakeButtonEvent"),
                fake_key: sym!(xtst, "XTestFakeKeyEvent"),
            })
        })
        .as_ref()
    }
}

struct XTestInjector {
    api: &'static XTestApi,
    display: *mut c_void,
    screen: c_int,
}

unsafe impl Send for XTestInjector {}

impl Drop for XTestInjector {
    fn drop(&mut self) {
        if !self.display.is_null() {
            unsafe {
                (self.api.close_display)(self.display);
            }
            self.display = ptr::null_mut();
        }
    }
}

impl XTestInjector {
    fn open() -> anyhow::Result<Self> {
        let api = XTestApi::load().context("libXtst.so.6 unavailable")?;
        unsafe {
            let display = (api.open_display)(ptr::null());
            if display.is_null() {
                anyhow::bail!("XOpenDisplay failed");
            }
            let screen = (api.default_screen)(display);
            tracing::info!("Linux X11 XTest input injector ready");
            Ok(Self {
                api,
                display,
                screen,
            })
        }
    }

    fn resolve_xy(
        &self,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        norm_x: u16,
        norm_y: u16,
    ) -> (c_int, c_int) {
        let (l, t, w, h) = match monitor_rect.filter(|&(l, t, r, b)| r > l && b > t) {
            Some((l, t, r, b)) => (l, t, r - l, b - t),
            None => unsafe {
                (
                    0,
                    0,
                    (self.api.display_width)(self.display, self.screen).max(1),
                    (self.api.display_height)(self.display, self.screen).max(1),
                )
            },
        };
        let x = l + ((f64::from(norm_x) / 65535.0) * f64::from(w - 1)).round() as i32;
        let y = t + ((f64::from(norm_y) / 65535.0) * f64::from(h - 1)).round() as i32;
        (x as c_int, y as c_int)
    }

    fn inject(
        &self,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        event: &InputEvent,
    ) -> anyhow::Result<()> {
        unsafe {
            match *event {
                InputEvent::MouseMove { norm_x, norm_y } => {
                    let (x, y) = self.resolve_xy(monitor_rect, norm_x, norm_y);
                    (self.api.fake_motion)(self.display, self.screen, x, y, 0);
                }
                InputEvent::MouseMoveRelative { dx, dy } => {
                    (self.api.fake_rel_motion)(self.display, c_int::from(dx), c_int::from(dy), 0);
                }
                InputEvent::MouseButton {
                    button,
                    pressed,
                    norm_x,
                    norm_y,
                } => {
                    let (x, y) = self.resolve_xy(monitor_rect, norm_x, norm_y);
                    (self.api.fake_motion)(self.display, self.screen, x, y, 0);
                    let btn: c_uint = match button {
                        MouseButtonKind::Left => 1,
                        MouseButtonKind::Middle => 2,
                        MouseButtonKind::Right => 3,
                        MouseButtonKind::Back => 8,
                        MouseButtonKind::Forward => 9,
                    };
                    (self.api.fake_button)(self.display, btn, if pressed { 1 } else { 0 }, 0);
                }
                InputEvent::MouseWheel { delta_x, delta_y } => {
                    if delta_y != 0 {
                        let btn: c_uint = if delta_y > 0 { 4 } else { 5 };
                        let steps = (delta_y.abs() / 120).max(1).min(8);
                        for _ in 0..steps {
                            (self.api.fake_button)(self.display, btn, 1, 0);
                            (self.api.fake_button)(self.display, btn, 0, 0);
                        }
                    }
                    if delta_x != 0 {
                        let btn: c_uint = if delta_x > 0 { 7 } else { 6 };
                        let steps = (delta_x.abs() / 120).max(1).min(8);
                        for _ in 0..steps {
                            (self.api.fake_button)(self.display, btn, 1, 0);
                            (self.api.fake_button)(self.display, btn, 0, 0);
                        }
                    }
                }
                InputEvent::KeyScanCode {
                    scan_code,
                    extended,
                    pressed,
                } => {
                    if let Some(evdev) = ps2_set1_to_linux_evdev(scan_code, extended) {
                        let keycode = c_uint::from(evdev) + 8;
                        (self.api.fake_key)(self.display, keycode, if pressed { 1 } else { 0 }, 0);
                    }
                }
            }
            (self.api.flush)(self.display);
        }
        Ok(())
    }
}

// ============================================================================
// Unified LinuxInjector
// ============================================================================

enum LinuxInputBackend {
    Uinput(UinputInjector),
    Portal(PortalRemoteDesktopInjector),
    XTest(XTestInjector),
    Unavailable,
}

pub struct LinuxInjector {
    backend: LinuxInputBackend,
}

impl LinuxInjector {
    pub fn new() -> Self {
        if let Ok(u) = UinputInjector::open() {
            return Self {
                backend: LinuxInputBackend::Uinput(u),
            };
        }
        let is_niri = std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty());
        let is_wayland =
            is_niri || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if is_wayland && !is_niri {
            if let Ok(p) = PortalRemoteDesktopInjector::open() {
                return Self {
                    backend: LinuxInputBackend::Portal(p),
                };
            }
        }
        if let Ok(x) = XTestInjector::open() {
            return Self {
                backend: LinuxInputBackend::XTest(x),
            };
        }
        tracing::warn!(
            "Linux input injection unavailable: grant /dev/uinput access (udev 99-aetherdesk-uinput.rules) or run inside Wayland Portal / X11 session"
        );
        Self {
            backend: LinuxInputBackend::Unavailable,
        }
    }

    pub fn inject(
        &mut self,
        _monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        event: &InputEvent,
    ) -> anyhow::Result<()> {
        match &mut self.backend {
            LinuxInputBackend::Uinput(u) => u.inject(monitor_rect, event),
            LinuxInputBackend::Portal(p) => p.inject(monitor_rect, event),
            LinuxInputBackend::XTest(x) => x.inject(monitor_rect, event),
            LinuxInputBackend::Unavailable => Ok(()),
        }
    }
}
