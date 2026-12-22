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
        let label = if LibEiApi::load().is_some() {
            "Wayland Portal + libei (EIS) 就绪"
        } else {
            "Wayland Portal 就绪（建议安装 libei 或配置 uinput）"
        };
        return (true, label.into());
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
// Tier 2A: Native `libei.so.1` (EIS — Emulated Input Server) via Portal `ConnectToEIS`
// (GNOME Mutter 45+ / Ubuntu 24.04+ / KDE Plasma 6.1–6.8+ zero-D-Bus-roundtrip input)
// ============================================================================

const EI_DEVICE_CAP_POINTER: c_uint = 1;
const EI_DEVICE_CAP_POINTER_ABSOLUTE: c_uint = 2;
const EI_DEVICE_CAP_KEYBOARD: c_uint = 3;
const EI_DEVICE_CAP_BUTTON: c_uint = 5;
const EI_DEVICE_CAP_SCROLL: c_uint = 6;

const EI_EVENT_DISCONNECT: c_int = 2;
const EI_EVENT_SEAT_ADDED: c_int = 3;
const EI_EVENT_DEVICE_ADDED: c_int = 5;
const EI_EVENT_DEVICE_REMOVED: c_int = 6;
const EI_EVENT_DEVICE_PAUSED: c_int = 7;
const EI_EVENT_DEVICE_RESUMED: c_int = 8;

struct LibEiApi {
    _lib: *mut c_void,
    ei_new_sender: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ei_unref: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ei_configure_name: unsafe extern "C" fn(*mut c_void, *const c_char),
    ei_setup_backend_fd: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    ei_get_fd: unsafe extern "C" fn(*mut c_void) -> c_int,
    ei_dispatch: unsafe extern "C" fn(*mut c_void),
    ei_get_event: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ei_event_unref: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ei_event_get_type: unsafe extern "C" fn(*mut c_void) -> c_int,
    ei_event_get_seat: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ei_event_get_device: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ei_now: unsafe extern "C" fn(*mut c_void) -> u64,
    ei_seat_bind_capabilities: unsafe extern "C" fn(*mut c_void, ...),
    ei_device_ref: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ei_device_unref: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ei_device_has_capability: unsafe extern "C" fn(*mut c_void, c_uint) -> bool,
    ei_device_get_region: unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void,
    ei_region_get_x: unsafe extern "C" fn(*mut c_void) -> u32,
    ei_region_get_y: unsafe extern "C" fn(*mut c_void) -> u32,
    ei_region_get_width: unsafe extern "C" fn(*mut c_void) -> u32,
    ei_region_get_height: unsafe extern "C" fn(*mut c_void) -> u32,
    ei_device_start_emulating: unsafe extern "C" fn(*mut c_void, u32),
    ei_device_stop_emulating: unsafe extern "C" fn(*mut c_void),
    ei_device_pointer_motion: unsafe extern "C" fn(*mut c_void, f64, f64),
    ei_device_pointer_motion_absolute: unsafe extern "C" fn(*mut c_void, f64, f64),
    ei_device_button_button: unsafe extern "C" fn(*mut c_void, u32, bool),
    ei_device_scroll_discrete: unsafe extern "C" fn(*mut c_void, i32, i32),
    ei_device_keyboard_key: unsafe extern "C" fn(*mut c_void, u32, bool),
    ei_device_frame: unsafe extern "C" fn(*mut c_void, u64),
}

unsafe impl Send for LibEiApi {}
unsafe impl Sync for LibEiApi {}

impl LibEiApi {
    fn load() -> Option<&'static Self> {
        static API: OnceLock<Option<LibEiApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let lib = libc::dlopen(
                b"libei.so.1\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if lib.is_null() {
                return None;
            }
            macro_rules! sym {
                ($n:literal) => {{
                    let p = libc::dlsym(lib, concat!($n, "\0").as_ptr() as *const c_char);
                    if p.is_null() {
                        return None;
                    }
                    std::mem::transmute(p)
                }};
            }
            Some(LibEiApi {
                _lib: lib,
                ei_new_sender: sym!("ei_new_sender"),
                ei_unref: sym!("ei_unref"),
                ei_configure_name: sym!("ei_configure_name"),
                ei_setup_backend_fd: sym!("ei_setup_backend_fd"),
                ei_get_fd: sym!("ei_get_fd"),
                ei_dispatch: sym!("ei_dispatch"),
                ei_get_event: sym!("ei_get_event"),
                ei_event_unref: sym!("ei_event_unref"),
                ei_event_get_type: sym!("ei_event_get_type"),
                ei_event_get_seat: sym!("ei_event_get_seat"),
                ei_event_get_device: sym!("ei_event_get_device"),
                ei_now: sym!("ei_now"),
                ei_seat_bind_capabilities: sym!("ei_seat_bind_capabilities"),
                ei_device_ref: sym!("ei_device_ref"),
                ei_device_unref: sym!("ei_device_unref"),
                ei_device_has_capability: sym!("ei_device_has_capability"),
                ei_device_get_region: sym!("ei_device_get_region"),
                ei_region_get_x: sym!("ei_region_get_x"),
                ei_region_get_y: sym!("ei_region_get_y"),
                ei_region_get_width: sym!("ei_region_get_width"),
                ei_region_get_height: sym!("ei_region_get_height"),
                ei_device_start_emulating: sym!("ei_device_start_emulating"),
                ei_device_stop_emulating: sym!("ei_device_stop_emulating"),
                ei_device_pointer_motion: sym!("ei_device_pointer_motion"),
                ei_device_pointer_motion_absolute: sym!("ei_device_pointer_motion_absolute"),
                ei_device_button_button: sym!("ei_device_button_button"),
                ei_device_scroll_discrete: sym!("ei_device_scroll_discrete"),
                ei_device_keyboard_key: sym!("ei_device_keyboard_key"),
                ei_device_frame: sym!("ei_device_frame"),
            })
        })
        .as_ref()
    }
}

/// Maps normalized `(0..=65535)` remote pointer coordinates into an EIS logical region rectangle
/// `(x, y, width, height)` with fallback to `monitor_rect`.
fn map_norm_to_eis_region(
    region: Option<(f64, f64, f64, f64)>,
    monitor_rect: Option<(i32, i32, i32, i32)>,
    norm_x: u16,
    norm_y: u16,
) -> (f64, f64) {
    let (rx, ry, rw, rh) = region
        .filter(|&(_, _, w, h)| w > 1.0 && h > 1.0)
        .or_else(|| {
            monitor_rect
                .filter(|&(l, t, r, b)| r > l && b > t)
                .map(|(l, t, r, b)| (f64::from(l), f64::from(t), f64::from(r - l), f64::from(b - t)))
        })
        .unwrap_or((0.0, 0.0, 1920.0, 1080.0));
    let x = rx + (f64::from(norm_x) / 65535.0) * (rw - 1.0);
    let y = ry + (f64::from(norm_y) / 65535.0) * (rh - 1.0);
    (x, y)
}

/// Converts Windows/AetherDesk wheel deltas (positive = scroll up / right, `120` = 1 notch) into
/// `libei` discrete 120-unit wheel increments (negative Y = scroll up in Wayland/EIS).
fn eis_scroll_discrete_from_wheel(delta_x: i16, delta_y: i16) -> (i32, i32) {
    let sy = if delta_y != 0 {
        -i32::from(delta_y).clamp(-1200, 1200)
    } else {
        0
    };
    let sx = if delta_x != 0 {
        i32::from(delta_x).clamp(-1200, 1200)
    } else {
        0
    };
    (sx, sy)
}

struct LibEiSender {
    api: &'static LibEiApi,
    ctx: *mut c_void,
    abs_ptr_dev: *mut c_void,
    abs_region: Option<(f64, f64, f64, f64)>,
    rel_ptr_dev: *mut c_void,
    btn_dev: *mut c_void,
    scroll_dev: *mut c_void,
    kbd_dev: *mut c_void,
    emulating_seq: u32,
    disconnected: bool,
}

unsafe impl Send for LibEiSender {}

impl Drop for LibEiSender {
    fn drop(&mut self) {
        unsafe {
            let devs = [
                self.abs_ptr_dev,
                self.rel_ptr_dev,
                self.btn_dev,
                self.scroll_dev,
                self.kbd_dev,
            ];
            let mut stopped = Vec::with_capacity(devs.len());
            for dev in devs {
                if !dev.is_null() {
                    if !stopped.contains(&dev) {
                        (self.api.ei_device_stop_emulating)(dev);
                        stopped.push(dev);
                    }
                    (self.api.ei_device_unref)(dev);
                }
            }
            if !self.ctx.is_null() {
                (self.api.ei_unref)(self.ctx);
                self.ctx = ptr::null_mut();
            }
        }
    }
}

impl LibEiSender {
    fn connect(fd: OwnedFd) -> anyhow::Result<Self> {
        let api = LibEiApi::load().context("libei.so.1 unavailable")?;
        unsafe {
            let ctx = (api.ei_new_sender)(ptr::null_mut());
            if ctx.is_null() {
                anyhow::bail!("ei_new_sender returned NULL");
            }
            (api.ei_configure_name)(ctx, b"AetherDesk Remote Input\0".as_ptr() as *const c_char);
            // `ei_setup_backend_fd` takes ownership of the fd upon success (rc == 0).
            let raw_fd = std::os::fd::IntoRawFd::into_raw_fd(fd);
            let rc = (api.ei_setup_backend_fd)(ctx, raw_fd);
            if rc != 0 {
                libc::close(raw_fd);
                (api.ei_unref)(ctx);
                anyhow::bail!("ei_setup_backend_fd failed (rc={rc})");
            }
            let mut sender = Self {
                api,
                ctx,
                abs_ptr_dev: ptr::null_mut(),
                abs_region: None,
                rel_ptr_dev: ptr::null_mut(),
                btn_dev: ptr::null_mut(),
                scroll_dev: ptr::null_mut(),
                kbd_dev: ptr::null_mut(),
                emulating_seq: 1,
                disconnected: false,
            };
            // Pump initial handshake + seat + device negotiation (<= 250 ms bounded wait).
            let deadline = Instant::now() + Duration::from_millis(250);
            while Instant::now() < deadline && !sender.disconnected {
                sender.pump_events(25);
                if (!sender.abs_ptr_dev.is_null() || !sender.rel_ptr_dev.is_null())
                    && !sender.kbd_dev.is_null()
                {
                    break;
                }
            }
            if sender.disconnected
                || (sender.abs_ptr_dev.is_null()
                    && sender.rel_ptr_dev.is_null()
                    && sender.kbd_dev.is_null())
            {
                anyhow::bail!("libei EIS handshake completed without usable devices");
            }
            tracing::info!(
                "Linux Wayland libei (EIS) input channel active (abs={}, rel={}, kbd={}, region={:?})",
                !sender.abs_ptr_dev.is_null(),
                !sender.rel_ptr_dev.is_null(),
                !sender.kbd_dev.is_null(),
                sender.abs_region
            );
            Ok(sender)
        }
    }

    unsafe fn attach_device(&mut self, dev: *mut c_void) {
        if dev.is_null() {
            return;
        }
        let mut bound_any = false;
        if (self.api.ei_device_has_capability)(dev, EI_DEVICE_CAP_POINTER_ABSOLUTE)
            && self.abs_ptr_dev.is_null()
        {
            self.abs_ptr_dev = (self.api.ei_device_ref)(dev);
            let reg = (self.api.ei_device_get_region)(dev, 0);
            if !reg.is_null() {
                let rx = (self.api.ei_region_get_x)(reg) as f64;
                let ry = (self.api.ei_region_get_y)(reg) as f64;
                let rw = (self.api.ei_region_get_width)(reg) as f64;
                let rh = (self.api.ei_region_get_height)(reg) as f64;
                if rw > 1.0 && rh > 1.0 {
                    self.abs_region = Some((rx, ry, rw, rh));
                }
            }
            bound_any = true;
        }
        if (self.api.ei_device_has_capability)(dev, EI_DEVICE_CAP_POINTER)
            && self.rel_ptr_dev.is_null()
        {
            self.rel_ptr_dev = (self.api.ei_device_ref)(dev);
            bound_any = true;
        }
        if (self.api.ei_device_has_capability)(dev, EI_DEVICE_CAP_BUTTON) && self.btn_dev.is_null() {
            self.btn_dev = (self.api.ei_device_ref)(dev);
            bound_any = true;
        }
        if (self.api.ei_device_has_capability)(dev, EI_DEVICE_CAP_SCROLL)
            && self.scroll_dev.is_null()
        {
            self.scroll_dev = (self.api.ei_device_ref)(dev);
            bound_any = true;
        }
        if (self.api.ei_device_has_capability)(dev, EI_DEVICE_CAP_KEYBOARD)
            && self.kbd_dev.is_null()
        {
            self.kbd_dev = (self.api.ei_device_ref)(dev);
            bound_any = true;
        }
        if bound_any {
            self.emulating_seq = self.emulating_seq.wrapping_add(1).max(1);
            (self.api.ei_device_start_emulating)(dev, self.emulating_seq);
        }
    }

    unsafe fn detach_device(&mut self, dev: *mut c_void) {
        if dev.is_null() {
            return;
        }
        if self.abs_ptr_dev == dev {
            (self.api.ei_device_unref)(self.abs_ptr_dev);
            self.abs_ptr_dev = ptr::null_mut();
            self.abs_region = None;
        }
        if self.rel_ptr_dev == dev {
            (self.api.ei_device_unref)(self.rel_ptr_dev);
            self.rel_ptr_dev = ptr::null_mut();
        }
        if self.btn_dev == dev {
            (self.api.ei_device_unref)(self.btn_dev);
            self.btn_dev = ptr::null_mut();
        }
        if self.scroll_dev == dev {
            (self.api.ei_device_unref)(self.scroll_dev);
            self.scroll_dev = ptr::null_mut();
        }
        if self.kbd_dev == dev {
            (self.api.ei_device_unref)(self.kbd_dev);
            self.kbd_dev = ptr::null_mut();
        }
    }

    unsafe fn pump_events(&mut self, wait_ms: c_int) {
        let fd = (self.api.ei_get_fd)(self.ctx);
        if fd >= 0 {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = libc::poll(&mut pfd, 1, wait_ms);
            if rc > 0 {
                if (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                    self.disconnected = true;
                    return;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    (self.api.ei_dispatch)(self.ctx);
                }
            }
        }
        loop {
            let ev = (self.api.ei_get_event)(self.ctx);
            if ev.is_null() {
                break;
            }
            let ty = (self.api.ei_event_get_type)(ev);
            match ty {
                EI_EVENT_DISCONNECT => {
                    self.disconnected = true;
                }
                EI_EVENT_SEAT_ADDED => {
                    let seat = (self.api.ei_event_get_seat)(ev);
                    if !seat.is_null() {
                        (self.api.ei_seat_bind_capabilities)(
                            seat,
                            EI_DEVICE_CAP_POINTER,
                            EI_DEVICE_CAP_POINTER_ABSOLUTE,
                            EI_DEVICE_CAP_KEYBOARD,
                            EI_DEVICE_CAP_BUTTON,
                            EI_DEVICE_CAP_SCROLL,
                            0 as c_uint,
                        );
                    }
                }
                EI_EVENT_DEVICE_ADDED | EI_EVENT_DEVICE_RESUMED => {
                    let dev = (self.api.ei_event_get_device)(ev);
                    self.attach_device(dev);
                }
                EI_EVENT_DEVICE_REMOVED => {
                    let dev = (self.api.ei_event_get_device)(ev);
                    self.detach_device(dev);
                }
                EI_EVENT_DEVICE_PAUSED => {}
                _ => {}
            }
            (self.api.ei_event_unref)(ev);
        }
    }

    fn inject(
        &mut self,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        event: &InputEvent,
    ) -> bool {
        unsafe {
            self.pump_events(0);
            if self.disconnected {
                return false;
            }
            let now = (self.api.ei_now)(self.ctx);
            match *event {
                InputEvent::MouseMove { norm_x, norm_y } => {
                    if self.abs_ptr_dev.is_null() {
                        return false;
                    }
                    let (x, y) =
                        map_norm_to_eis_region(self.abs_region, monitor_rect, norm_x, norm_y);
                    (self.api.ei_device_pointer_motion_absolute)(self.abs_ptr_dev, x, y);
                    (self.api.ei_device_frame)(self.abs_ptr_dev, now);
                    true
                }
                InputEvent::MouseMoveRelative { dx, dy } => {
                    if self.rel_ptr_dev.is_null() {
                        return false;
                    }
                    (self.api.ei_device_pointer_motion)(
                        self.rel_ptr_dev,
                        f64::from(dx),
                        f64::from(dy),
                    );
                    (self.api.ei_device_frame)(self.rel_ptr_dev, now);
                    true
                }
                InputEvent::MouseButton {
                    button,
                    pressed,
                    norm_x,
                    norm_y,
                } => {
                    let bdev = if !self.btn_dev.is_null() {
                        self.btn_dev
                    } else {
                        self.abs_ptr_dev
                    };
                    if bdev.is_null() {
                        return false;
                    }
                    if !self.abs_ptr_dev.is_null() {
                        let (x, y) =
                            map_norm_to_eis_region(self.abs_region, monitor_rect, norm_x, norm_y);
                        (self.api.ei_device_pointer_motion_absolute)(self.abs_ptr_dev, x, y);
                        if self.abs_ptr_dev != bdev {
                            (self.api.ei_device_frame)(self.abs_ptr_dev, now);
                        }
                    }
                    let code: u32 = match button {
                        MouseButtonKind::Left => u32::from(BTN_LEFT),
                        MouseButtonKind::Right => u32::from(BTN_RIGHT),
                        MouseButtonKind::Middle => u32::from(BTN_MIDDLE),
                        MouseButtonKind::Back => u32::from(BTN_SIDE),
                        MouseButtonKind::Forward => u32::from(BTN_EXTRA),
                    };
                    (self.api.ei_device_button_button)(bdev, code, pressed);
                    (self.api.ei_device_frame)(bdev, now);
                    true
                }
                InputEvent::MouseWheel { delta_x, delta_y } => {
                    let sdev = if !self.scroll_dev.is_null() {
                        self.scroll_dev
                    } else {
                        self.abs_ptr_dev
                    };
                    if sdev.is_null() {
                        return false;
                    }
                    let (sx, sy) = eis_scroll_discrete_from_wheel(delta_x, delta_y);
                    if sx != 0 || sy != 0 {
                        (self.api.ei_device_scroll_discrete)(sdev, sx, sy);
                        (self.api.ei_device_frame)(sdev, now);
                    }
                    true
                }
                InputEvent::KeyScanCode {
                    scan_code,
                    extended,
                    pressed,
                } => {
                    if self.kbd_dev.is_null() {
                        return false;
                    }
                    if let Some(evdev) = ps2_set1_to_linux_evdev(scan_code, extended) {
                        (self.api.ei_device_keyboard_key)(self.kbd_dev, u32::from(evdev), pressed);
                        (self.api.ei_device_frame)(self.kbd_dev, now);
                    }
                    true
                }
            }
        }
    }
}

// ============================================================================
// Tier 2B: `org.freedesktop.portal.RemoteDesktop` D-Bus (+ automatic `libei` EIS upgrade)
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
    eis: Option<LibEiSender>,
    last_xy: (f64, f64),
}

impl PortalRemoteDesktopInjector {
    fn open() -> anyhow::Result<Self> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (conn, session_path, eis_fd) = rt.block_on(Self::init_portal())?;
        let eis = eis_fd.and_then(|fd| match LibEiSender::connect(fd) {
            Ok(s) => Some(s),
            Err(err) => {
                tracing::info!(
                    "RemoteDesktop ConnectToEIS returned fd but libei client unavailable ({err:#}); using D-Bus fallback"
                );
                None
            }
        });
        tracing::info!(
            "Linux xdg-desktop-portal RemoteDesktop input injector ready (libei_eis={})",
            eis.is_some()
        );
        Ok(Self {
            rt,
            conn,
            session_path,
            eis,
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

    async fn init_portal() -> anyhow::Result<(
        zbus::Connection,
        zbus::zvariant::OwnedObjectPath,
        Option<OwnedFd>,
    )> {
        use zbus::zvariant::{OwnedFd as ZOwnedFd, OwnedObjectPath, Value};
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

        // Upgrade to low-latency `libei` (EIS) socket via RemoteDesktop Portal v2 `ConnectToEIS`
        // when supported by GNOME Mutter 45+ / KDE Plasma 6.1–6.8+; seamlessly falls back to D-Bus.
        let eis_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let eis_fd: Option<OwnedFd> = match proxy
            .call::<_, _, ZOwnedFd>("ConnectToEIS", &(&session_path, eis_opts))
            .await
        {
            Ok(zfd) => Some(zfd.into()),
            Err(err) => {
                tracing::debug!("RemoteDesktop ConnectToEIS unavailable ({err:#}); using D-Bus Notify*");
                None
            }
        };
        Ok((conn, session_path, eis_fd))
    }

    fn inject(
        &mut self,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        event: &InputEvent,
    ) -> anyhow::Result<()> {
        if let Some(ref mut eis) = self.eis {
            if eis.inject(monitor_rect, event) {
                return Ok(());
            }
            if eis.disconnected {
                tracing::warn!("libei EIS socket disconnected; falling back to RemoteDesktop D-Bus");
                self.eis = None;
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eis_region_and_wheel_mapping_are_exact() {
        let (x0, y0) = map_norm_to_eis_region(Some((1920.0, 0.0, 2560.0, 1440.0)), None, 0, 0);
        assert!((x0 - 1920.0).abs() < 1e-6 && y0.abs() < 1e-6);

        let (x1, y1) =
            map_norm_to_eis_region(Some((1920.0, 0.0, 2560.0, 1440.0)), None, 65535, 65535);
        assert!((x1 - (1920.0 + 2559.0)).abs() < 1e-6);
        assert!((y1 - 1439.0).abs() < 1e-6);

        // Positive delta_y (scroll up) maps to negative EIS discrete scroll; horizontal preserves sign.
        assert_eq!(eis_scroll_discrete_from_wheel(0, 120), (0, -120));
        assert_eq!(eis_scroll_discrete_from_wheel(120, -240), (120, 240));
    }
}
