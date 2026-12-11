//! Native macOS input injection (`CoreGraphics` `CGEventPost`) and TCC privacy permission helpers
//! (`CGPreflightScreenCaptureAccess` / `AXIsProcessTrustedWithOptions`), supporting both Intel
//! (`x86_64`) and Apple Silicon (`aarch64`) Macs with Retina point-space mapping, drag events,
//! multi-click state tracking, and non-variadic `CGEventCreateScrollWheelEvent2`.

#![allow(non_camel_case_types, dead_code)]

use crate::ClipboardBridge;
use aether_proto::{InputEvent, MouseButtonKind};
use std::ffi::c_void;
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::time::{Duration, Instant};

type CGDirectDisplayID = u32;
type CGError = i32;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CGEventRef = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

const K_CG_HID_EVENT_TAP: u32 = 0;
const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
const K_CG_EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;
const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;
const K_CG_EVENT_OTHER_MOUSE_DRAGGED: u32 = 27;

const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
const K_CG_MOUSE_BUTTON_CENTER: u32 = 2;
const K_CG_MOUSE_EVENT_CLICK_STATE: u32 = 1;
const K_CG_SCROLL_EVENT_UNIT_PIXEL: u32 = 0;

const K_CG_EVENT_FLAG_MASK_SHIFT: u64 = 0x0002_0000;
const K_CG_EVENT_FLAG_MASK_CONTROL: u64 = 0x0004_0000;
const K_CG_EVENT_FLAG_MASK_ALTERNATE: u64 = 0x0008_0000;
const K_CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFBooleanTrue: CFTypeRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    fn CFDictionaryCreateMutable(
        allocator: CFAllocatorRef,
        capacity: isize,
        key_cb: *const c_void,
        val_cb: *const c_void,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(dict: CFMutableDictionaryRef, key: CFTypeRef, val: CFTypeRef);
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGRequestScreenCaptureAccess() -> bool;
    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> CGError;
    fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
    fn CGWarpMouseCursorPosition(new_cursor_position: CGPoint) -> CGError;
    fn CGEventCreate(source: *const c_void) -> CGEventRef;
    fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    fn CGEventCreateMouseEvent(
        source: *const c_void,
        mouse_type: u32,
        mouse_cursor_position: CGPoint,
        mouse_button: u32,
    ) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(
        source: *const c_void,
        virtual_key: u16,
        key_down: bool,
    ) -> CGEventRef;
    fn CGEventCreateScrollWheelEvent2(
        source: *const c_void,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
        wheel2: i32,
        wheel3: i32,
    ) -> CGEventRef;
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
    fn CGEventPost(tap: u32, event: CGEventRef);
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    static kAXTrustedCheckOptionPrompt: CFStringRef;
    fn AXIsProcessTrusted() -> bool;
    fn AXIsProcessTrustedWithOptions(options: CFDictionaryRef) -> bool;
}

pub fn is_macos_screen_recording_trusted(prompt: bool) -> bool {
    unsafe {
        if CGPreflightScreenCaptureAccess() {
            return true;
        }
        if prompt {
            return CGRequestScreenCaptureAccess();
        }
        false
    }
}

pub fn is_macos_accessibility_trusted(prompt: bool) -> bool {
    unsafe {
        if !prompt {
            return AXIsProcessTrusted();
        }
        let dict = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            0,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        );
        if dict.is_null() {
            return AXIsProcessTrusted();
        }
        CFDictionarySetValue(dict, kAXTrustedCheckOptionPrompt, kCFBooleanTrue);
        let trusted = AXIsProcessTrustedWithOptions(dict as CFDictionaryRef);
        CFRelease(dict as CFTypeRef);
        trusted
    }
}

pub fn warp_cursor_center_macos(rect: (i32, i32, i32, i32)) {
    let (l, t, r, b) = rect;
    if r > l && b > t {
        let pt = CGPoint {
            x: f64::from(l) + f64::from(r - l) * 0.5,
            y: f64::from(t) + f64::from(b - t) * 0.5,
        };
        unsafe {
            let _ = CGWarpMouseCursorPosition(pt);
        }
    }
}

pub fn lock_workstation_macos() -> bool {
    Command::new("/usr/bin/pmset")
        .arg("displaysleepnow")
        .status()
        .is_ok_and(|s| s.success())
}

pub fn deliver_dropped_files_macos(
    staged_paths: &[PathBuf],
    remote_norm_pos: Option<(u16, u16)>,
    monitor_index: u32,
    monitor_rect: Option<(i32, i32, i32, i32)>,
    clipboard: Option<&ClipboardBridge>,
) -> String {
    if let Some(cb) = clipboard {
        cb.apply_remote_files(staged_paths.to_vec());
    }
    let mut tmp = MacInjector::new();
    if let Some((nx, ny)) = remote_norm_pos {
        let _ = tmp.inject(
            monitor_index,
            monitor_rect,
            &InputEvent::MouseMove {
                norm_x: nx,
                norm_y: ny,
            },
            &[],
        );
        let _ = tmp.inject(
            monitor_index,
            monitor_rect,
            &InputEvent::MouseButton {
                button: MouseButtonKind::Left,
                pressed: true,
                norm_x: nx,
                norm_y: ny,
            },
            &[],
        );
        let _ = tmp.inject(
            monitor_index,
            monitor_rect,
            &InputEvent::MouseButton {
                button: MouseButtonKind::Left,
                pressed: false,
                norm_x: nx,
                norm_y: ny,
            },
            &[],
        );
        std::thread::sleep(Duration::from_millis(45));
    }
    // Synthesize Cmd+V (kVK_ANSI_V = 0x09)
    unsafe {
        let down = CGEventCreateKeyboardEvent(ptr::null(), 0x09, true);
        if !down.is_null() {
            CGEventSetFlags(down, K_CG_EVENT_FLAG_MASK_COMMAND);
            CGEventPost(K_CG_HID_EVENT_TAP, down);
            CFRelease(down as CFTypeRef);
        }
        let up = CGEventCreateKeyboardEvent(ptr::null(), 0x09, false);
        if !up.is_null() {
            CGEventSetFlags(up, K_CG_EVENT_FLAG_MASK_COMMAND);
            CGEventPost(K_CG_HID_EVENT_TAP, up);
            CFRelease(up as CFTypeRef);
        }
    }
    "macOS 目标窗口".to_string()
}

pub struct MacInjector {
    mod_flags: u64,
    last_click_at: Option<Instant>,
    last_click_pos: CGPoint,
    last_click_btn: Option<MouseButtonKind>,
    click_count: i64,
}

impl MacInjector {
    pub fn new() -> Self {
        Self {
            mod_flags: 0,
            last_click_at: None,
            last_click_pos: CGPoint::default(),
            last_click_btn: None,
            click_count: 1,
        }
    }

    fn resolve_point(
        monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        norm_x: u16,
        norm_y: u16,
    ) -> CGPoint {
        let bounds = if let Some((l, t, r, b)) = monitor_rect.filter(|&(l, t, r, b)| r > l && b > t)
        {
            CGRect {
                origin: CGPoint {
                    x: f64::from(l),
                    y: f64::from(t),
                },
                size: CGSize {
                    width: f64::from(r - l),
                    height: f64::from(b - t),
                },
            }
        } else {
            unsafe {
                let mut ids = [0u32; 16];
                let mut count = 0u32;
                let rc = CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count);
                let id = if rc == 0 && count > 0 {
                    ids[(monitor_index as usize).min(count as usize - 1)]
                } else {
                    CGMainDisplayID()
                };
                CGDisplayBounds(id)
            }
        };
        let fx = f64::from(norm_x) / 65535.0;
        let fy = f64::from(norm_y) / 65535.0;
        CGPoint {
            x: bounds.origin.x + fx * (bounds.size.width - 1.0).max(1.0),
            y: bounds.origin.y + fy * (bounds.size.height - 1.0).max(1.0),
        }
    }

    pub fn inject(
        &mut self,
        monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        event: &InputEvent,
        held_buttons: &[MouseButtonKind],
    ) -> anyhow::Result<()> {
        match *event {
            InputEvent::MouseMove { norm_x, norm_y } => {
                let pt = Self::resolve_point(monitor_index, monitor_rect, norm_x, norm_y);
                let (ev_type, btn) = if held_buttons.contains(&MouseButtonKind::Left) {
                    (K_CG_EVENT_LEFT_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_LEFT)
                } else if held_buttons.contains(&MouseButtonKind::Right) {
                    (K_CG_EVENT_RIGHT_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_RIGHT)
                } else if held_buttons.contains(&MouseButtonKind::Middle) {
                    (K_CG_EVENT_OTHER_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_CENTER)
                } else {
                    (K_CG_EVENT_MOUSE_MOVED, K_CG_MOUSE_BUTTON_LEFT)
                };
                unsafe {
                    let ev = CGEventCreateMouseEvent(ptr::null(), ev_type, pt, btn);
                    if !ev.is_null() {
                        if self.mod_flags != 0 {
                            CGEventSetFlags(ev, self.mod_flags);
                        }
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev as CFTypeRef);
                    }
                }
            }
            InputEvent::MouseMoveRelative { dx, dy } => unsafe {
                let cur_ev = CGEventCreate(ptr::null());
                if !cur_ev.is_null() {
                    let cur = CGEventGetLocation(cur_ev);
                    CFRelease(cur_ev as CFTypeRef);
                    let next = CGPoint {
                        x: cur.x + f64::from(dx),
                        y: cur.y + f64::from(dy),
                    };
                    let ev_type = if held_buttons.contains(&MouseButtonKind::Left) {
                        K_CG_EVENT_LEFT_MOUSE_DRAGGED
                    } else {
                        K_CG_EVENT_MOUSE_MOVED
                    };
                    let ev = CGEventCreateMouseEvent(
                        ptr::null(),
                        ev_type,
                        next,
                        K_CG_MOUSE_BUTTON_LEFT,
                    );
                    if !ev.is_null() {
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev as CFTypeRef);
                    }
                }
            },
            InputEvent::MouseButton {
                button,
                pressed,
                norm_x,
                norm_y,
            } => {
                let pt = Self::resolve_point(monitor_index, monitor_rect, norm_x, norm_y);
                let (ev_type, cg_btn) = match (button, pressed) {
                    (MouseButtonKind::Left, true) => {
                        (K_CG_EVENT_LEFT_MOUSE_DOWN, K_CG_MOUSE_BUTTON_LEFT)
                    }
                    (MouseButtonKind::Left, false) => {
                        (K_CG_EVENT_LEFT_MOUSE_UP, K_CG_MOUSE_BUTTON_LEFT)
                    }
                    (MouseButtonKind::Right, true) => {
                        (K_CG_EVENT_RIGHT_MOUSE_DOWN, K_CG_MOUSE_BUTTON_RIGHT)
                    }
                    (MouseButtonKind::Right, false) => {
                        (K_CG_EVENT_RIGHT_MOUSE_UP, K_CG_MOUSE_BUTTON_RIGHT)
                    }
                    (MouseButtonKind::Middle, true) => {
                        (K_CG_EVENT_OTHER_MOUSE_DOWN, K_CG_MOUSE_BUTTON_CENTER)
                    }
                    (MouseButtonKind::Middle, false) => {
                        (K_CG_EVENT_OTHER_MOUSE_UP, K_CG_MOUSE_BUTTON_CENTER)
                    }
                    (MouseButtonKind::Back, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 3),
                    (MouseButtonKind::Back, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 3),
                    (MouseButtonKind::Forward, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 4),
                    (MouseButtonKind::Forward, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 4),
                };
                if pressed {
                    let now = Instant::now();
                    let same_spot = (pt.x - self.last_click_pos.x).abs() <= 4.0
                        && (pt.y - self.last_click_pos.y).abs() <= 4.0;
                    if self.last_click_btn == Some(button)
                        && same_spot
                        && self
                            .last_click_at
                            .is_some_and(|t| now.duration_since(t) <= Duration::from_millis(450))
                    {
                        self.click_count = (self.click_count + 1).min(3);
                    } else {
                        self.click_count = 1;
                    }
                    self.last_click_at = Some(now);
                    self.last_click_pos = pt;
                    self.last_click_btn = Some(button);
                }
                unsafe {
                    let ev = CGEventCreateMouseEvent(ptr::null(), ev_type, pt, cg_btn);
                    if !ev.is_null() {
                        CGEventSetIntegerValueField(
                            ev,
                            K_CG_MOUSE_EVENT_CLICK_STATE,
                            self.click_count,
                        );
                        if self.mod_flags != 0 {
                            CGEventSetFlags(ev, self.mod_flags);
                        }
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev as CFTypeRef);
                    }
                }
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                // Wire protocol sends Win32 WHEEL_DELTA units (120 per notch). Convert cleanly to pixel steps.
                let dy = (i32::from(delta_y) * 36) / 120;
                let dx = -(i32::from(delta_x) * 36) / 120;
                let dy = if delta_y != 0 && dy == 0 {
                    i32::from(delta_y.signum()) * 12
                } else {
                    dy
                };
                let dx = if delta_x != 0 && dx == 0 {
                    -i32::from(delta_x.signum()) * 12
                } else {
                    dx
                };
                unsafe {
                    let ev = CGEventCreateScrollWheelEvent2(
                        ptr::null(),
                        K_CG_SCROLL_EVENT_UNIT_PIXEL,
                        2,
                        dy,
                        dx,
                        0,
                    );
                    if !ev.is_null() {
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev as CFTypeRef);
                    }
                }
            }
            InputEvent::KeyScanCode {
                scan_code,
                extended,
                pressed,
            } => {
                if let Some(vk) = ps2_set1_to_macos_vk(scan_code, extended) {
                    let flag_bit = match vk {
                        0x38 | 0x3C => K_CG_EVENT_FLAG_MASK_SHIFT,
                        0x3B | 0x3E => K_CG_EVENT_FLAG_MASK_CONTROL,
                        0x3A | 0x3D => K_CG_EVENT_FLAG_MASK_ALTERNATE,
                        0x37 | 0x36 => K_CG_EVENT_FLAG_MASK_COMMAND,
                        _ => 0,
                    };
                    if flag_bit != 0 {
                        if pressed {
                            self.mod_flags |= flag_bit;
                        } else {
                            self.mod_flags &= !flag_bit;
                        }
                    }
                    unsafe {
                        let ev = CGEventCreateKeyboardEvent(ptr::null(), vk, pressed);
                        if !ev.is_null() {
                            CGEventSetFlags(ev, self.mod_flags);
                            CGEventPost(K_CG_HID_EVENT_TAP, ev);
                            CFRelease(ev as CFTypeRef);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Translates IBM PC PS/2 Set-1 `(scan_code, extended)` into macOS Carbon `kVK_*` virtual keycodes.
pub fn ps2_set1_to_macos_vk(scan_code: u16, extended: bool) -> Option<u16> {
    let sc = scan_code & 0xFF;
    let vk = if extended {
        match sc {
            0x1C => 0x4C, // NumpadEnter -> kVK_ANSI_KeypadEnter
            0x1D => 0x3E, // RightControl -> kVK_RightControl
            0x35 => 0x4B, // NumpadDivide -> kVK_ANSI_KeypadDivide
            0x38 => 0x3D, // RightAlt -> kVK_RightOption
            0x47 => 0x73, // Home -> kVK_Home
            0x48 => 0x7E, // Up -> kVK_UpArrow
            0x49 => 0x74, // PageUp -> kVK_PageUp
            0x4B => 0x7B, // Left -> kVK_LeftArrow
            0x4D => 0x7C, // Right -> kVK_RightArrow
            0x4F => 0x77, // End -> kVK_End
            0x50 => 0x7D, // Down -> kVK_DownArrow
            0x51 => 0x79, // PageDown -> kVK_PageDown
            0x52 => 0x72, // Insert -> kVK_Help
            0x53 => 0x75, // Delete -> kVK_ForwardDelete
            0x5B => 0x37, // SuperLeft -> kVK_Command
            0x5C => 0x36, // SuperRight -> kVK_RightCommand
            0x45 => 0x47, // NumLock -> kVK_ANSI_KeypadClear
            _ => return None,
        }
    } else {
        match sc {
            0x01 => 0x35, // Escape
            0x02 => 0x12, // 1
            0x03 => 0x13, // 2
            0x04 => 0x14, // 3
            0x05 => 0x15, // 4
            0x06 => 0x17, // 5
            0x07 => 0x16, // 6
            0x08 => 0x1A, // 7
            0x09 => 0x1C, // 8
            0x0A => 0x19, // 9
            0x0B => 0x1D, // 0
            0x0C => 0x1B, // Minus
            0x0D => 0x18, // Equal
            0x0E => 0x33, // Backspace (kVK_Delete)
            0x0F => 0x30, // Tab
            0x10 => 0x0C, // Q
            0x11 => 0x0D, // W
            0x12 => 0x0E, // E
            0x13 => 0x0F, // R
            0x14 => 0x11, // T
            0x15 => 0x10, // Y
            0x16 => 0x20, // U
            0x17 => 0x22, // I
            0x18 => 0x1F, // O
            0x19 => 0x23, // P
            0x1A => 0x21, // BracketLeft
            0x1B => 0x1E, // BracketRight
            0x1C => 0x24, // Enter (kVK_Return)
            0x1D => 0x3B, // LeftControl
            0x1E => 0x00, // A
            0x1F => 0x01, // S
            0x20 => 0x02, // D
            0x21 => 0x03, // F
            0x22 => 0x05, // G
            0x23 => 0x04, // H
            0x24 => 0x26, // J
            0x25 => 0x28, // K
            0x26 => 0x25, // L
            0x27 => 0x29, // Semicolon
            0x28 => 0x27, // Quote
            0x29 => 0x32, // Backquote (Grave)
            0x2A => 0x38, // LeftShift
            0x2B => 0x2A, // Backslash
            0x2C => 0x06, // Z
            0x2D => 0x07, // X
            0x2E => 0x08, // C
            0x2F => 0x09, // V
            0x30 => 0x0B, // B
            0x31 => 0x2D, // N
            0x32 => 0x2E, // M
            0x33 => 0x2B, // Comma
            0x34 => 0x2F, // Period
            0x35 => 0x2C, // Slash
            0x36 => 0x3C, // RightShift
            0x37 => 0x43, // NumpadMultiply
            0x38 => 0x3A, // LeftAlt (Option)
            0x39 => 0x31, // Space
            0x3A => 0x39, // CapsLock
            0x3B => 0x7A, // F1
            0x3C => 0x78, // F2
            0x3D => 0x63, // F3
            0x3E => 0x76, // F4
            0x3F => 0x60, // F5
            0x40 => 0x61, // F6
            0x41 => 0x62, // F7
            0x42 => 0x64, // F8
            0x43 => 0x65, // F9
            0x44 => 0x6D, // F10
            0x47 => 0x59, // Numpad7
            0x48 => 0x5B, // Numpad8
            0x49 => 0x5C, // Numpad9
            0x4A => 0x4E, // NumpadSubtract
            0x4B => 0x56, // Numpad4
            0x4C => 0x57, // Numpad5
            0x4D => 0x58, // Numpad6
            0x4E => 0x45, // NumpadAdd
            0x4F => 0x53, // Numpad1
            0x50 => 0x54, // Numpad2
            0x51 => 0x55, // Numpad3
            0x52 => 0x52, // Numpad0
            0x53 => 0x41, // NumpadDecimal
            0x56 => 0x0A, // IntlBackslash
            0x57 => 0x67, // F11
            0x58 => 0x6F, // F12
            _ => return None,
        }
    };
    Some(vk)
}
