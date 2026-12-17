//! Host-side Privacy Screen (capture-excluded physical black curtain) and Local Physical Input
//! Lock (`WH_KEYBOARD_LL` / `WH_MOUSE_LL` blocking physical hardware input while allowing remote
//! injected `SendInput` events).
//!
//! Safety guarantees:
//! - Windows privacy curtain MUST succeed `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`
//!   (Windows 10 2004+ / Windows 11); if the OS rejects that call, the window is immediately
//!   destroyed so remote capture is NEVER blinded.
//! - The curtain window carries `WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW` so
//!   injected remote mouse clicks pass straight through onto real windows underneath.
//! - Local input hooks strictly allow all injected remote events (`LLKHF_INJECTED` /
//!   `LLMHF_INJECTED`), never interfere with kernel `Ctrl+Alt+Del`, and provide a physical
//!   emergency unlock chord (`Ctrl+Alt+Shift+End`).
//! - Dropping [`PrivacyShieldGuard`] guarantees immediate window destruction and hook removal.

use std::sync::atomic::{AtomicBool, Ordering};

/// Current live state reported by the host privacy/input-lock controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyStatus {
    pub privacy_screen: bool,
    pub local_input_blocked: bool,
    pub supported: bool,
    pub reason: String,
}

impl Default for PrivacyStatus {
    fn default() -> Self {
        Self {
            privacy_screen: false,
            local_input_blocked: false,
            supported: cfg!(target_os = "windows"),
            reason: String::new(),
        }
    }
}

/// Decision for a low-level keyboard hook callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyboardHookDecision {
    /// Event was injected remotely (`LLKHF_INJECTED`) or belongs to an allowed system sequence.
    Allow,
    /// Physical user pressed the emergency local unlock chord (`Ctrl+Alt+Shift+End`).
    EmergencyUnlock,
    /// Physical local keyboard event must be swallowed while input lock is active.
    BlockPhysical,
}

/// Win32 `LLKHF_INJECTED` flag on `KBDLLHOOKSTRUCT.flags`.
pub const LLKHF_INJECTED_FLAG: u32 = 0x0000_0010;
/// Win32 `LLKHF_LOWER_IL_INJECTED` flag on `KBDLLHOOKSTRUCT.flags`.
pub const LLKHF_LOWER_IL_INJECTED_FLAG: u32 = 0x0000_0002;
/// Win32 `LLMHF_INJECTED` flag on `MSLLHOOKSTRUCT.flags`.
pub const LLMHF_INJECTED_FLAG: u32 = 0x0000_0001;
/// Win32 `LLMHF_LOWER_IL_INJECTED` flag on `MSLLHOOKSTRUCT.flags`.
pub const LLMHF_LOWER_IL_INJECTED_FLAG: u32 = 0x0000_0002;
/// Win32 `LLKHF_UP` flag on `KBDLLHOOKSTRUCT.flags` (key release transition).
pub const LLKHF_UP_FLAG: u32 = 0x0000_0080;
/// Win32 `WM_KEYDOWN` / `WM_KEYUP` / `WM_SYSKEYDOWN` / `WM_SYSKEYUP`.
pub const WM_KEYDOWN_MSG: usize = 0x0100;
pub const WM_KEYUP_MSG: usize = 0x0101;
pub const WM_SYSKEYDOWN_MSG: usize = 0x0104;
pub const WM_SYSKEYUP_MSG: usize = 0x0105;
/// Win32 virtual-key codes for physical modifier tracking inside `WH_KEYBOARD_LL`.
pub const VK_SHIFT_CODE: u32 = 0x10;
pub const VK_CONTROL_CODE: u32 = 0x11;
pub const VK_MENU_CODE: u32 = 0x12;
pub const VK_LSHIFT_CODE: u32 = 0xA0;
pub const VK_RSHIFT_CODE: u32 = 0xA1;
pub const VK_LCONTROL_CODE: u32 = 0xA2;
pub const VK_RCONTROL_CODE: u32 = 0xA3;
pub const VK_LMENU_CODE: u32 = 0xA4;
pub const VK_RMENU_CODE: u32 = 0xA5;
/// Win32 `VK_END` virtual-key code (emergency local unlock chord: `Ctrl+Alt+Shift+End`).
pub const VK_END_CODE: u32 = 0x23;
/// Win32 `VK_DELETE` virtual-key code (`Ctrl+Alt+Del` is always passed through).
pub const VK_DELETE_CODE: u32 = 0x2E;

const MOD_BIT_LCTRL: u8 = 1 << 0;
const MOD_BIT_RCTRL: u8 = 1 << 1;
const MOD_BIT_LALT: u8 = 1 << 2;
const MOD_BIT_RALT: u8 = 1 << 3;
const MOD_BIT_LSHIFT: u8 = 1 << 4;
const MOD_BIT_RSHIFT: u8 = 1 << 5;

/// Updates a lock-free bitmask tracking physical `Ctrl` / `Alt` / `Shift` key state directly from
/// raw `WH_KEYBOARD_LL` events — never relying on `GetAsyncKeyState`, which stays `0` whenever
/// the low-level hook itself swallows physical modifier keys!
pub fn update_physical_modifier_mask(mask: u8, w_param: usize, vk_code: u32, flags: u32) -> u8 {
    if (flags & (LLKHF_INJECTED_FLAG | LLKHF_LOWER_IL_INJECTED_FLAG)) != 0 {
        return mask;
    }
    let is_up = (flags & LLKHF_UP_FLAG) != 0
        || w_param == WM_KEYUP_MSG
        || w_param == WM_SYSKEYUP_MSG;
    let is_down = !is_up && (w_param == WM_KEYDOWN_MSG || w_param == WM_SYSKEYDOWN_MSG);
    if !is_up && !is_down {
        return mask;
    }
    let bits = match vk_code {
        VK_LCONTROL_CODE => MOD_BIT_LCTRL,
        VK_RCONTROL_CODE => MOD_BIT_RCTRL,
        VK_CONTROL_CODE => MOD_BIT_LCTRL | MOD_BIT_RCTRL,
        VK_LMENU_CODE => MOD_BIT_LALT,
        VK_RMENU_CODE => MOD_BIT_RALT,
        VK_MENU_CODE => MOD_BIT_LALT | MOD_BIT_RALT,
        VK_LSHIFT_CODE => MOD_BIT_LSHIFT,
        VK_RSHIFT_CODE => MOD_BIT_RSHIFT,
        VK_SHIFT_CODE => MOD_BIT_LSHIFT | MOD_BIT_RSHIFT,
        _ => return mask,
    };
    if is_down {
        mask | bits
    } else {
        mask & !bits
    }
}

/// Evaluates a `WH_KEYBOARD_LL` event against tracked physical modifier state, returning
/// `(next_mask, decision)`.
pub fn evaluate_keyboard_ll_event(
    prev_mask: u8,
    w_param: usize,
    vk_code: u32,
    flags: u32,
) -> (u8, KeyboardHookDecision) {
    let next_mask = update_physical_modifier_mask(prev_mask, w_param, vk_code, flags);
    if (flags & (LLKHF_INJECTED_FLAG | LLKHF_LOWER_IL_INJECTED_FLAG)) != 0 {
        return (next_mask, KeyboardHookDecision::Allow);
    }
    let is_up = (flags & LLKHF_UP_FLAG) != 0
        || w_param == WM_KEYUP_MSG
        || w_param == WM_SYSKEYUP_MSG;
    if is_up {
        // Still allow Ctrl+Alt+Del release transitions if ever delivered.
        let ctrl = (next_mask & (MOD_BIT_LCTRL | MOD_BIT_RCTRL)) != 0;
        let alt = (next_mask & (MOD_BIT_LALT | MOD_BIT_RALT)) != 0;
        if vk_code == VK_DELETE_CODE && ctrl && alt {
            return (next_mask, KeyboardHookDecision::Allow);
        }
        return (next_mask, KeyboardHookDecision::BlockPhysical);
    }
    let ctrl = (next_mask & (MOD_BIT_LCTRL | MOD_BIT_RCTRL)) != 0;
    let alt = (next_mask & (MOD_BIT_LALT | MOD_BIT_RALT)) != 0;
    let shift = (next_mask & (MOD_BIT_LSHIFT | MOD_BIT_RSHIFT)) != 0;
    (next_mask, decide_keyboard_ll(vk_code, flags, ctrl, alt, shift))
}

/// Pure decision logic for `WH_KEYBOARD_LL`:
/// - Always allows remotely injected keys (`LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED`).
/// - Always allows `Ctrl+Alt+Del` so Windows SAS can never be hindered.
/// - Triggers [`KeyboardHookDecision::EmergencyUnlock`] on physical `Ctrl+Alt+Shift+End`.
/// - Blocks all other physical keyboard input.
pub fn decide_keyboard_ll(
    vk_code: u32,
    flags: u32,
    ctrl_down: bool,
    alt_down: bool,
    shift_down: bool,
) -> KeyboardHookDecision {
    if (flags & (LLKHF_INJECTED_FLAG | LLKHF_LOWER_IL_INJECTED_FLAG)) != 0 {
        return KeyboardHookDecision::Allow;
    }
    if vk_code == VK_DELETE_CODE && ctrl_down && alt_down {
        return KeyboardHookDecision::Allow;
    }
    if vk_code == VK_END_CODE && ctrl_down && alt_down && shift_down {
        return KeyboardHookDecision::EmergencyUnlock;
    }
    KeyboardHookDecision::BlockPhysical
}

/// Pure decision logic for `WH_MOUSE_LL`:
/// returns `true` only for physical local hardware mouse input; remotely injected mouse events
/// (`LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED`) always pass through.
pub fn should_block_mouse_ll(flags: u32) -> bool {
    (flags & (LLMHF_INJECTED_FLAG | LLMHF_LOWER_IL_INJECTED_FLAG)) == 0
}

/// Global emergency-unlock flag flipped by the Win32 low-level hook when the local user presses
/// `Ctrl+Alt+Shift+End`.
static EMERGENCY_UNLOCKED: AtomicBool = AtomicBool::new(false);

/// Session-scoped guard controlling the privacy curtain and local physical input lock.
/// Automatically disables both on `Drop` so the physical host can never remain black-screened
/// or locked after a remote disconnect or crash cleanup.
pub struct PrivacyShieldGuard {
    #[cfg(target_os = "windows")]
    inner: win_impl::WinPrivacyShield,
    #[cfg(not(target_os = "windows"))]
    status: PrivacyStatus,
}

impl Default for PrivacyShieldGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivacyShieldGuard {
    pub fn new() -> Self {
        EMERGENCY_UNLOCKED.store(false, Ordering::Release);
        #[cfg(target_os = "windows")]
        {
            Self {
                inner: win_impl::WinPrivacyShield::new(),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self {
                status: PrivacyStatus {
                    privacy_screen: false,
                    local_input_blocked: false,
                    supported: false,
                    reason: String::new(),
                },
            }
        }
    }

    /// Applies the requested `(privacy_screen, block_local_input)` state and returns the real
    /// confirmed host status.
    pub fn apply(&mut self, privacy_screen: bool, block_local_input: bool) -> PrivacyStatus {
        EMERGENCY_UNLOCKED.store(false, Ordering::Release);
        #[cfg(target_os = "windows")]
        {
            self.inner.apply(privacy_screen, block_local_input)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let reason = if privacy_screen || block_local_input {
                #[cfg(target_os = "macos")]
                {
                    "macOS 当前版本受 ScreenCaptureKit 采集边界限制，暂不支持本地黑屏防窥与物理键鼠独占锁（避免遮挡远控画面）"
                        .to_string()
                }
                #[cfg(target_os = "linux")]
                {
                    "Linux Wayland/X11 当前会话不支持免采集黑屏防窥遮罩（避免遮挡远控画面）"
                        .to_string()
                }
                #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                {
                    "当前操作系统不支持隐私屏与本地键鼠锁定".to_string()
                }
            } else {
                String::new()
            };
            self.status = PrivacyStatus {
                privacy_screen: false,
                local_input_blocked: false,
                supported: false,
                reason,
            };
            self.status.clone()
        }
    }

    /// Returns `true` (once) if the local physical user triggered the `Ctrl+Alt+Shift+End`
    /// emergency unlock shortcut since the last check.
    pub fn take_emergency_unlocked(&mut self) -> bool {
        if EMERGENCY_UNLOCKED.swap(false, Ordering::AcqRel) {
            self.disable_all();
            true
        } else {
            false
        }
    }

    pub fn current_status(&self) -> PrivacyStatus {
        #[cfg(target_os = "windows")]
        {
            self.inner.current_status()
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.status.clone()
        }
    }

    pub fn disable_all(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.inner.shutdown();
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.status.privacy_screen = false;
            self.status.local_input_blocked = false;
            self.status.reason.clear();
        }
    }
}

impl Drop for PrivacyShieldGuard {
    fn drop(&mut self) {
        self.disable_all();
    }
}

#[cfg(target_os = "windows")]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::sync::{mpsc, Arc};
    use std::thread::JoinHandle;
    use std::time::Duration;

    const WM_DESTROY: u32 = 0x0002;
    const WM_PAINT: u32 = 0x000F;
    const WM_QUIT: u32 = 0x0012;
    const WM_ERASEBKGND: u32 = 0x0014;
    const WM_NCHITTEST: u32 = 0x0084;
    const WM_TIMER: u32 = 0x0113;
    const WM_USER: u32 = 0x0400;
    const WM_APP_APPLY: u32 = 0x8001;
    const WM_APP_SHUTDOWN: u32 = 0x8002;
    const PM_NOREMOVE: u32 = 0x0000;
    const UOI_NAME: i32 = 2;
    const DESKTOP_READOBJECTS: u32 = 0x0001;

    const HTTRANSPARENT: isize = -1;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_LAYERED: u32 = 0x0008_0000;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

    const LWA_ALPHA: u32 = 0x0000_0002;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
    const HWND_TOPMOST: isize = -1;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const SW_SHOWNOACTIVATE: i32 = 4;

    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;

    const WH_KEYBOARD_LL: i32 = 13;
    const WH_MOUSE_LL: i32 = 14;
    const HC_ACTION: i32 = 0;

    const TRANSPARENT_BK: i32 = 1;
    const DT_CENTER: u32 = 0x0000_0001;
    const DT_VCENTER: u32 = 0x0000_0004;
    const DT_SINGLELINE: u32 = 0x0000_0020;

    const TIMER_REASSERT_ID: usize = 1;

    static HOOK_BLOCK_INPUT: AtomicBool = AtomicBool::new(false);
    static PHYS_MOD_MASK: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    static WORKER_THREAD_ID: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(0);

    type WndProc = unsafe extern "system" fn(isize, u32, usize, isize) -> isize;
    type HookProc = unsafe extern "system" fn(i32, usize, isize) -> isize;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct Msg {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
    }

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: WndProc,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: isize,
    }

    #[repr(C)]
    struct PaintStruct {
        hdc: isize,
        f_erase: i32,
        rc_paint: Rect,
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct KbdLlHookStruct {
        vk_code: u32,
        scan_code: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    struct MsLlHookStruct {
        pt: Point,
        mouse_data: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(module_name: *const u16) -> isize;
        fn GetCurrentThreadId() -> u32;
        fn GetLastError() -> u32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: u32) -> isize;
        fn DeleteObject(ho: isize) -> i32;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(wc: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: isize,
            menu: isize,
            instance: isize,
            param: *mut c_void,
        ) -> isize;
        fn DestroyWindow(hwnd: isize) -> i32;
        fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn SetWindowDisplayAffinity(hwnd: isize, affinity: u32) -> i32;
        fn SetLayeredWindowAttributes(hwnd: isize, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
        fn DefWindowProcW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn PeekMessageW(
            msg: *mut Msg,
            hwnd: isize,
            filter_min: u32,
            filter_max: u32,
            remove_msg: u32,
        ) -> i32;
        fn GetMessageW(msg: *mut Msg, hwnd: isize, filter_min: u32, filter_max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostThreadMessageW(thread_id: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn PostQuitMessage(exit_code: i32);
        fn GetSystemMetrics(index: i32) -> i32;
        fn BeginPaint(hwnd: isize, ps: *mut PaintStruct) -> isize;
        fn EndPaint(hwnd: isize, ps: *const PaintStruct) -> i32;
        fn FillRect(hdc: isize, rect: *const Rect, brush: isize) -> i32;
        fn GetClientRect(hwnd: isize, rect: *mut Rect) -> i32;
        fn DrawTextW(
            hdc: isize,
            text: *const u16,
            cch: i32,
            rect: *mut Rect,
            format: u32,
        ) -> i32;
        fn SetTimer(hwnd: isize, id_event: usize, elapse: u32, timer_func: *const c_void) -> usize;
        fn KillTimer(hwnd: isize, id_event: usize) -> i32;
        fn SetWindowsHookExW(
            id_hook: i32,
            lpfn: HookProc,
            hmod: isize,
            thread_id: u32,
        ) -> isize;
        fn UnhookWindowsHookEx(hhk: isize) -> i32;
        fn CallNextHookEx(hhk: isize, code: i32, w_param: usize, l_param: isize) -> isize;
        fn OpenInputDesktop(flags: u32, inherit: i32, access: u32) -> isize;
        fn GetUserObjectInformationW(
            hobj: isize,
            index: i32,
            info: *mut c_void,
            length: u32,
            length_needed: *mut u32,
        ) -> i32;
        fn SetThreadDesktop(hdesk: isize) -> i32;
        fn CloseDesktop(hdesk: isize) -> i32;
    }

    fn is_input_desktop_default() -> bool {
        unsafe {
            let hdesk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
            if hdesk == 0 {
                // Access denied / switched to Winlogon secure desktop (e.g. Ctrl+Alt+Del).
                return false;
            }
            let mut buf = [0u16; 64];
            let mut needed = 0u32;
            let ok = GetUserObjectInformationW(
                hdesk,
                UOI_NAME,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * std::mem::size_of::<u16>()) as u32,
                &mut needed,
            ) != 0;
            let _ = CloseDesktop(hdesk);
            if !ok {
                return false;
            }
            let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let name = String::from_utf16_lossy(&buf[..nul]);
            name.eq_ignore_ascii_case("Default")
        }
    }

    fn utf16_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn bind_input_desktop_best_effort() {
        const DF_ALLOWOTHERACCOUNTHOOK: u32 = 0x0001;
        const GENERIC_ALL: u32 = 0x1000_0000;
        const DESKTOP_SWITCH_AND_IO: u32 = 0x01FF;
        unsafe {
            let mut hdesk = OpenInputDesktop(DF_ALLOWOTHERACCOUNTHOOK, 0, GENERIC_ALL);
            if hdesk == 0 {
                hdesk = OpenInputDesktop(0, 0, DESKTOP_SWITCH_AND_IO);
            }
            if hdesk != 0 {
                let _ = SetThreadDesktop(hdesk);
                let _ = CloseDesktop(hdesk);
            }
        }
    }

    fn virtual_screen_bounds() -> (i32, i32, i32, i32) {
        unsafe {
            let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            let h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            (x, y, w, h)
        }
    }

    unsafe extern "system" fn curtain_wnd_proc(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_ERASEBKGND => 1,
            WM_NCHITTEST => HTTRANSPARENT,
            WM_PAINT => {
                let mut ps: PaintStruct = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if hdc != 0 {
                    let mut rc = Rect::default();
                    GetClientRect(hwnd, &mut rc);
                    // Solid deep obsidian (#05070B -> BGR 0x000B0705)
                    let brush = CreateSolidBrush(0x000B_0705);
                    if brush != 0 {
                        FillRect(hdc, &rc, brush);
                        DeleteObject(brush);
                    }
                    SetBkMode(hdc, TRANSPARENT_BK);
                    // Subtle low-luminance slate text (#334155 -> BGR 0x00554133)
                    SetTextColor(hdc, 0x0055_4133);
                    let caption = utf16_z(
                        "AetherDesk 隐私防窥保护中  ·  按 Ctrl+Alt+Del 或 Ctrl+Alt+Shift+End 可随时退出",
                    );
                    DrawTextW(
                        hdc,
                        caption.as_ptr(),
                        (caption.len() - 1) as i32,
                        &mut rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                }
                EndPaint(hwnd, &ps);
                0
            }
            WM_TIMER => {
                if w_param == TIMER_REASSERT_ID {
                    // If the user switched to the secure Winlogon desktop (Ctrl+Alt+Del / Lock),
                    // auto-teardown curtain & hooks immediately so the physical console is never trapped.
                    if !is_input_desktop_default() {
                        HOOK_BLOCK_INPUT.store(false, Ordering::Release);
                        PHYS_MOD_MASK.store(0, Ordering::Release);
                        EMERGENCY_UNLOCKED.store(true, Ordering::Release);
                        let tid = WORKER_THREAD_ID.load(Ordering::Acquire);
                        if tid != 0 {
                            PostThreadMessageW(tid, WM_APP_SHUTDOWN, 0, 0);
                        }
                        return 0;
                    }
                    let (vx, vy, vw, vh) = virtual_screen_bounds();
                    if vw > 0 && vh > 0 {
                        SetWindowPos(
                            hwnd,
                            HWND_TOPMOST,
                            vx,
                            vy,
                            vw,
                            vh,
                            SWP_NOACTIVATE | SWP_SHOWWINDOW,
                        );
                    }
                }
                0
            }
            WM_DESTROY => 0,
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    unsafe extern "system" fn keyboard_ll_proc(
        code: i32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        if code == HC_ACTION && HOOK_BLOCK_INPUT.load(Ordering::Acquire) && l_param != 0 {
            let info = &*(l_param as *const KbdLlHookStruct);
            let prev_mask = PHYS_MOD_MASK.load(Ordering::Acquire);
            let (next_mask, decision) =
                evaluate_keyboard_ll_event(prev_mask, w_param, info.vk_code, info.flags);
            PHYS_MOD_MASK.store(next_mask, Ordering::Release);
            match decision {
                KeyboardHookDecision::Allow => {}
                KeyboardHookDecision::EmergencyUnlock => {
                    HOOK_BLOCK_INPUT.store(false, Ordering::Release);
                    PHYS_MOD_MASK.store(0, Ordering::Release);
                    EMERGENCY_UNLOCKED.store(true, Ordering::Release);
                    let tid = WORKER_THREAD_ID.load(Ordering::Acquire);
                    if tid != 0 {
                        PostThreadMessageW(tid, WM_APP_SHUTDOWN, 0, 0);
                    }
                    return CallNextHookEx(0, code, w_param, l_param);
                }
                KeyboardHookDecision::BlockPhysical => return 1,
            }
        }
        CallNextHookEx(0, code, w_param, l_param)
    }

    unsafe extern "system" fn mouse_ll_proc(code: i32, w_param: usize, l_param: isize) -> isize {
        if code == HC_ACTION && HOOK_BLOCK_INPUT.load(Ordering::Acquire) && l_param != 0 {
            let info = &*(l_param as *const MsLlHookStruct);
            if should_block_mouse_ll(info.flags) {
                return 1;
            }
        }
        CallNextHookEx(0, code, w_param, l_param)
    }

    struct DesiredReq {
        privacy_screen: bool,
        block_local_input: bool,
        reply: mpsc::Sender<PrivacyStatus>,
    }

    pub struct WinPrivacyShield {
        thread_id: u32,
        req_tx: Option<mpsc::Sender<DesiredReq>>,
        handle: Option<JoinHandle<()>>,
        last_status: Arc<parking_lot::Mutex<PrivacyStatus>>,
    }

    impl WinPrivacyShield {
        pub fn new() -> Self {
            Self {
                thread_id: 0,
                req_tx: None,
                handle: None,
                last_status: Arc::new(parking_lot::Mutex::new(PrivacyStatus::default())),
            }
        }

        fn ensure_worker(&mut self) -> Result<(), String> {
            if self.handle.is_some() && self.req_tx.is_some() && self.thread_id != 0 {
                return Ok(());
            }
            let (req_tx, req_rx) = mpsc::channel::<DesiredReq>();
            let (ready_tx, ready_rx) = mpsc::channel::<u32>();
            let last_status = self.last_status.clone();

            let handle = std::thread::Builder::new()
                .name("aether-privacy-shield".into())
                .spawn(move || {
                    bind_input_desktop_best_effort();
                    let tid = unsafe { GetCurrentThreadId() };
                    WORKER_THREAD_ID.store(tid, Ordering::Release);

                    // Force Win32 thread message queue creation BEFORE signaling readiness so the
                    // caller's first `PostThreadMessageW` can never race and get dropped.
                    let mut dummy_msg = Msg::default();
                    unsafe {
                        let _ = PeekMessageW(&mut dummy_msg, 0, WM_USER, WM_USER, PM_NOREMOVE);
                    }
                    let _ = ready_tx.send(tid);

                    let class_name = utf16_z("AetherDeskPrivacyCurtainClass");
                    let window_title = utf16_z("AetherDesk Privacy Curtain");
                    let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
                    let wc = WndClassExW {
                        cb_size: std::mem::size_of::<WndClassExW>() as u32,
                        style: 0,
                        lpfn_wnd_proc: curtain_wnd_proc,
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance: hinst,
                        h_icon: 0,
                        h_cursor: 0,
                        hbr_background: 0,
                        lpsz_menu_name: std::ptr::null(),
                        lpsz_class_name: class_name.as_ptr(),
                        h_icon_sm: 0,
                    };
                    let _ = unsafe { RegisterClassExW(&wc) };

                    let mut curtain_hwnd: isize = 0;
                    let mut kbd_hook: isize = 0;
                    let mut mouse_hook: isize = 0;

                    let destroy_curtain = |hwnd: &mut isize| {
                        if *hwnd != 0 {
                            unsafe {
                                KillTimer(*hwnd, TIMER_REASSERT_ID);
                                DestroyWindow(*hwnd);
                            }
                            *hwnd = 0;
                        }
                    };
                    let remove_hooks = |kh: &mut isize, mh: &mut isize| {
                        HOOK_BLOCK_INPUT.store(false, Ordering::Release);
                        PHYS_MOD_MASK.store(0, Ordering::Release);
                        if *kh != 0 {
                            unsafe {
                                UnhookWindowsHookEx(*kh);
                            }
                            *kh = 0;
                        }
                        if *mh != 0 {
                            unsafe {
                                UnhookWindowsHookEx(*mh);
                            }
                            *mh = 0;
                        }
                    };

                    loop {
                        let res = unsafe { GetMessageW(&mut dummy_msg, 0, 0, 0) };
                        if res <= 0 {
                            break;
                        }
                        match dummy_msg.message {
                            WM_APP_APPLY => {
                                while let Ok(req) = req_rx.try_recv() {
                                    let mut reasons: Vec<String> = Vec::new();
                                    let mut supported = true;

                                    // 1. Privacy curtain (strictly requires WDA_EXCLUDEFROMCAPTURE)
                                    if req.privacy_screen {
                                        if curtain_hwnd == 0 {
                                            let (vx, vy, vw, vh) = virtual_screen_bounds();
                                            if vw <= 0 || vh <= 0 {
                                                supported = false;
                                                reasons.push(
                                                    "无法获取交互桌面虚拟屏幕尺寸（服务会话无交互桌面）"
                                                        .into(),
                                                );
                                            } else {
                                                let hwnd = unsafe {
                                                    CreateWindowExW(
                                                        WS_EX_TOPMOST
                                                            | WS_EX_TRANSPARENT
                                                            | WS_EX_LAYERED
                                                            | WS_EX_TOOLWINDOW
                                                            | WS_EX_NOACTIVATE,
                                                        class_name.as_ptr(),
                                                        window_title.as_ptr(),
                                                        WS_POPUP | WS_VISIBLE,
                                                        vx,
                                                        vy,
                                                        vw,
                                                        vh,
                                                        0,
                                                        0,
                                                        hinst,
                                                        std::ptr::null_mut(),
                                                    )
                                                };
                                                if hwnd == 0 {
                                                    let err = unsafe { GetLastError() };
                                                    supported = false;
                                                    reasons.push(format!(
                                                        "创建隐私防窥窗口失败 (Win32 error {err})"
                                                    ));
                                                } else {
                                                    let aff_ok = unsafe {
                                                        SetWindowDisplayAffinity(
                                                            hwnd,
                                                            WDA_EXCLUDEFROMCAPTURE,
                                                        ) != 0
                                                    };
                                                    if !aff_ok {
                                                        // CRITICAL: NEVER leave a curtain window visible if
                                                        // `WDA_EXCLUDEFROMCAPTURE` failed, otherwise DXGI
                                                        // capture itself turns solid black!
                                                        let err = unsafe { GetLastError() };
                                                        unsafe {
                                                            DestroyWindow(hwnd);
                                                        }
                                                        supported = false;
                                                        reasons.push(format!(
                                                            "当前 Windows 不支持免采集防窥遮罩 (WDA_EXCLUDEFROMCAPTURE error {err}，需 Win10 2004+)"
                                                        ));
                                                    } else {
                                                        unsafe {
                                                            // Full opacity (255) paired with WS_EX_LAYERED |
                                                            // WS_EX_TRANSPARENT makes the curtain solid black
                                                            // to local observers while 100% click-through to
                                                            // remote SendInput mouse events underneath!
                                                            SetLayeredWindowAttributes(
                                                                hwnd,
                                                                0,
                                                                255,
                                                                LWA_ALPHA,
                                                            );
                                                            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                                                            SetWindowPos(
                                                                hwnd,
                                                                HWND_TOPMOST,
                                                                vx,
                                                                vy,
                                                                vw,
                                                                vh,
                                                                SWP_NOACTIVATE | SWP_SHOWWINDOW,
                                                            );
                                                            SetTimer(
                                                                hwnd,
                                                                TIMER_REASSERT_ID,
                                                                1500,
                                                                std::ptr::null(),
                                                            );
                                                        }
                                                        curtain_hwnd = hwnd;
                                                    }
                                                }
                                            }
                                        }
                                    } else {
                                        destroy_curtain(&mut curtain_hwnd);
                                    }

                                    // 2. Local physical input lock (allows remote injected SendInput)
                                    if req.block_local_input {
                                        if kbd_hook == 0 {
                                            kbd_hook = unsafe {
                                                SetWindowsHookExW(
                                                    WH_KEYBOARD_LL,
                                                    keyboard_ll_proc,
                                                    0,
                                                    0,
                                                )
                                            };
                                        }
                                        if mouse_hook == 0 {
                                            mouse_hook = unsafe {
                                                SetWindowsHookExW(
                                                    WH_MOUSE_LL,
                                                    mouse_ll_proc,
                                                    0,
                                                    0,
                                                )
                                            };
                                        }
                                        if kbd_hook != 0 || mouse_hook != 0 {
                                            PHYS_MOD_MASK.store(0, Ordering::Release);
                                            HOOK_BLOCK_INPUT.store(true, Ordering::Release);
                                        } else {
                                            let err = unsafe { GetLastError() };
                                            reasons.push(format!(
                                                "安装本地物理输入锁钩子失败 (Win32 error {err})"
                                            ));
                                        }
                                    } else {
                                        remove_hooks(&mut kbd_hook, &mut mouse_hook);
                                    }

                                    let st = PrivacyStatus {
                                        privacy_screen: curtain_hwnd != 0,
                                        local_input_blocked: HOOK_BLOCK_INPUT
                                            .load(Ordering::Acquire),
                                        supported,
                                        reason: reasons.join("；"),
                                    };
                                    *last_status.lock() = st.clone();
                                    let _ = req.reply.send(st);
                                }
                            }
                            WM_APP_SHUTDOWN => {
                                destroy_curtain(&mut curtain_hwnd);
                                remove_hooks(&mut kbd_hook, &mut mouse_hook);
                                let mut g = last_status.lock();
                                g.privacy_screen = false;
                                g.local_input_blocked = false;
                                unsafe {
                                    PostQuitMessage(0);
                                }
                            }
                            _ => unsafe {
                                TranslateMessage(&dummy_msg);
                                DispatchMessageW(&dummy_msg);
                            },
                        }
                    }

                    destroy_curtain(&mut curtain_hwnd);
                    remove_hooks(&mut kbd_hook, &mut mouse_hook);
                    WORKER_THREAD_ID.store(0, Ordering::Release);
                })
                .map_err(|e| format!("failed to spawn privacy shield thread: {e}"))?;

            let tid = ready_rx
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| "privacy shield thread startup timed out".to_string())?;
            // Give Windows a brief moment to allocate the thread message queue before PostThreadMessageW.
            std::thread::sleep(Duration::from_millis(20));
            self.thread_id = tid;
            self.req_tx = Some(req_tx);
            self.handle = Some(handle);
            Ok(())
        }

        pub fn apply(&mut self, privacy_screen: bool, block_local_input: bool) -> PrivacyStatus {
            if !privacy_screen && !block_local_input {
                self.shutdown();
                let st = PrivacyStatus {
                    privacy_screen: false,
                    local_input_blocked: false,
                    supported: true,
                    reason: String::new(),
                };
                *self.last_status.lock() = st.clone();
                return st;
            }
            if let Err(err) = self.ensure_worker() {
                let st = PrivacyStatus {
                    privacy_screen: false,
                    local_input_blocked: false,
                    supported: false,
                    reason: err,
                };
                *self.last_status.lock() = st.clone();
                return st;
            }
            let (reply_tx, reply_rx) = mpsc::channel();
            if let Some(ref tx) = self.req_tx {
                let _ = tx.send(DesiredReq {
                    privacy_screen,
                    block_local_input,
                    reply: reply_tx,
                });
            }
            // Retry PostThreadMessageW briefly in case Win32 thread message queue is still initializing.
            for _ in 0..8 {
                let posted =
                    unsafe { PostThreadMessageW(self.thread_id, WM_APP_APPLY, 0, 0) != 0 };
                if posted {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            match reply_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(st) => st,
                Err(_) => {
                    let st = self.last_status.lock().clone();
                    PrivacyStatus {
                        reason: if st.reason.is_empty() {
                            "隐私防窥线程响应超时".into()
                        } else {
                            st.reason
                        },
                        ..st
                    }
                }
            }
        }

        pub fn current_status(&self) -> PrivacyStatus {
            self.last_status.lock().clone()
        }

        pub fn shutdown(&mut self) {
            HOOK_BLOCK_INPUT.store(false, Ordering::Release);
            PHYS_MOD_MASK.store(0, Ordering::Release);
            if self.thread_id != 0 {
                for _ in 0..5 {
                    let posted = unsafe {
                        PostThreadMessageW(self.thread_id, WM_APP_SHUTDOWN, 0, 0) != 0
                    };
                    unsafe {
                        let _ = PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
                    }
                    if posted {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            self.req_tx = None;
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            self.thread_id = 0;
            let mut g = self.last_status.lock();
            g.privacy_screen = false;
            g.local_input_blocked = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboard_hook_allows_remote_injected_and_sas_blocks_physical() {
        // Remote SendInput injected key -> ALWAYS allow.
        assert_eq!(
            decide_keyboard_ll(0x41, LLKHF_INJECTED_FLAG, false, false, false),
            KeyboardHookDecision::Allow
        );
        assert_eq!(
            decide_keyboard_ll(0x41, LLKHF_LOWER_IL_INJECTED_FLAG, false, false, false),
            KeyboardHookDecision::Allow
        );
        // Physical Ctrl+Alt+Del -> ALWAYS allow so kernel SAS works.
        assert_eq!(
            decide_keyboard_ll(VK_DELETE_CODE, 0, true, true, false),
            KeyboardHookDecision::Allow
        );
        // Physical Ctrl+Alt+Shift+End -> Emergency unlock.
        assert_eq!(
            decide_keyboard_ll(VK_END_CODE, 0, true, true, true),
            KeyboardHookDecision::EmergencyUnlock
        );
        // Normal physical key -> Blocked while local input lock is active.
        assert_eq!(
            decide_keyboard_ll(0x41, 0, false, false, false),
            KeyboardHookDecision::BlockPhysical
        );
        assert_eq!(
            decide_keyboard_ll(VK_END_CODE, 0, false, false, false),
            KeyboardHookDecision::BlockPhysical
        );
    }

    #[test]
    fn mouse_hook_allows_remote_injected_and_blocks_physical() {
        assert!(!should_block_mouse_ll(LLMHF_INJECTED_FLAG));
        assert!(!should_block_mouse_ll(LLMHF_LOWER_IL_INJECTED_FLAG));
        assert!(should_block_mouse_ll(0));
    }

    #[test]
    fn counterexample_3c_swallowed_physical_modifiers_still_trigger_emergency_unlock() {
        // Simulates physical Ctrl + Alt + Shift + End when WH_KEYBOARD_LL swallows every physical
        // modifier key (so GetAsyncKeyState would return 0!). Internal state tracking must still
        // recognize Ctrl+Alt+Shift+End and unlock immediately.
        let mut mask = 0u8;

        let (m, d) = evaluate_keyboard_ll_event(mask, WM_KEYDOWN_MSG, VK_LCONTROL_CODE, 0);
        mask = m;
        assert_eq!(d, KeyboardHookDecision::BlockPhysical);

        let (m, d) = evaluate_keyboard_ll_event(mask, WM_SYSKEYDOWN_MSG, VK_LMENU_CODE, 0);
        mask = m;
        assert_eq!(d, KeyboardHookDecision::BlockPhysical);

        // Ctrl+Alt+Del must pass through even while Ctrl+Alt were swallowed.
        let (m, d) = evaluate_keyboard_ll_event(mask, WM_SYSKEYDOWN_MSG, VK_DELETE_CODE, 0);
        mask = m;
        assert_eq!(d, KeyboardHookDecision::Allow);

        // Hold Shift, then press End -> MUST trigger EmergencyUnlock!
        let (m, d) = evaluate_keyboard_ll_event(mask, WM_SYSKEYDOWN_MSG, VK_LSHIFT_CODE, 0);
        mask = m;
        assert_eq!(d, KeyboardHookDecision::BlockPhysical);

        let (m, d) = evaluate_keyboard_ll_event(mask, WM_SYSKEYDOWN_MSG, VK_END_CODE, 0);
        mask = m;
        assert_eq!(d, KeyboardHookDecision::EmergencyUnlock);

        // Releasing Shift clears its bit so a subsequent End no longer unlocks.
        let (m, _) =
            evaluate_keyboard_ll_event(mask, WM_KEYUP_MSG, VK_LSHIFT_CODE, LLKHF_UP_FLAG);
        mask = m;
        let (_, d) = evaluate_keyboard_ll_event(mask, WM_SYSKEYDOWN_MSG, VK_END_CODE, 0);
        assert_eq!(d, KeyboardHookDecision::BlockPhysical);

        // Remote injected modifier release must NOT corrupt physical modifier tracking.
        let (m2, d2) = evaluate_keyboard_ll_event(
            mask,
            WM_KEYUP_MSG,
            VK_LCONTROL_CODE,
            LLKHF_INJECTED_FLAG | LLKHF_UP_FLAG,
        );
        assert_eq!(m2, mask);
        assert_eq!(d2, KeyboardHookDecision::Allow);
    }
}
