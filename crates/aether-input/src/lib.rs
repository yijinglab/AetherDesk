pub mod clipboard;
pub mod dib_codec;
#[cfg(target_os = "windows")]
mod win_clipboard;

pub use clipboard::{
    cleanup_stale_clipboard_batches, clipboard_staging_root, is_windows_system_profile_path,
    ClipboardBridge, ClipboardItem,
};
use aether_proto::{InputEvent, MouseButtonKind};

/// Enables Per-Monitor V2 DPI awareness on Windows 10/11 so DXGI screen dimensions and
/// SendInput normalized mouse coordinates map 1:1 without DWM scaling distortion.
pub fn enable_per_monitor_dpi_awareness() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows::Win32::UI::HiDpi::{
            SetProcessDpiAwarenessContext, SetThreadDpiAwarenessContext,
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        };
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

/// Checks whether the current process is running with elevated Administrator privileges on Windows.
pub fn is_process_elevated() -> bool {
    #[cfg(target_os = "windows")]
    unsafe {
        windows::Win32::UI::Shell::IsUserAnAdmin().as_bool()
    }
    #[cfg(not(target_os = "windows"))]
    {
        true
    }
}

    /// Moves the Windows cursor to the center of `rect` (`(left, top, right, bottom)`) when
    /// switching onto a newly attached virtual display or secondary monitor so hit-testing and
    /// cursor visibility immediately follow the viewed screen.
    pub fn warp_cursor_to_rect_center(rect: (i32, i32, i32, i32)) {
        #[cfg(target_os = "windows")]
        {
            win_imp::warp_cursor_center(rect);
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = rect;
        }
    }

    /// Injects Windows Secure Attention Sequence (`Ctrl+Alt+Del`) when running in a privileged
    /// SYSTEM context (`sas.dll` `SendSAS`). Returns `true` if SAS was dispatched.
    pub fn send_ctrl_alt_del() -> bool {
        #[cfg(target_os = "windows")]
        {
            win_imp::send_sas()
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// Locks the active Windows console workstation reliably from both interactive user processes
    /// and the `NT AUTHORITY\SYSTEM` `AetherDeskSvc` service (where kernel `SendInput(Win+L)` is
    /// blocked by `win32kfull.sys`). Returns `true` if lock was dispatched.
    pub fn lock_workstation() -> bool {
        #[cfg(target_os = "windows")]
        {
            win_imp::lock_workstation_win32()
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// Relaunches the current executable with the Windows UAC elevation prompt (`runas`) so `SendInput`
/// can interact with Administrator windows (Task Manager, elevated terminals, installers).
pub fn relaunch_as_admin() -> anyhow::Result<bool> {
    relaunch_as_admin_with_args(&[])
}

/// Relaunches the current executable via UAC `runas` with explicit command-line arguments
/// (e.g. `["--no-auto-elevate"]` so a user-declined prompt never loops on startup).
pub fn relaunch_as_admin_with_args(args: &[&str]) -> anyhow::Result<bool> {
    #[cfg(target_os = "windows")]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe()?;
        let verb_w: Vec<u16> = std::ffi::OsStr::new("runas")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let file_w: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let joined = args.join(" ");
        let params_w: Vec<u16> = std::ffi::OsStr::new(&joined)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let params_ptr = if joined.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(params_w.as_ptr())
        };

        let hinst = ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(file_w.as_ptr()),
            params_ptr,
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        Ok((hinst.0 as isize) > 32)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = args;
        Ok(false)
    }
}

pub struct InputInjector {
    active_monitor_index: u32,
    active_monitor_rect: Option<(i32, i32, i32, i32)>,
    /// Buttons whose press was injected and not yet released.
    held_buttons: Vec<MouseButtonKind>,
    /// Keys `(scan_code, extended)` whose press was injected and not yet released.
    held_keys: Vec<(u16, bool)>,
    /// Last injected pointer position, used when releasing held buttons.
    last_pos: (u16, u16),
}

impl InputInjector {
    pub fn new() -> anyhow::Result<Self> {
        enable_per_monitor_dpi_awareness();
        Ok(Self {
            active_monitor_index: 0,
            active_monitor_rect: None,
            held_buttons: Vec::new(),
            held_keys: Vec::new(),
            last_pos: (32768, 32768),
        })
    }

    pub fn set_monitor_index(&mut self, index: u32) {
        self.active_monitor_index = index;
    }

    pub fn set_monitor_rect(&mut self, rect: Option<(i32, i32, i32, i32)>) {
        self.active_monitor_rect = rect;
    }

    pub fn inject(&mut self, event: &InputEvent) -> anyhow::Result<()> {
        // Windows kernel (`win32kfull.sys`) blocks synthetic `SendInput(Win+L)` from locking the
        // workstation. Intercept `Win + L` (`0x26` pressed while `VK_LWIN`/`VK_RWIN` is held),
        // cleanly release held modifiers on `WinSta0\Default` first so `Win` never sticks after
        // unlock, and invoke `lock_workstation()` (impersonating the active console user if SYSTEM).
        if let InputEvent::KeyScanCode {
            scan_code,
            extended: false,
            pressed: true,
        } = *event
        {
            if (scan_code & 0xFF) == 0x26 {
                let win_held = self
                    .held_keys
                    .iter()
                    .any(|&(sc, _)| matches!(sc & 0xFF, 0x5B | 0x5C));
                let other_mod_held = self
                    .held_keys
                    .iter()
                    .any(|&(sc, _)| matches!(sc & 0xFF, 0x1D | 0x38 | 0x2A | 0x36));
                if win_held && !other_mod_held {
                    tracing::info!(
                        "intercepted remote Win+L; releasing held keys and invoking LockWorkStation"
                    );
                    self.release_all();
                    if lock_workstation() {
                        return Ok(());
                    }
                }
            }
        }
        match *event {
            InputEvent::MouseMove { norm_x, norm_y } => self.last_pos = (norm_x, norm_y),
            InputEvent::MouseButton {
                button,
                pressed,
                norm_x,
                norm_y,
            } => {
                self.last_pos = (norm_x, norm_y);
                self.held_buttons.retain(|&b| b != button);
                if pressed {
                    self.held_buttons.push(button);
                }
            }
            InputEvent::KeyScanCode {
                scan_code,
                extended,
                pressed,
            } => {
                self.held_keys.retain(|&k| k != (scan_code, extended));
                if pressed {
                    self.held_keys.push((scan_code, extended));
                }
            }
            _ => {}
        }
        self.send(event)
    }

    /// Releases every button and key that is still held down because of injected input, so an
    /// interrupted session never leaves a stuck mouse button or modifier key on the Host.
    pub fn release_all(&mut self) {
        for button in std::mem::take(&mut self.held_buttons) {
            let _ = self.send(&InputEvent::MouseButton {
                button,
                pressed: false,
                norm_x: self.last_pos.0,
                norm_y: self.last_pos.1,
            });
        }
        for (scan_code, extended) in std::mem::take(&mut self.held_keys) {
            let _ = self.send(&InputEvent::KeyScanCode {
                scan_code,
                extended,
                pressed: false,
            });
        }
    }

    fn send(&mut self, event: &InputEvent) -> anyhow::Result<()> {
        #[cfg(target_os = "windows")]
        {
            win_imp::inject_win32(self.active_monitor_index, self.active_monitor_rect, event)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = event;
            Ok(())
        }
    }
}

impl Drop for InputInjector {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(target_os = "windows")]
mod win_imp {
    use aether_proto::{InputEvent, MouseButtonKind};
    use std::{
        mem::size_of,
        sync::{Mutex, OnceLock},
        time::{Duration, Instant},
    };
    use windows::Win32::{
        Foundation::{BOOL, LPARAM, RECT},
        Graphics::Gdi::{EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO},
        UI::{
            Input::KeyboardAndMouse::{
                MapVirtualKeyW, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE,
                KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP,
                KEYEVENTF_SCANCODE, MAPVK_VK_TO_VSC_EX, MOUSEEVENTF_ABSOLUTE,
                MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
                MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
                MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
                MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, VIRTUAL_KEY,
                VK_DELETE, VK_DIVIDE, VK_DOWN, VK_END, VK_HOME, VK_INSERT, VK_LEFT, VK_LWIN,
                VK_NEXT, VK_NUMLOCK, VK_PRIOR, VK_RCONTROL, VK_RIGHT, VK_RMENU, VK_RWIN, VK_UP,
            },
            WindowsAndMessaging::{
                GetSystemMetrics, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
                SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
            },
        },
    };

    const XBUTTON1_DATA: u32 = 0x0001;
    const XBUTTON2_DATA: u32 = 0x0002;

    unsafe extern "system" fn enum_mon_proc(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        let vec_ptr = lparam.0 as *mut Vec<RECT>;
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if GetMonitorInfoW(hmon, &mut info).as_bool() {
            (*vec_ptr).push(info.rcMonitor);
        }
        BOOL(1)
    }

    #[derive(Clone)]
    struct CachedDisplayLayout {
        monitors: Vec<RECT>,
    }

    fn display_layout_cache() -> &'static Mutex<Option<(Instant, CachedDisplayLayout)>> {
        static CACHE: OnceLock<Mutex<Option<(Instant, CachedDisplayLayout)>>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(None))
    }

    fn invalidate_display_layout_cache() {
        let mut guard = display_layout_cache()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = None;
    }

    fn current_display_layout() -> CachedDisplayLayout {
        let mutex = display_layout_cache();
        {
            let guard = mutex.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((ref captured_at, ref layout)) = *guard {
                if captured_at.elapsed() < Duration::from_millis(250) {
                    return layout.clone();
                }
            }
        }
        let fresh = unsafe {
            let mut monitors: Vec<RECT> = Vec::with_capacity(4);
            let _ = EnumDisplayMonitors(
                None,
                None,
                Some(enum_mon_proc),
                LPARAM((&mut monitors as *mut Vec<RECT>) as isize),
            );
            CachedDisplayLayout { monitors }
        };
        let mut guard = mutex.lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some((Instant::now(), fresh.clone()));
        fresh
    }

    /// Maps `(norm_x, norm_y)` (`0..=65535`) on `monitor_index` (or exact DXGI `monitor_rect`
    /// when supplied) into Win32 Virtual Desktop normalized coordinates (`0..=65535` across
    /// `SM_*VIRTUALSCREEN`) so High-DPI and multi-monitor setups always land on the exact pixel
    /// shown in the viewer!
    fn ensure_thread_per_monitor_dpi_v2() {
        unsafe {
            use windows::Win32::UI::HiDpi::{
                SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
            };
            let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
    }

    fn map_monitor_norm_to_virtual_desk(
        monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        norm_x: u16,
        norm_y: u16,
    ) -> (i32, i32) {
        ensure_thread_per_monitor_dpi_v2();
        let explicit_rect = monitor_rect.and_then(|(left, top, right, bottom)| {
            if right > left && bottom > top {
                Some(RECT {
                    left,
                    top,
                    right,
                    bottom,
                })
            } else {
                None
            }
        });
        // Always prioritize `explicit_rect` (`DXGI_OUTPUT_DESC.DesktopCoordinates` of the exact
        // captured `\.\DISPLAYn`) over `EnumDisplayMonitors`: GDI enumeration order does not match
        // DXGI flat output indices and a 250ms cache lags behind virtual-display plug/resize.
        let mon_rect = explicit_rect.unwrap_or_else(|| {
            let layout = current_display_layout();
            layout
                .monitors
                .get(monitor_index as usize)
                .copied()
                .or_else(|| layout.monitors.first().copied())
                .unwrap_or_else(|| unsafe {
                    RECT {
                        left: 0,
                        top: 0,
                        right: GetSystemMetrics(SM_CXSCREEN).max(1),
                        bottom: GetSystemMetrics(SM_CYSCREEN).max(1),
                    }
                })
        });

        // Query Win32 virtual-screen bounds live (~50ns user-mode shared-memory read) so newly
        // attached or resized virtual displays map 1:1 on the very first mouse event.
        let (v_left, v_top, v_w, v_h) = unsafe {
            (
                i64::from(GetSystemMetrics(SM_XVIRTUALSCREEN)),
                i64::from(GetSystemMetrics(SM_YVIRTUALSCREEN)),
                i64::from(GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1)),
                i64::from(GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1)),
            )
        };

        let mon_w = i64::from((mon_rect.right - mon_rect.left).max(1));
        let mon_h = i64::from((mon_rect.bottom - mon_rect.top).max(1));

        let target_px_x = i64::from(mon_rect.left) + (i64::from(norm_x) * (mon_w - 1)) / 65535;
        let target_px_y = i64::from(mon_rect.top) + (i64::from(norm_y) * (mon_h - 1)) / 65535;

        let v_dx = (((target_px_x - v_left) * 65536 + 32768) / v_w).clamp(0, 65535) as i32;
        let v_dy = (((target_px_y - v_top) * 65536 + 32768) / v_h).clamp(0, 65535) as i32;
        (v_dx, v_dy)
    }

    pub fn inject_win32(
        monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        event: &InputEvent,
    ) -> anyhow::Result<()> {
        let is_edge = !matches!(
            event,
            InputEvent::MouseMove { .. } | InputEvent::MouseMoveRelative { .. }
        );
        // Proactively track `Default <-> Winlogon` desktop transitions BEFORE `GetSystemMetrics`
        // and `SendInput` so Lock Screen passwords and UAC Secure Desktop prompts respond immediately.
        let _ = ensure_thread_on_input_desktop(is_edge, false);
        match *event {
            InputEvent::MouseMove { norm_x, norm_y } => {
                let (dx, dy) =
                    map_monitor_norm_to_virtual_desk(monitor_index, monitor_rect, norm_x, norm_y);
                let move_in = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx,
                            dy,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                send_inputs(std::slice::from_ref(&move_in), false)
            }
            InputEvent::MouseMoveRelative { dx, dy } => {
                let move_in = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: i32::from(dx),
                            dy: i32::from(dy),
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                send_inputs(std::slice::from_ref(&move_in), false)
            }
            InputEvent::MouseButton {
                button,
                pressed,
                norm_x,
                norm_y,
            } => {
                let (dx, dy) =
                    map_monitor_norm_to_virtual_desk(monitor_index, monitor_rect, norm_x, norm_y);
                let (btn_flag, mouse_data) = match (button, pressed) {
                    (MouseButtonKind::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                    (MouseButtonKind::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButtonKind::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButtonKind::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButtonKind::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButtonKind::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButtonKind::Back, true) => (MOUSEEVENTF_XDOWN, XBUTTON1_DATA),
                    (MouseButtonKind::Back, false) => (MOUSEEVENTF_XUP, XBUTTON1_DATA),
                    (MouseButtonKind::Forward, true) => (MOUSEEVENTF_XDOWN, XBUTTON2_DATA),
                    (MouseButtonKind::Forward, false) => (MOUSEEVENTF_XUP, XBUTTON2_DATA),
                };

                // Dispatch MOVE first, then BUTTON as two distinct INPUT events so Win32 hit-testing
                // always updates hover target before processing button down/up!
                let seq = [
                    INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx,
                                dy,
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE
                                    | MOUSEEVENTF_ABSOLUTE
                                    | MOUSEEVENTF_VIRTUALDESK,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    },
                    INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: mouse_data,
                                dwFlags: btn_flag,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    },
                ];
                send_inputs(&seq, true)
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                if delta_y != 0 {
                    send_inputs(&[INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: i32::from(delta_y) as u32,
                                dwFlags: MOUSEEVENTF_WHEEL,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    }], true)?;
                }
                if delta_x != 0 {
                    send_inputs(&[INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: i32::from(delta_x) as u32,
                                dwFlags: MOUSEEVENTF_HWHEEL,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    }], true)?;
                }
                Ok(())
            }
            InputEvent::KeyScanCode {
                scan_code,
                extended,
                pressed,
            } => {
                let sc = scan_code & 0xFF;
                let is_ext = extended || matches!(sc, 0x5B | 0x5C | 0x5D);
                let is_win_key = is_ext && matches!(sc, 0x5B | 0x5C);
                // Per Win32 KEYBDINPUT docs, Windows IGNORES `wVk` whenever `KEYEVENTF_SCANCODE`
                // is set. Explorer Start Menu & Win+* hotkeys on Windows 10/11 require virtual-key
                // injection (`wVk = VK_LWIN/VK_RWIN` WITHOUT `KEYEVENTF_SCANCODE`).
                let mut flags = if is_win_key {
                    KEYBD_EVENT_FLAGS(0)
                } else {
                    KEYEVENTF_SCANCODE
                };
                if is_ext {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                if !pressed {
                    flags |= KEYEVENTF_KEYUP;
                }
                let final_vk = if is_ext && sc == 0x5B {
                    VK_LWIN
                } else if is_ext && sc == 0x5C {
                    VK_RWIN
                } else {
                    VIRTUAL_KEY(0)
                };
                send_inputs(&[INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: final_vk,
                            wScan: if is_win_key { 0 } else { sc },
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }], true)
            }
        }
    }

    #[inline]
    fn is_extended_vk(vk: u16) -> bool {
        matches!(
            VIRTUAL_KEY(vk),
            VK_LWIN
                | VK_RWIN
                | VK_RMENU
                | VK_RCONTROL
                | VK_INSERT
                | VK_DELETE
                | VK_HOME
                | VK_END
                | VK_PRIOR
                | VK_NEXT
                | VK_LEFT
                | VK_UP
                | VK_RIGHT
                | VK_DOWN
                | VK_NUMLOCK
                | VK_DIVIDE
        )
    }

    #[allow(dead_code)]
    pub fn inject_key_vk(vk: u16, is_down: bool) {
        unsafe {
            let vsc_ex = MapVirtualKeyW(u32::from(vk), MAPVK_VK_TO_VSC_EX) as u16;
            let scan_code = vsc_ex & 0xFF;
            let has_e0_prefix = (vsc_ex & 0xFF00) == 0xE000 || is_extended_vk(vk);

            let is_win_key = vk == VK_LWIN.0 || vk == VK_RWIN.0;
            let mut flags = if scan_code != 0 && !is_win_key {
                KEYEVENTF_SCANCODE
            } else {
                KEYBD_EVENT_FLAGS(0)
            };
            if has_e0_prefix {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }
            if !is_down {
                flags |= KEYEVENTF_KEYUP;
            }
            let final_vk = if vk == VK_LWIN.0 || vk == VK_RWIN.0 || scan_code == 0 {
                VIRTUAL_KEY(vk)
            } else {
                VIRTUAL_KEY(0)
            };
            let input = INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: final_vk,
                        wScan: scan_code,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            let _ = SendInput(&[input], size_of::<INPUT>() as i32);
        }
    }

    #[link(name = "user32")]
    extern "system" {
        fn OpenInputDesktop(dw_flags: u32, f_inherit: i32, dw_desired_access: u32) -> isize;
        fn SetThreadDesktop(h_desktop: isize) -> i32;
        fn CloseDesktop(h_desktop: isize) -> i32;
        fn GetUserObjectInformationW(
            h_obj: isize,
            n_index: i32,
            pv_info: *mut std::ffi::c_void,
            n_length: u32,
            lpn_length_needed: *mut u32,
        ) -> i32;
        fn LockWorkStation() -> i32;
    }

    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSQueryUserToken(session_id: u32, ph_token: *mut *mut std::ffi::c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ImpersonateLoggedOnUser(h_token: *mut std::ffi::c_void) -> i32;
        fn RevertToSelf() -> i32;
    }

    const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
    const DESKTOP_SWITCH_AND_IO: u32 = 0x01FF;
    const UOI_NAME: i32 = 2;

    struct DesktopBindTracker {
        attached_hdesk: isize,
        attached_name: String,
        last_check: Instant,
    }

    fn desktop_bind_state() -> &'static Mutex<DesktopBindTracker> {
        static STATE: OnceLock<Mutex<DesktopBindTracker>> = OnceLock::new();
        STATE.get_or_init(|| {
            Mutex::new(DesktopBindTracker {
                attached_hdesk: 0,
                attached_name: String::new(),
                last_check: Instant::now() - Duration::from_secs(1),
            })
        })
    }

    unsafe fn query_desktop_name(hdesk: isize) -> String {
        let mut buf = [0u16; 128];
        let mut needed: u32 = 0;
        if GetUserObjectInformationW(
            hdesk,
            UOI_NAME,
            buf.as_mut_ptr().cast::<std::ffi::c_void>(),
            (buf.len() * 2) as u32,
            &mut needed,
        ) != 0
        {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            String::from_utf16_lossy(&buf[..len])
        } else {
            String::new()
        }
    }

    fn query_live_input_desktop_name() -> Option<String> {
        unsafe {
            let mut hdesk = OpenInputDesktop(0, 0, GENERIC_ALL_ACCESS);
            if hdesk == 0 {
                hdesk = OpenInputDesktop(0, 0, DESKTOP_SWITCH_AND_IO);
            }
            if hdesk == 0 {
                return None;
            }
            let name = query_desktop_name(hdesk);
            let _ = CloseDesktop(hdesk);
            Some(name)
        }
    }

    /// Proactively keeps the dedicated windowless injector thread bound to the currently active
    /// Windows input desktop (`Default` <-> `Winlogon` for Lock Screen & UAC Secure Desktop).
    fn ensure_thread_on_input_desktop(force_check: bool, force_rebind: bool) -> bool {
        let mut st = desktop_bind_state()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !force_check
            && !force_rebind
            && st.attached_hdesk != 0
            && st.last_check.elapsed() < Duration::from_millis(40)
        {
            return true;
        }
        st.last_check = Instant::now();
        unsafe {
            let mut hdesk = OpenInputDesktop(0, 0, GENERIC_ALL_ACCESS);
            if hdesk == 0 {
                hdesk = OpenInputDesktop(0, 0, DESKTOP_SWITCH_AND_IO);
            }
            if hdesk == 0 {
                return false;
            }
            let live_name = query_desktop_name(hdesk);
            let need_switch = force_rebind
                || st.attached_hdesk == 0
                || (!live_name.is_empty() && live_name != st.attached_name);
            if !need_switch {
                let _ = CloseDesktop(hdesk);
                return true;
            }
            if SetThreadDesktop(hdesk) != 0 {
                let prev = st.attached_hdesk;
                st.attached_hdesk = hdesk;
                let changed = !live_name.is_empty() && live_name != st.attached_name;
                if !live_name.is_empty() {
                    st.attached_name = live_name.clone();
                }
                drop(st);
                if prev != 0 && prev != hdesk {
                    let _ = CloseDesktop(prev);
                }
                if changed {
                    invalidate_display_layout_cache();
                    tracing::info!("InputInjector rebound to active Windows desktop '{live_name}'");
                }
                true
            } else {
                let _ = CloseDesktop(hdesk);
                false
            }
        }
    }

    fn send_inputs(inputs: &[INPUT], is_edge: bool) -> anyhow::Result<()> {
        unsafe {
            let mut sent = SendInput(inputs, size_of::<INPUT>() as i32);
            if sent == 0 && ensure_thread_on_input_desktop(true, true) {
                sent = SendInput(inputs, size_of::<INPUT>() as i32);
            }
            if sent == 0 && is_edge {
                // Brief retry across `Default <-> Winlogon` desktop fade transitions so a UAC click
                // or Lock Screen keystroke never drops mid-switch.
                std::thread::sleep(Duration::from_millis(12));
                if ensure_thread_on_input_desktop(true, true) {
                    sent = SendInput(inputs, size_of::<INPUT>() as i32);
                }
            }
            if sent == 0 {
                if !super::is_process_elevated() {
                    tracing::debug!(
                        "SendInput blocked by UIPI (run Host as Administrator to control elevated windows)"
                    );
                    anyhow::bail!(
                        "Input blocked (UIPI): foreground window is Admin — run Host as Admin"
                    );
                } else {
                    tracing::debug!("SendInput blocked by Secure Desktop (UAC or Lock Screen)");
                    anyhow::bail!(
                        "Input paused: Windows UAC prompt or Lock Screen is active on Host"
                    );
                }
            }
        }
        Ok(())
    }

    pub fn warp_cursor_center(rect: (i32, i32, i32, i32)) {
        #[repr(C)]
        struct RawPt {
            x: i32,
            y: i32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetCursorPos(lp_point: *mut RawPt) -> i32;
            fn SetCursorPos(x: i32, y: i32) -> i32;
        }
        ensure_thread_per_monitor_dpi_v2();
        let (l, t, r, b) = rect;
        if r > l && b > t {
            let _ = ensure_thread_on_input_desktop(true, false);
            let cx = l + (r - l) / 2;
            let cy = t + (b - t) / 2;
            let nudge_x = if cx + 1 < r { cx + 1 } else { (cx - 1).max(l) };
            unsafe {
                let mut cur = RawPt { x: i32::MIN, y: i32::MIN };
                let _ = GetCursorPos(&mut cur);
                // Guarantee a distinct post-warp Win32 screen position so `DxgiCapturer` immediately
                // observes either a WDDM hardware cursor timestamp (`LastMouseUpdateTime != 0`) or a
                // DWM software-composited cursor dirty rect on Frame 1 after monitor switch/resize.
                if cur.x == cx && cur.y == cy {
                    let _ = SetCursorPos(nudge_x, cy);
                } else {
                    let _ = SetCursorPos(nudge_x, cy);
                    let _ = SetCursorPos(cx, cy);
                }
            }
        }
    }

    pub fn lock_workstation_win32() -> bool {
        let _ = ensure_thread_on_input_desktop(true, false);
        unsafe {
            let active_sid = windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId();
            if active_sid != 0xFFFF_FFFF {
                let mut raw_token: *mut std::ffi::c_void = std::ptr::null_mut();
                if WTSQueryUserToken(active_sid, &mut raw_token) != 0 && !raw_token.is_null() {
                    let mut imp_ok = false;
                    if ImpersonateLoggedOnUser(raw_token) != 0 {
                        imp_ok = LockWorkStation() != 0;
                        let _ = RevertToSelf();
                    }
                    std::thread::sleep(Duration::from_millis(80));
                    let on_winlogon = query_live_input_desktop_name()
                        .is_some_and(|n| n.eq_ignore_ascii_case("Winlogon"));
                    if !imp_ok || !on_winlogon {
                        let mut cmd_w: Vec<u16> = "rundll32.exe user32.dll,LockWorkStation"
                            .encode_utf16()
                            .chain(std::iter::once(0))
                            .collect();
                        let mut desk_w: Vec<u16> = "winsta0\\default"
                            .encode_utf16()
                            .chain(std::iter::once(0))
                            .collect();
                        let mut si = windows::Win32::System::Threading::STARTUPINFOW::default();
                        si.cb = size_of::<windows::Win32::System::Threading::STARTUPINFOW>() as u32;
                        si.lpDesktop = windows::core::PWSTR(desk_w.as_mut_ptr());
                        let mut pi =
                            windows::Win32::System::Threading::PROCESS_INFORMATION::default();
                        let spawn_res = windows::Win32::System::Threading::CreateProcessAsUserW(
                            windows::Win32::Foundation::HANDLE(raw_token),
                            windows::core::PCWSTR::null(),
                            windows::core::PWSTR(cmd_w.as_mut_ptr()),
                            None,
                            None,
                            false,
                            windows::Win32::System::Threading::CREATE_UNICODE_ENVIRONMENT
                                | windows::Win32::System::Threading::CREATE_NO_WINDOW,
                            None,
                            windows::core::PCWSTR::null(),
                            &si,
                            &mut pi,
                        );
                        if spawn_res.is_ok() {
                            let _ = windows::Win32::System::Threading::WaitForSingleObject(
                                pi.hProcess,
                                150,
                            );
                            let _ = windows::Win32::Foundation::CloseHandle(pi.hThread);
                            let _ = windows::Win32::Foundation::CloseHandle(pi.hProcess);
                        }
                    }
                    let _ = windows::Win32::Foundation::CloseHandle(
                        windows::Win32::Foundation::HANDLE(raw_token),
                    );
                    return true;
                }
            }
            LockWorkStation() != 0
        }
    }

    pub fn send_sas() -> bool {
        use windows::core::{s, PCSTR};
        use windows::Win32::Foundation::BOOL;
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

        unsafe {
            let Ok(hmod) = LoadLibraryA(s!("sas.dll")) else {
                return false;
            };
            let Some(proc) = GetProcAddress(hmod, PCSTR(b"SendSAS\0".as_ptr())) else {
                return false;
            };
            let send_sas_fn: extern "system" fn(BOOL) = std::mem::transmute(proc);
            send_sas_fn(BOOL(0));
            true
        }
    }
}
