mod clip_ipc;
pub mod clipboard;
pub mod dib_codec;
#[cfg(target_os = "windows")]
mod win_clip_helper;
#[cfg(target_os = "windows")]
mod win_clipboard;
#[cfg(target_os = "windows")]
mod win_ole_clipboard;
#[cfg(target_os = "macos")]
pub mod mac_clipboard;
#[cfg(target_os = "macos")]
mod mac_input;
#[cfg(target_os = "linux")]
mod linux_clipboard;
#[cfg(target_os = "linux")]
mod linux_input;

#[cfg(target_os = "windows")]
pub use win_clip_helper::run_windows_clipboard_helper_stdio;

#[cfg(target_os = "macos")]
pub use mac_input::{
    is_macos_accessibility_trusted, is_macos_screen_recording_trusted,
    macos_input_permission_state, open_macos_accessibility_settings,
    open_macos_screen_recording_settings,
};

#[cfg(not(target_os = "macos"))]
pub fn is_macos_accessibility_trusted(_prompt: bool) -> bool {
    true
}

#[cfg(not(target_os = "macos"))]
pub fn is_macos_screen_recording_trusted(_prompt: bool) -> bool {
    true
}

#[cfg(not(target_os = "macos"))]
pub fn macos_input_permission_state() -> (bool, bool) {
    (true, true)
}

#[cfg(not(target_os = "macos"))]
pub fn open_macos_accessibility_settings() {}

#[cfg(not(target_os = "macos"))]
pub fn open_macos_screen_recording_settings() {}

#[cfg(target_os = "linux")]
pub use linux_input::check_linux_input_readiness;

#[cfg(not(target_os = "linux"))]
pub fn check_linux_input_readiness() -> (bool, String) {
    (true, String::new())
}

pub use clipboard::{
    cleanup_stale_clipboard_batches, clipboard_staging_root, files_metadata_fingerprint,
    is_windows_system_profile_path, ClipboardBridge, ClipboardItem, LazyClipboardProvider,
    LazyFileRangeReader,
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

/// Returns `true` when the current process runs under `NT AUTHORITY\SYSTEM` (`AetherDeskSvc`
/// `--headless-host`). Cached once per process since a process's primary user SID never changes.
pub fn is_running_as_system() -> bool {
    #[cfg(target_os = "windows")]
    {
        win_imp::is_running_as_system_cached()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Returns `true` when the current process token carries `TokenUIAccess = 1` (required by
/// Windows 10/11 `win32kfull.sys` for `SendInput(Alt+Tab)` to open the native Task Switcher).
pub fn has_ui_access() -> bool {
    #[cfg(target_os = "windows")]
    {
        win_imp::has_ui_access_cached()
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
        #[cfg(target_os = "macos")]
        {
            mac_input::warp_cursor_center_macos(rect);
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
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
        #[cfg(target_os = "macos")]
        {
            mac_input::lock_workstation_macos()
        }
        #[cfg(target_os = "linux")]
        {
            linux_input::lock_workstation_linux()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Delivers a staged drag-and-drop file/folder batch directly into the remote OS window under
    /// `remote_norm_pos` on the active monitor (`monitor_index` / `monitor_rect`):
    /// - File Explorer (`CabinetWClass` / `ExploreWClass`) & Desktop (`Progman` / `WorkerW`):
    ///   stages `CF_HDROP` (`DROPEFFECT_COPY`) with monitor-exclusion markers, activates the
    ///   window, focuses the active visible `SHELLDLL_DefView -> DirectUIHWND / SysListView32`,
    ///   and injects atomic `Ctrl+V`.
    /// - Terminals & `#32770` Open/Save file-name `Edit`: pastes clean path text via `Ctrl+V`.
    /// - All other file-accepting windows (WeChat, QQ, browsers, Word/WPS, VS Code, Velo-MD, etc.):
    ///   stages `CF_HDROP` (+ companion PNG/DIB bitmap for single image files), activates the
    ///   window under the drop point, and injects `Ctrl+V`.
    /// Returns a concise target description for logging / UI notifications.
    pub fn deliver_dropped_files_to_remote_window(
        staged_paths: &[std::path::PathBuf],
        remote_norm_pos: Option<(u16, u16)>,
        monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        clipboard: Option<&ClipboardBridge>,
    ) -> String {
        #[cfg(target_os = "windows")]
        {
            win_imp::deliver_dropped_files_win32(
                staged_paths,
                remote_norm_pos,
                monitor_index,
                monitor_rect,
                clipboard,
            )
        }
        #[cfg(target_os = "macos")]
        {
            mac_input::deliver_dropped_files_macos(
                staged_paths,
                remote_norm_pos,
                monitor_index,
                monitor_rect,
                clipboard,
            )
        }
        #[cfg(target_os = "linux")]
        {
            linux_input::deliver_dropped_files_linux(
                staged_paths,
                remote_norm_pos,
                monitor_index,
                monitor_rect,
                clipboard,
            )
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = (remote_norm_pos, monitor_index, monitor_rect);
            if let Some(cb) = clipboard {
                cb.apply_remote_files(staged_paths.to_vec());
            }
            "目标窗口".to_string()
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
    #[cfg(target_os = "windows")]
    alt_tab_cycle: win_imp::WinAltTabCycle,
    #[cfg(target_os = "macos")]
    mac: mac_input::MacInjector,
    #[cfg(target_os = "linux")]
    linux: linux_input::LinuxInjector,
}

impl InputInjector {
    pub fn new() -> anyhow::Result<Self> {
        enable_per_monitor_dpi_awareness();
        #[cfg(target_os = "windows")]
        tracing::info!(
            "Win32 InputInjector context: elevated={}, system={}, ui_access={}",
            is_process_elevated(),
            is_running_as_system(),
            has_ui_access()
        );
        Ok(Self {
            active_monitor_index: 0,
            active_monitor_rect: None,
            held_buttons: Vec::new(),
            held_keys: Vec::new(),
            last_pos: (32768, 32768),
            #[cfg(target_os = "windows")]
            alt_tab_cycle: win_imp::WinAltTabCycle::default(),
            #[cfg(target_os = "macos")]
            mac: mac_input::MacInjector::new(),
            #[cfg(target_os = "linux")]
            linux: linux_input::LinuxInjector::new(),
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
        // Windows 10/11 `win32kfull.sys` silently drops `SendInput(Alt+Tab)` from ANY process
        // lacking `TokenUIAccess = 1` (and can also drop it on unsigned binaries or when another
        // remote desktop software's Host `WH_KEYBOARD_LL` hook swallows `Alt+Tab`).
        // - Without UIAccess: switch directly via `SwitchToThisWindow(..., TRUE)`.
        // - With UIAccess: try native `SendInput(Alt+Tab)` first so the native Task Switcher HUD
        //   appears when allowed; verify within 35ms whether the switcher opened or foreground
        //   changed, and seamlessly fall back to `SwitchToThisWindow` if silently swallowed!
        #[cfg(target_os = "windows")]
        if let InputEvent::KeyScanCode {
            scan_code,
            extended,
            pressed,
        } = *event
        {
            let sc = scan_code & 0xFF;
            let alt_held = self.held_keys.iter().any(|&(k, _)| (k & 0xFF) == 0x38);
            let win_held = self
                .held_keys
                .iter()
                .any(|&(k, _)| matches!(k & 0xFF, 0x5B | 0x5C));
            if !extended && sc == 0x0F && alt_held && !win_held {
                let reverse = self
                    .held_keys
                    .iter()
                    .any(|&(k, _)| matches!(k & 0xFF, 0x2A | 0x36));
                if !has_ui_access() || self.alt_tab_cycle.is_active() {
                    if pressed {
                        win_imp::step_alt_tab_fallback(&mut self.alt_tab_cycle, reverse);
                    }
                    return Ok(());
                }
                if pressed && !win_imp::is_task_switcher_foreground() {
                    let fg_before = win_imp::current_foreground_window();
                    let switcher_before = win_imp::is_task_switcher_visible();
                    self.held_keys.retain(|&k| k != (scan_code, extended));
                    self.held_keys.push((scan_code, extended));
                    let send_res = self.send(event);
                    // Poll up to 90ms in 15ms steps so Windows 11's XAML Alt+Tab switcher has
                    // time to materialize without being falsely cancelled, while returning in
                    // 15ms as soon as the native switcher becomes visible or foreground changes.
                    let mut took_effect = false;
                    for _ in 0..6 {
                        std::thread::sleep(std::time::Duration::from_millis(15));
                        if win_imp::did_alt_tab_take_effect(fg_before, switcher_before) {
                            took_effect = true;
                            break;
                        }
                    }
                    if !took_effect {
                        tracing::info!(
                            "native SendInput(Alt+Tab) had no effect after 90ms; activating AttachThreadInput window-switch fallback"
                        );
                        self.held_keys.retain(|&k| k != (scan_code, extended));
                        let _ = self.send(&InputEvent::KeyScanCode {
                            scan_code,
                            extended,
                            pressed: false,
                        });
                        win_imp::step_alt_tab_fallback(&mut self.alt_tab_cycle, reverse);
                    }
                    return send_res;
                }
            }
            if !pressed && sc == 0x38 && self.alt_tab_cycle.is_active() {
                self.alt_tab_cycle.reset();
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
        #[cfg(target_os = "windows")]
        self.alt_tab_cycle.reset();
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
        #[cfg(target_os = "macos")]
        {
            self.mac.inject(
                self.active_monitor_index,
                self.active_monitor_rect,
                event,
                &self.held_buttons,
            )
        }
        #[cfg(target_os = "linux")]
        {
            self.linux
                .inject(self.active_monitor_index, self.active_monitor_rect, event)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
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

/// Maps layout-invariant PS/2 Set-1 `(scan_code, extended)` keys (modifiers, system keys,
/// function keys, navigation arrows, numpad) directly to their Win32 `VK_*` constants.
pub fn ps2_scancode_to_invariant_vk(sc: u16, extended: bool) -> Option<u16> {
    let sc = sc & 0xFF;
    let vk = if extended {
        match sc {
            0x1C => 0x0D, // VK_RETURN (Numpad Enter)
            0x1D => 0xA3, // VK_RCONTROL
            0x35 => 0x6F, // VK_DIVIDE
            0x37 => 0x2C, // VK_SNAPSHOT (PrintScreen)
            0x38 => 0xA5, // VK_RMENU (Right Alt)
            0x45 => 0x90, // VK_NUMLOCK
            0x47 => 0x24, // VK_HOME
            0x48 => 0x26, // VK_UP
            0x49 => 0x21, // VK_PRIOR (PageUp)
            0x4B => 0x25, // VK_LEFT
            0x4D => 0x27, // VK_RIGHT
            0x4F => 0x23, // VK_END
            0x50 => 0x28, // VK_DOWN
            0x51 => 0x22, // VK_NEXT (PageDown)
            0x52 => 0x2D, // VK_INSERT
            0x53 => 0x2E, // VK_DELETE
            0x5B => 0x5B, // VK_LWIN
            0x5C => 0x5C, // VK_RWIN
            0x5D => 0x5D, // VK_APPS (ContextMenu)
            _ => return None,
        }
    } else {
        match sc {
            0x01 => 0x1B, // VK_ESCAPE
            0x0E => 0x08, // VK_BACK
            0x0F => 0x09, // VK_TAB
            0x1C => 0x0D, // VK_RETURN
            0x1D => 0xA2, // VK_LCONTROL
            0x2A => 0xA0, // VK_LSHIFT
            0x36 => 0xA1, // VK_RSHIFT
            0x37 => 0x6A, // VK_MULTIPLY
            0x38 => 0xA4, // VK_LMENU (Left Alt)
            0x39 => 0x20, // VK_SPACE
            0x3A => 0x14, // VK_CAPITAL (CapsLock)
            0x3B => 0x70, // VK_F1
            0x3C => 0x71, // VK_F2
            0x3D => 0x72, // VK_F3
            0x3E => 0x73, // VK_F4
            0x3F => 0x74, // VK_F5
            0x40 => 0x75, // VK_F6
            0x41 => 0x76, // VK_F7
            0x42 => 0x77, // VK_F8
            0x43 => 0x78, // VK_F9
            0x44 => 0x79, // VK_F10
            0x45 => 0x13, // VK_PAUSE
            0x46 => 0x91, // VK_SCROLL
            0x47 => 0x67, // VK_NUMPAD7
            0x48 => 0x68, // VK_NUMPAD8
            0x49 => 0x69, // VK_NUMPAD9
            0x4A => 0x6D, // VK_SUBTRACT
            0x4B => 0x64, // VK_NUMPAD4
            0x4C => 0x65, // VK_NUMPAD5
            0x4D => 0x66, // VK_NUMPAD6
            0x4E => 0x6B, // VK_ADD
            0x4F => 0x61, // VK_NUMPAD1
            0x50 => 0x62, // VK_NUMPAD2
            0x51 => 0x63, // VK_NUMPAD3
            0x52 => 0x60, // VK_NUMPAD0
            0x53 => 0x6E, // VK_DECIMAL
            0x56 => 0xE2, // VK_OEM_102
            0x57 => 0x7A, // VK_F11
            0x58 => 0x7B, // VK_F12
            0x64 => 0x7C, // VK_F13
            0x65 => 0x7D, // VK_F14
            0x66 => 0x7E, // VK_F15
            0x67 => 0x7F, // VK_F16
            0x68 => 0x80, // VK_F17
            0x69 => 0x81, // VK_F18
            0x6A => 0x82, // VK_F19
            0x6B => 0x83, // VK_F20
            0x6C => 0x84, // VK_F21
            0x6D => 0x85, // VK_F22
            0x6E => 0x86, // VK_F23
            0x76 => 0x87, // VK_F24
            _ => return None,
        }
    };
    Some(vk)
}

/// Standard US QWERTY fallback `PS/2 Set-1 -> Win32 VK` table used when `MapVirtualKeyExW`
/// returns `0` (e.g. headless `NT AUTHORITY\SYSTEM` service thread or Winlogon desktop).
pub fn ps2_scancode_to_us_fallback_vk(sc: u16) -> u16 {
    match sc & 0xFF {
        0x02 => b'1' as u16,
        0x03 => b'2' as u16,
        0x04 => b'3' as u16,
        0x05 => b'4' as u16,
        0x06 => b'5' as u16,
        0x07 => b'6' as u16,
        0x08 => b'7' as u16,
        0x09 => b'8' as u16,
        0x0A => b'9' as u16,
        0x0B => b'0' as u16,
        0x0C => 0xBD, // VK_OEM_MINUS
        0x0D => 0xBB, // VK_OEM_PLUS
        0x10 => b'Q' as u16,
        0x11 => b'W' as u16,
        0x12 => b'E' as u16,
        0x13 => b'R' as u16,
        0x14 => b'T' as u16,
        0x15 => b'Y' as u16,
        0x16 => b'U' as u16,
        0x17 => b'I' as u16,
        0x18 => b'O' as u16,
        0x19 => b'P' as u16,
        0x1A => 0xDB, // VK_OEM_4 '['
        0x1B => 0xDD, // VK_OEM_6 ']'
        0x1E => b'A' as u16,
        0x1F => b'S' as u16,
        0x20 => b'D' as u16,
        0x21 => b'F' as u16,
        0x22 => b'G' as u16,
        0x23 => b'H' as u16,
        0x24 => b'J' as u16,
        0x25 => b'K' as u16,
        0x26 => b'L' as u16,
        0x27 => 0xBA, // VK_OEM_1 ';'
        0x28 => 0xDE, // VK_OEM_7 '\''
        0x29 => 0xC0, // VK_OEM_3 '`'
        0x2B => 0xDC, // VK_OEM_5 '\\'
        0x2C => b'Z' as u16,
        0x2D => b'X' as u16,
        0x2E => b'C' as u16,
        0x2F => b'V' as u16,
        0x30 => b'B' as u16,
        0x31 => b'N' as u16,
        0x32 => b'M' as u16,
        0x33 => 0xBC, // VK_OEM_COMMA
        0x34 => 0xBE, // VK_OEM_PERIOD
        0x35 => 0xBF, // VK_OEM_2 '/'
        _ => 0,
    }
}

/// Returns `true` for PS/2 Set-1 system/modifier/task-switch keys that should be injected with
/// hardware `KEYEVENTF_SCANCODE` (`wVk = 0, wScan = sc`) on Windows 10/11 — matching Sunshine
/// (`input.cpp`), RustDesk (`rdev::simulate_code`), and TigerVNC (`doScanCodeEvent`) — so
/// `win32kfull` processes `Win`, `Win+*`, `Alt+Tab`, `Ctrl+Alt+Tab`, `Alt+Esc`, `Alt+Space`,
/// `Alt+F4`, and `Ctrl+Esc` through the authentic hardware keyboard path.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn should_use_scancode_mode_win32(sc: u16, extended: bool) -> bool {
    let sc = sc & 0xFF;
    if extended {
        matches!(sc, 0x1D | 0x38 | 0x5B | 0x5C | 0x5D) // RCtrl, RAlt, LWin, RWin, Apps
    } else {
        matches!(sc, 0x01 | 0x0F | 0x1D | 0x2A | 0x36 | 0x38) // Esc, Tab, LCtrl, LShift, RShift, LAlt
    }
}

/// Computes the next window index for non-UIAccess `Alt+Tab` / `Alt+Shift+Tab` fallback cycling.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn alt_tab_cycle_next_index(current: usize, len: usize, reverse: bool) -> Option<usize> {
    if len == 0 {
        return None;
    }
    if len == 1 {
        return Some(0);
    }
    let cur = current % len;
    if reverse {
        Some((cur + len - 1) % len)
    } else {
        Some((cur + 1) % len)
    }
}

/// Returns `true` for known Windows 10/11 native Alt+Tab Task Switcher window class names.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_windows_task_switcher_class(cls: &str) -> bool {
    matches!(
        cls,
        "MultitaskingViewFrame"
            | "TaskSwitcherWnd"
            | "XamlExplorerHostIslandWindow"
            | "ForegroundStaging"
    )
}

#[cfg(test)]
mod scancode_vk_tests {
    use super::{
        alt_tab_cycle_next_index, is_windows_task_switcher_class, ps2_scancode_to_invariant_vk,
        ps2_scancode_to_us_fallback_vk, should_use_scancode_mode_win32,
    };

    #[test]
    fn test_ps2_scancode_to_win32_vk_mapping() {
        assert_eq!(ps2_scancode_to_invariant_vk(0x5B, true), Some(0x5B)); // VK_LWIN
        assert_eq!(ps2_scancode_to_invariant_vk(0x5C, true), Some(0x5C)); // VK_RWIN
        assert_eq!(ps2_scancode_to_invariant_vk(0x38, false), Some(0xA4)); // VK_LMENU
        assert_eq!(ps2_scancode_to_invariant_vk(0x38, true), Some(0xA5)); // VK_RMENU
        assert_eq!(ps2_scancode_to_invariant_vk(0x1D, false), Some(0xA2)); // VK_LCONTROL
        assert_eq!(ps2_scancode_to_invariant_vk(0x1D, true), Some(0xA3)); // VK_RCONTROL
        assert_eq!(ps2_scancode_to_invariant_vk(0x2A, false), Some(0xA0)); // VK_LSHIFT
        assert_eq!(ps2_scancode_to_invariant_vk(0x36, false), Some(0xA1)); // VK_RSHIFT
        assert_eq!(ps2_scancode_to_invariant_vk(0x3E, false), Some(0x73)); // VK_F4
        assert_eq!(ps2_scancode_to_invariant_vk(0x4B, true), Some(0x25)); // VK_LEFT
        assert_eq!(ps2_scancode_to_invariant_vk(0x4B, false), Some(0x64)); // VK_NUMPAD4
        assert_eq!(ps2_scancode_to_us_fallback_vk(0x1E), b'A' as u16);
        assert_eq!(ps2_scancode_to_us_fallback_vk(0x20), b'D' as u16);
        assert_eq!(ps2_scancode_to_us_fallback_vk(0x12), b'E' as u16);
        assert_eq!(ps2_scancode_to_us_fallback_vk(0x13), b'R' as u16);
        assert_eq!(ps2_scancode_to_us_fallback_vk(0x2F), b'V' as u16);
    }

    #[test]
    fn test_win32_scancode_mode_and_alt_tab_cycle_math() {
        assert!(should_use_scancode_mode_win32(0x38, false)); // LAlt
        assert!(should_use_scancode_mode_win32(0x38, true)); // RAlt
        assert!(should_use_scancode_mode_win32(0x0F, false)); // Tab
        assert!(should_use_scancode_mode_win32(0x1D, false)); // LCtrl
        assert!(should_use_scancode_mode_win32(0x5B, true)); // LWin uses hardware scancode + extended
        assert!(should_use_scancode_mode_win32(0x5C, true)); // RWin uses hardware scancode + extended
        assert!(should_use_scancode_mode_win32(0x5D, true)); // Apps uses hardware scancode + extended
        assert!(!should_use_scancode_mode_win32(0x1E, false)); // 'A' keeps layout VK

        assert_eq!(alt_tab_cycle_next_index(0, 0, false), None);
        assert_eq!(alt_tab_cycle_next_index(0, 1, false), Some(0));
        assert_eq!(alt_tab_cycle_next_index(0, 3, false), Some(1));
        assert_eq!(alt_tab_cycle_next_index(2, 3, false), Some(0));
        assert_eq!(alt_tab_cycle_next_index(0, 3, true), Some(2));
        assert_eq!(alt_tab_cycle_next_index(2, 3, true), Some(1));
        assert!(is_windows_task_switcher_class("MultitaskingViewFrame"));
        assert!(is_windows_task_switcher_class("XamlExplorerHostIslandWindow"));
        assert!(is_windows_task_switcher_class("TaskSwitcherWnd"));
        assert!(!is_windows_task_switcher_class("Notepad"));
    }
}

#[cfg(target_os = "windows")]
mod win_imp {
    use aether_proto::{InputEvent, MouseButtonKind};
    use std::{
        mem::size_of,
        sync::{
            atomic::{AtomicU32, Ordering},
            Mutex, OnceLock,
        },
        time::{Duration, Instant},
    };
    use windows::Win32::{
        Foundation::{CloseHandle, BOOL, HANDLE, LPARAM, RECT},
        Graphics::Gdi::{EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO},
        Security::{
            GetTokenInformation, IsWellKnownSid, TokenUser, WinLocalSystemSid,
            TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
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

    const TOKEN_UI_ACCESS_CLASS: TOKEN_INFORMATION_CLASS = TOKEN_INFORMATION_CLASS(26);
    const VK_NONAME_U16: u16 = 0xE8;
    static SYS_KEY_INJECT_DIAG: AtomicU32 = AtomicU32::new(0);

    pub fn is_running_as_system_cached() -> bool {
        static CACHED: OnceLock<bool> = OnceLock::new();
        *CACHED.get_or_init(|| unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            if needed == 0 {
                let _ = CloseHandle(token);
                return false;
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast::<std::ffi::c_void>()),
                needed,
                &mut needed,
            )
            .is_ok();
            let _ = CloseHandle(token);
            if !ok || buf.len() < size_of::<TOKEN_USER>() {
                return false;
            }
            let tu = &*(buf.as_ptr() as *const TOKEN_USER);
            IsWellKnownSid(tu.User.Sid, WinLocalSystemSid).as_bool()
        })
    }

    pub fn has_ui_access_cached() -> bool {
        static CACHED: OnceLock<bool> = OnceLock::new();
        *CACHED.get_or_init(|| unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut ui_access: u32 = 0;
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_UI_ACCESS_CLASS,
                Some((&mut ui_access as *mut u32).cast::<std::ffi::c_void>()),
                size_of::<u32>() as u32,
                &mut ret_len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && ui_access != 0
        })
    }

    #[derive(Default)]
    pub struct WinAltTabCycle {
        windows: Vec<isize>,
        index: usize,
        active: bool,
        logged_once: bool,
    }

    impl WinAltTabCycle {
        pub fn is_active(&self) -> bool {
            self.active
        }

        pub fn reset(&mut self) {
            self.windows.clear();
            self.index = 0;
            self.active = false;
        }
    }

    unsafe fn is_window_dwm_cloaked(hwnd: isize) -> bool {
        use windows::core::{s, PCSTR};
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
        type DwmGetAttrFn =
            unsafe extern "system" fn(isize, u32, *mut std::ffi::c_void, u32) -> i32;
        static FN_PTR: OnceLock<Option<DwmGetAttrFn>> = OnceLock::new();
        let func = *FN_PTR.get_or_init(|| {
            let hmod = LoadLibraryA(s!("dwmapi.dll")).ok()?;
            let proc = GetProcAddress(hmod, PCSTR(b"DwmGetWindowAttribute\0".as_ptr()))?;
            Some(std::mem::transmute::<_, DwmGetAttrFn>(proc))
        });
        let Some(dwm_get) = func else {
            return false;
        };
        const DWMWA_CLOAKED: u32 = 14;
        let mut cloaked: u32 = 0;
        dwm_get(
            hwnd,
            DWMWA_CLOAKED,
            (&mut cloaked as *mut u32).cast::<std::ffi::c_void>(),
            size_of::<u32>() as u32,
        ) == 0
            && cloaked != 0
    }

    unsafe extern "system" fn enum_alt_tab_windows_proc(hwnd: isize, lparam: isize) -> i32 {
        const GW_OWNER: u32 = 4;
        const GWL_EXSTYLE: i32 = -20;
        const WS_EX_TOOLWINDOW: i32 = 0x0000_0080;
        const WS_EX_APPWINDOW: i32 = 0x0004_0000;
        const WS_EX_NOACTIVATE: i32 = 0x0800_0000;
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE);
        if (ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0 {
            return 1;
        }
        if GetWindow(hwnd, GW_OWNER) != 0 && (ex_style & WS_EX_APPWINDOW) == 0 {
            return 1;
        }
        if GetWindowTextLengthW(hwnd) <= 0 {
            return 1;
        }
        if is_window_dwm_cloaked(hwnd) {
            return 1;
        }
        let mut cls = [0u16; 64];
        let cls_len = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
        if cls_len > 0 {
            let name = String::from_utf16_lossy(&cls[..cls_len as usize]);
            if matches!(
                name.as_str(),
                "Progman"
                    | "WorkerW"
                    | "Shell_TrayWnd"
                    | "Shell_SecondaryTrayWnd"
                    | "Windows.UI.Core.CoreWindow"
            ) {
                return 1;
            }
        }
        let list = &mut *(lparam as *mut Vec<isize>);
        list.push(hwnd);
        1
    }

    pub fn current_foreground_window() -> isize {
        let _ = ensure_thread_on_input_desktop(true, false);
        unsafe { GetForegroundWindow() }
    }

    pub fn is_task_switcher_foreground() -> bool {
        unsafe {
            let fg = GetForegroundWindow();
            if fg == 0 {
                return false;
            }
            let mut cls = [0u16; 64];
            let len = GetClassNameW(fg, cls.as_mut_ptr(), cls.len() as i32);
            if len <= 0 {
                return false;
            }
            let name = String::from_utf16_lossy(&cls[..len as usize]);
            super::is_windows_task_switcher_class(&name)
        }
    }

    /// Detects visible Windows 10/11 Task Switcher overlays even before `GetForegroundWindow()`
    /// updates (important for Windows 11's XAML `XamlExplorerHostIslandWindow` / `MultitaskingViewFrame`).
    pub fn is_task_switcher_visible() -> bool {
        const CLASSES: &[&[u16]] = &[
            &[
                b'M' as u16, b'u' as u16, b'l' as u16, b't' as u16, b'i' as u16, b't' as u16,
                b'a' as u16, b's' as u16, b'k' as u16, b'i' as u16, b'n' as u16, b'g' as u16,
                b'V' as u16, b'i' as u16, b'e' as u16, b'w' as u16, b'F' as u16, b'r' as u16,
                b'a' as u16, b'm' as u16, b'e' as u16, 0,
            ],
            &[
                b'T' as u16, b'a' as u16, b's' as u16, b'k' as u16, b'S' as u16, b'w' as u16,
                b'i' as u16, b't' as u16, b'c' as u16, b'h' as u16, b'e' as u16, b'r' as u16,
                b'W' as u16, b'n' as u16, b'd' as u16, 0,
            ],
            &[
                b'X' as u16, b'a' as u16, b'm' as u16, b'l' as u16, b'E' as u16, b'x' as u16,
                b'p' as u16, b'l' as u16, b'o' as u16, b'r' as u16, b'e' as u16, b'r' as u16,
                b'H' as u16, b'o' as u16, b's' as u16, b't' as u16, b'I' as u16, b's' as u16,
                b'l' as u16, b'a' as u16, b'n' as u16, b'd' as u16, b'W' as u16, b'i' as u16,
                b'n' as u16, b'd' as u16, b'o' as u16, b'w' as u16, 0,
            ],
        ];
        unsafe {
            if is_task_switcher_foreground() {
                return true;
            }
            for cls in CLASSES {
                let hwnd = FindWindowW(cls.as_ptr(), std::ptr::null());
                if hwnd != 0 && IsWindowVisible(hwnd) != 0 && !is_window_dwm_cloaked(hwnd) {
                    return true;
                }
            }
            false
        }
    }

    pub fn did_alt_tab_take_effect(fg_before: isize, switcher_before: bool) -> bool {
        let fg_now = unsafe { GetForegroundWindow() };
        (fg_now != 0 && fg_now != fg_before)
            || is_task_switcher_foreground()
            || (!switcher_before && is_task_switcher_visible())
    }

    unsafe fn activate_window_reliably(target: isize) {
        const SW_RESTORE: i32 = 9;
        const ASFW_ANY: u32 = 0xFFFF_FFFF;
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        let fg = GetForegroundWindow();
        let cur_tid = GetCurrentThreadId();
        let fg_tid = if fg != 0 {
            GetWindowThreadProcessId(fg, std::ptr::null_mut())
        } else {
            0
        };
        let target_tid = GetWindowThreadProcessId(target, std::ptr::null_mut());
        let attached_fg =
            fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        let attached_target = target_tid != 0
            && target_tid != cur_tid
            && target_tid != fg_tid
            && AttachThreadInput(cur_tid, target_tid, 1) != 0;
        if IsIconic(target) != 0 {
            let _ = ShowWindow(target, SW_RESTORE);
        }
        let _ = BringWindowToTop(target);
        let _ = SetForegroundWindow(target);
        SwitchToThisWindow(target, 1);
        if attached_target {
            let _ = AttachThreadInput(cur_tid, target_tid, 0);
        }
        if attached_fg {
            let _ = AttachThreadInput(cur_tid, fg_tid, 0);
        }
    }

    /// Non-UIAccess / blocked-switcher `Alt+Tab` / `Alt+Shift+Tab` fallback window switcher.
    pub fn step_alt_tab_fallback(cycle: &mut WinAltTabCycle, reverse: bool) {
        let _ = ensure_thread_on_input_desktop(true, false);
        unsafe {
            if !cycle.active || cycle.windows.is_empty() {
                let mut list: Vec<isize> = Vec::with_capacity(16);
                let _ = EnumWindows(
                    enum_alt_tab_windows_proc,
                    (&mut list as *mut Vec<isize>) as isize,
                );
                if list.is_empty() {
                    return;
                }
                let fg = GetForegroundWindow();
                let start_idx = list.iter().position(|&h| h == fg).unwrap_or(0);
                cycle.windows = list;
                cycle.index = start_idx;
                cycle.active = true;
                // Tap silent `VK_NONAME (0xE8)` so releasing `Alt` after switching never triggers
                // the destination window's menu bar (`SC_KEYMENU`).
                let mask = [
                    INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(VK_NONAME_U16),
                                wScan: 0,
                                dwFlags: KEYBD_EVENT_FLAGS(0),
                                time: 0,
                                dwExtraInfo: aether_proto::AETHER_LOCAL_MASK_EXTRA_INFO,
                            },
                        },
                    },
                    INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(VK_NONAME_U16),
                                wScan: 0,
                                dwFlags: KEYEVENTF_KEYUP,
                                time: 0,
                                dwExtraInfo: aether_proto::AETHER_LOCAL_MASK_EXTRA_INFO,
                            },
                        },
                    },
                ];
                let _ = SendInput(&mask, size_of::<INPUT>() as i32);
                if !cycle.logged_once {
                    cycle.logged_once = true;
                    tracing::info!(
                        "Alt+Tab using AttachThreadInput Z-order fallback ({} windows; ui_access={})",
                        cycle.windows.len(),
                        has_ui_access_cached()
                    );
                }
            }
            if let Some(next_idx) =
                super::alt_tab_cycle_next_index(cycle.index, cycle.windows.len(), reverse)
            {
                cycle.index = next_idx;
                let target = cycle.windows[next_idx];
                activate_window_reliably(target);
            }
        }
    }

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

    fn resolve_monitor_pixel_and_vdesk(
        monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        norm_x: u16,
        norm_y: u16,
    ) -> ((i32, i32), (i32, i32)) {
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
        // During Windows Lock Screen (`Winlogon`) or monitor-off / MttVDD mode transitions,
        // `GetSystemMetrics(SM_CXVIRTUALSCREEN / SM_CYVIRTUALSCREEN)` can transiently return `0`;
        // clamping `0 -> 1` would divide by `1` and pin every mouse move/click to `(65535, 65535)`.
        // Fall back to the resolved monitor rect whenever virtual-screen dimensions are invalid.
        let mon_w = i64::from((mon_rect.right - mon_rect.left).max(1));
        let mon_h = i64::from((mon_rect.bottom - mon_rect.top).max(1));

        let (v_left, v_top, v_w, v_h) = unsafe {
            let raw_vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            let raw_vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if raw_vw > 1 && raw_vh > 1 {
                (
                    i64::from(GetSystemMetrics(SM_XVIRTUALSCREEN)),
                    i64::from(GetSystemMetrics(SM_YVIRTUALSCREEN)),
                    i64::from(raw_vw),
                    i64::from(raw_vh),
                )
            } else {
                (
                    i64::from(mon_rect.left),
                    i64::from(mon_rect.top),
                    mon_w,
                    mon_h,
                )
            }
        };

        let target_px_x = i64::from(mon_rect.left) + (i64::from(norm_x) * (mon_w - 1)) / 65535;
        let target_px_y = i64::from(mon_rect.top) + (i64::from(norm_y) * (mon_h - 1)) / 65535;

        let v_dx = (((target_px_x - v_left) * 65536 + 32768) / v_w).clamp(0, 65535) as i32;
        let v_dy = (((target_px_y - v_top) * 65536 + 32768) / v_h).clamp(0, 65535) as i32;
        ((target_px_x as i32, target_px_y as i32), (v_dx, v_dy))
    }

    fn map_monitor_norm_to_virtual_desk(
        monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        norm_x: u16,
        norm_y: u16,
    ) -> (i32, i32) {
        resolve_monitor_pixel_and_vdesk(monitor_index, monitor_rect, norm_x, norm_y).1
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
                            dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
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
                            dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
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
                                dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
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
                                dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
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
                                dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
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
                                dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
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
                let use_scancode_mode = sc != 0 && super::should_use_scancode_mode_win32(sc, is_ext);
                let (w_vk, mut flags) = if use_scancode_mode {
                    // Authentic hardware scancode injection (RustDesk `rdev::simulate_code` path)
                    // for `Alt`, `Tab`, `Ctrl`, `Shift`, `Esc` so `win32kfull` triggers native
                    // `Alt+Tab`, `Ctrl+Alt+Tab`, `Alt+Esc`, `Alt+Space`, `Alt+F4`, and `Ctrl+Esc`.
                    (0u16, KEYEVENTF_SCANCODE)
                } else {
                    let vk = resolve_win32_vk(sc, is_ext);
                    if vk != 0 {
                        (vk, KEYBD_EVENT_FLAGS(0))
                    } else {
                        (0u16, KEYEVENTF_SCANCODE)
                    }
                };
                if is_ext {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                if !pressed {
                    flags |= KEYEVENTF_KEYUP;
                }
                if matches!(sc, 0x5B | 0x5C | 0x0F)
                    && SYS_KEY_INJECT_DIAG.fetch_add(1, Ordering::Relaxed) < 16
                {
                    tracing::info!(
                        "Host SendInput key: sc=0x{:02X} ext={} pressed={} wVk=0x{:02X} scancode_mode={} ui_access={}",
                        sc,
                        is_ext,
                        pressed,
                        w_vk,
                        use_scancode_mode,
                        has_ui_access_cached()
                    );
                }
                send_inputs(
                    &[INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(w_vk),
                                wScan: sc,
                                dwFlags: flags,
                                time: 0,
                                dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
                            },
                        },
                    }],
                    true,
                )
            }
        }
    }

    fn resolve_win32_vk(sc: u16, extended: bool) -> u16 {
        if let Some(vk) = super::ps2_scancode_to_invariant_vk(sc, extended) {
            return vk;
        }
        const MAPVK_VSC_TO_VK_EX: u32 = 3;
        let mapped = unsafe {
            let fg = GetForegroundWindow();
            let fg_tid = if fg != 0 {
                GetWindowThreadProcessId(fg, std::ptr::null_mut())
            } else {
                0
            };
            let hkl = GetKeyboardLayout(fg_tid);
            if hkl != 0 {
                MapVirtualKeyExW(u32::from(sc), MAPVK_VSC_TO_VK_EX, hkl)
            } else {
                0
            }
        };
        if (1..=254).contains(&mapped) {
            mapped as u16
        } else {
            super::ps2_scancode_to_us_fallback_vk(sc)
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
                        dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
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
        fn GetForegroundWindow() -> isize;
        fn GetWindowThreadProcessId(hwnd: isize, lpdw_process_id: *mut u32) -> u32;
        fn GetKeyboardLayout(id_thread: u32) -> isize;
        fn MapVirtualKeyExW(u_code: u32, u_map_type: u32, dwhkl: isize) -> u32;
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32,
            lparam: isize,
        ) -> i32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn GetWindow(hwnd: isize, u_cmd: u32) -> isize;
        fn GetWindowLongW(hwnd: isize, n_index: i32) -> i32;
        fn GetWindowTextLengthW(hwnd: isize) -> i32;
        fn GetClassNameW(hwnd: isize, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
        fn IsIconic(hwnd: isize) -> i32;
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
        fn BringWindowToTop(hwnd: isize) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn AllowSetForegroundWindow(dw_process_id: u32) -> i32;
        fn AttachThreadInput(id_attach: u32, id_attach_to: u32, f_attach: i32) -> i32;
        fn SwitchToThisWindow(hwnd: isize, f_unknown: i32);
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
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

    const DF_ALLOWOTHERACCOUNTHOOK: u32 = 0x0001;
    const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
    const DESKTOP_SWITCH_AND_IO: u32 = 0x01FF;
    const UOI_NAME: i32 = 2;

    struct DesktopBindTracker {
        attached_hdesk: isize,
        attached_name: String,
        last_check: Instant,
    }

    impl Drop for DesktopBindTracker {
        fn drop(&mut self) {
            if self.attached_hdesk != 0 {
                unsafe {
                    let _ = CloseDesktop(self.attached_hdesk);
                }
                self.attached_hdesk = 0;
            }
        }
    }

    // Win32 `SetThreadDesktop` is strictly PER-THREAD, never process-global! Using thread-local
    // tracking ensures every newly spawned `input_handle` (after reconnect) and `cap_handle`
    // thread independently binds to the live `Default` / `Winlogon` desktop instead of inheriting
    // another thread's stale `attached_name` cache.
    thread_local! {
        static DESKTOP_BIND_STATE: std::cell::RefCell<DesktopBindTracker> =
            std::cell::RefCell::new(DesktopBindTracker {
                attached_hdesk: 0,
                attached_name: String::new(),
                last_check: Instant::now() - Duration::from_secs(1),
            });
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
            let mut hdesk = OpenInputDesktop(DF_ALLOWOTHERACCOUNTHOOK, 0, GENERIC_ALL_ACCESS);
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
        DESKTOP_BIND_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            if !force_check
                && !force_rebind
                && st.attached_hdesk != 0
                && st.last_check.elapsed() < Duration::from_millis(40)
            {
                return true;
            }
            st.last_check = Instant::now();
            unsafe {
                let mut hdesk = OpenInputDesktop(DF_ALLOWOTHERACCOUNTHOOK, 0, GENERIC_ALL_ACCESS);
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
                        tracing::info!(
                            "InputInjector rebound to active Windows desktop '{live_name}'"
                        );
                    }
                    true
                } else {
                    let _ = CloseDesktop(hdesk);
                    false
                }
            }
        })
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
                if !is_running_as_system_cached() && query_live_input_desktop_name().is_none() {
                    tracing::debug!(
                        "SendInput blocked by Windows Lock Screen / UAC Secure Desktop (requires AetherDeskSvc SYSTEM service)"
                    );
                    anyhow::bail!(
                        "被控端处于 Windows 锁屏或 UAC 安全桌面，当前未以系统服务运行，无法注入操作（请在被控端设置中启用开机自启/系统服务，或本地解锁后继续）"
                    );
                } else if !super::is_process_elevated() {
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

    pub fn deliver_dropped_files_win32(
        staged_paths: &[std::path::PathBuf],
        remote_norm_pos: Option<(u16, u16)>,
        monitor_index: u32,
        monitor_rect: Option<(i32, i32, i32, i32)>,
        clipboard: Option<&crate::ClipboardBridge>,
    ) -> String {
        #[repr(C)]
        struct RawPt {
            x: i32,
            y: i32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetCursorPos(lp_point: *mut RawPt) -> i32;
            fn SetCursorPos(x: i32, y: i32) -> i32;
            fn GetAncestor(hwnd: isize, ga_flags: u32) -> isize;
            fn GetClassNameW(hwnd: isize, lp_class_name: *mut u16, n_max_count: i32) -> i32;
            fn IsWindowVisible(hwnd: isize) -> i32;
            fn IsIconic(hwnd: isize) -> i32;
            fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
            fn GetForegroundWindow() -> isize;
            fn SetForegroundWindow(hwnd: isize) -> i32;
            fn BringWindowToTop(hwnd: isize) -> i32;
            fn AllowSetForegroundWindow(dw_process_id: u32) -> i32;
            fn GetWindowThreadProcessId(hwnd: isize, lpdw_process_id: *mut u32) -> u32;
            fn AttachThreadInput(id_attach: u32, id_attach_to: u32, f_attach: i32) -> i32;
            fn SetFocus(hwnd: isize) -> isize;
            fn EnumChildWindows(
                hwnd_parent: isize,
                lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32,
                lparam: isize,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentThreadId() -> u32;
        }

        const GA_ROOT: u32 = 2;
        const SW_RESTORE: i32 = 9;
        const ASFW_ANY: u32 = 0xFFFF_FFFF;

        unsafe fn class_name_of(hwnd: isize) -> String {
            if hwnd == 0 {
                return String::new();
            }
            let mut buf = [0u16; 128];
            let len = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if len > 0 {
                String::from_utf16_lossy(&buf[..len as usize])
            } else {
                String::new()
            }
        }

        unsafe extern "system" fn enum_find_visible_defview(hwnd: isize, lparam: isize) -> i32 {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let cls = class_name_of(hwnd);
            if cls == "SHELLDLL_DefView" {
                *(lparam as *mut isize) = hwnd;
                return 0;
            }
            1
        }

        unsafe extern "system" fn enum_find_visible_view_list(hwnd: isize, lparam: isize) -> i32 {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let cls = class_name_of(hwnd);
            if cls == "DirectUIHWND" || cls == "SysListView32" {
                *(lparam as *mut isize) = hwnd;
                return 0;
            }
            1
        }

        unsafe fn find_visible_explorer_view(root_hwnd: isize) -> isize {
            let mut def_view: isize = 0;
            let _ = EnumChildWindows(
                root_hwnd,
                enum_find_visible_defview,
                (&mut def_view as *mut isize) as isize,
            );
            if def_view == 0 {
                return 0;
            }
            let mut list_hwnd: isize = 0;
            let _ = EnumChildWindows(
                def_view,
                enum_find_visible_view_list,
                (&mut list_hwnd as *mut isize) as isize,
            );
            if list_hwnd != 0 {
                list_hwnd
            } else {
                def_view
            }
        }

        fn format_paths_for_terminal(paths: &[std::path::PathBuf]) -> String {
            paths
                .iter()
                .map(|p| {
                    let s = p.to_string_lossy();
                    if s.contains(' ') || s.contains('\t') {
                        format!("\"{s}\"")
                    } else {
                        s.into_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        }

        fn format_paths_for_dialog_edit(paths: &[std::path::PathBuf]) -> String {
            if paths.len() == 1 {
                paths[0].to_string_lossy().into_owned()
            } else {
                paths
                    .iter()
                    .map(|p| format!("\"{}\"", p.to_string_lossy()))
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        }

        if staged_paths.is_empty() {
            return "目标窗口".to_string();
        }

        ensure_thread_per_monitor_dpi_v2();
        let _ = ensure_thread_on_input_desktop(true, false);

        // 1. Resolve exact drop screen coordinates and move pointer onto the drop spot.
        let (px_x, px_y) = if let Some((nx, ny)) = remote_norm_pos {
            let ((x, y), (v_dx, v_dy)) =
                resolve_monitor_pixel_and_vdesk(monitor_index, monitor_rect, nx, ny);
            let move_in = INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: v_dx,
                        dy: v_dy,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                        time: 0,
                        dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
                    },
                },
            };
            if send_inputs(std::slice::from_ref(&move_in), false).is_err() {
                unsafe {
                    let _ = SetCursorPos(x, y);
                }
            }
            (x, y)
        } else {
            let mut cur = RawPt { x: 0, y: 0 };
            unsafe {
                let _ = GetCursorPos(&mut cur);
            }
            (cur.x, cur.y)
        };

        // 2. Hit-test target window under the drop coordinates.
        let (hwnd_at_pt, root_hwnd, child_class, root_class) = unsafe {
            let pt = windows::Win32::Foundation::POINT { x: px_x, y: px_y };
            let child = windows::Win32::UI::WindowsAndMessaging::WindowFromPoint(pt).0 as isize;
            let root = if child != 0 {
                let anc = GetAncestor(child, GA_ROOT);
                if anc != 0 {
                    anc
                } else {
                    child
                }
            } else {
                GetForegroundWindow()
            };
            (child, root, class_name_of(child), class_name_of(root))
        };

        let is_taskbar = matches!(
            root_class.as_str(),
            "Shell_TrayWnd" | "Shell_SecondaryTrayWnd"
        );
        let is_terminal = matches!(
            root_class.as_str(),
            "CASCADIA_HOSTING_WINDOW_CLASS"
                | "ConsoleWindowClass"
                | "mintty"
                | "VirtualConsoleClass"
        ) || child_class == "TermControl";
        let is_dialog_edit =
            root_class == "#32770" && matches!(child_class.as_str(), "Edit" | "RichEdit20W");
        let is_explorer = matches!(root_class.as_str(), "CabinetWClass" | "ExploreWClass");
        let explorer_view = if is_explorer || matches!(root_class.as_str(), "Progman" | "WorkerW")
        {
            unsafe { find_visible_explorer_view(root_hwnd) }
        } else {
            0
        };
        let is_desktop =
            matches!(root_class.as_str(), "Progman" | "WorkerW") && explorer_view != 0;

        let target_label = if is_explorer {
            "文件资源管理器"
        } else if is_desktop {
            "桌面"
        } else if is_terminal {
            "终端窗口"
        } else if is_dialog_edit {
            "文件选择对话框"
        } else if is_taskbar {
            "剪贴板(任务栏区域)"
        } else {
            "目标窗口"
        };

        tracing::info!(
            "drag-drop delivering {} item(s) at ({px_x}, {px_y}) -> root={root_class:?} child={child_class:?} ({target_label})",
            staged_paths.len()
        );

        // 3. Synchronously stage clipboard payload (with monitor-exclusion markers & shield so
        //    neither AetherDesk nor external clipboard managers echo the dropped batch back).
        if is_terminal {
            let text = format_paths_for_terminal(staged_paths);
            if let Some(cb) = clipboard {
                cb.apply_remote_text_sync(text);
            } else if let Ok(mut eng) = crate::win_clipboard::WinClipboardEngine::new() {
                let _ = eng.set_text(&text);
            }
        } else if is_dialog_edit {
            let text = format_paths_for_dialog_edit(staged_paths);
            if let Some(cb) = clipboard {
                cb.apply_remote_text_sync(text);
            } else if let Ok(mut eng) = crate::win_clipboard::WinClipboardEngine::new() {
                let _ = eng.set_text(&text);
            }
        } else if let Some(cb) = clipboard {
            cb.apply_remote_files(staged_paths.to_vec());
        } else if let Ok(mut eng) = crate::win_clipboard::WinClipboardEngine::new() {
            let _ = eng.set_file_list(staged_paths);
        }

        if root_hwnd == 0 || is_taskbar {
            return target_label.to_string();
        }

        // 4. Activate target window and focus the exact file-list / drop pane before Ctrl+V.
        let mut focus_switched = false;
        unsafe {
            let prev_fg = GetForegroundWindow();
            if prev_fg != root_hwnd {
                focus_switched = true;
            }
            if IsIconic(root_hwnd) != 0 {
                let _ = ShowWindow(root_hwnd, SW_RESTORE);
            }
            let cur_tid = GetCurrentThreadId();
            let fg_tid = if prev_fg != 0 {
                GetWindowThreadProcessId(prev_fg, std::ptr::null_mut())
            } else {
                0
            };
            let target_tid = GetWindowThreadProcessId(root_hwnd, std::ptr::null_mut());

            let attached_fg = fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
            let attached_target = target_tid != 0
                && target_tid != cur_tid
                && target_tid != fg_tid
                && AttachThreadInput(cur_tid, target_tid, 1) != 0;

            let _ = AllowSetForegroundWindow(ASFW_ANY);
            let _ = BringWindowToTop(root_hwnd);
            let _ = SetForegroundWindow(root_hwnd);

            if (is_explorer || is_desktop) && explorer_view != 0 {
                let _ = SetFocus(explorer_view);
            } else if hwnd_at_pt != 0 && hwnd_at_pt != root_hwnd && is_dialog_edit {
                let _ = SetFocus(hwnd_at_pt);
            }

            if attached_target {
                let _ = AttachThreadInput(cur_tid, target_tid, 0);
            }
            if attached_fg {
                let _ = AttachThreadInput(cur_tid, fg_tid, 0);
            }
        }

        std::thread::sleep(Duration::from_millis(if focus_switched { 60 } else { 35 }));

        // 5. Inject clean atomic `Ctrl+V` (VK_LCONTROL=0xA2 / 0x1D, 'V'=0x56 / 0x2F).
        let press_ctrl_v = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0xA2),
                        wScan: 0x1D,
                        dwFlags: KEYBD_EVENT_FLAGS(0),
                        time: 0,
                        dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(b'V' as u16),
                        wScan: 0x2F,
                        dwFlags: KEYBD_EVENT_FLAGS(0),
                        time: 0,
                        dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
                    },
                },
            },
        ];
        let release_ctrl_v = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(b'V' as u16),
                        wScan: 0x2F,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0xA2),
                        wScan: 0x1D,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: aether_proto::AETHER_INJECTED_EXTRA_INFO,
                    },
                },
            },
        ];

        if let Err(err) = send_inputs(&press_ctrl_v, true) {
            tracing::warn!("drag-drop Ctrl+V down failed: {err:#}");
        } else {
            std::thread::sleep(Duration::from_millis(15));
            let _ = send_inputs(&release_ctrl_v, true);
        }

        target_label.to_string()
    }
}
