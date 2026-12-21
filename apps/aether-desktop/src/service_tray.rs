//! Windows System Tray icon (with Show / Quit context menu) and SYSTEM Windows Service
//! (`AetherDeskSvc`) for unattended lock-screen / Winlogon / UAC Secure Desktop access.

#[cfg(target_os = "windows")]
mod win_impl {
    use std::ffi::c_void;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows::core::{w, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{BOOL, CloseHandle, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId,
        TOKEN_ALL_ACCESS, TOKEN_INFORMATION_CLASS,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows::Win32::System::Services::{
        CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
        OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus,
        StartServiceCtrlDispatcherW, StartServiceW, SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT,
        SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows::Win32::System::Threading::{
        AttachThreadInput, CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId,
        GetCurrentThreadId, OpenProcessToken, TerminateProcess, WaitForSingleObject,
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, AppendMenuW, BringWindowToTop, CreatePopupMenu, CreateWindowExW,
        DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, EnumWindows, FindWindowW,
        GetCursorPos, GetForegroundWindow, GetMessageW, GetWindowThreadProcessId, IsWindowVisible,
        LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        SetWindowPos, ShowWindow, TrackPopupMenu, TranslateMessage, ASFW_ANY, HWND_NOTOPMOST,
        HWND_TOPMOST, IDI_APPLICATION, MF_STRING, MSG, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW,
        SW_RESTORE, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_RBUTTONUP, WNDCLASSW,
    };

    const SERVICE_NAME_STR: &str = "AetherDeskSvc";
    const SERVICE_ACCEPT_PRESHUTDOWN: u32 = 0x0000_0100;
    const SERVICE_CONTROL_PRESHUTDOWN: u32 = 0x0000_000F;
    const WM_QUERYENDSESSION: u32 = 0x0011;
    const WM_ENDSESSION: u32 = 0x0016;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 42;
    const WM_WAKE_EXISTING: u32 = WM_APP + 43;
    const WM_SHUTDOWN_TRAY: u32 = WM_APP + 44;
    const CMD_SHOW_WINDOW: usize = 1001;
    const CMD_QUIT_APP: usize = 1002;
    const HKEY_CURRENT_USER: isize = (0x8000_0001u32 as i32) as isize;
    const HKEY_LOCAL_MACHINE: isize = (0x8000_0002u32 as i32) as isize;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_WRITE: u32 = 0x0002_0006;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const AUTOSTART_RUN_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const AUTOSTART_VALUE_NAME: &str = "AetherDesk";
    const SDDL_REVISION_1: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
    const TOKEN_UI_ACCESS_CLASS: TOKEN_INFORMATION_CLASS = TOKEN_INFORMATION_CLASS(26);

    #[repr(C)]
    struct LuidRaw {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    struct LuidAndAttributesRaw {
        luid: LuidRaw,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenPrivilegesRaw {
        privilege_count: u32,
        privileges: [LuidAndAttributesRaw; 1],
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            h_key: isize,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const c_void,
            phk_result: *mut isize,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            h_key: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: isize,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            h_key: isize,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegDeleteValueW(h_key: isize, lp_value_name: *const u16) -> i32;
        fn RegCloseKey(h_key: isize) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn SetFileSecurityW(
            lp_file_name: *const u16,
            security_information: u32,
            p_security_descriptor: *mut c_void,
        ) -> i32;
        fn LookupPrivilegeValueW(
            lp_system_name: *const u16,
            lp_name: *const u16,
            lp_luid: *mut LuidRaw,
        ) -> i32;
        fn AdjustTokenPrivileges(
            token_handle: *mut c_void,
            disable_all_privileges: i32,
            new_state: *const TokenPrivilegesRaw,
            buffer_length: u32,
            previous_state: *mut c_void,
            return_length: *mut u32,
        ) -> i32;
        fn ChangeServiceConfigW(
            h_service: *mut c_void,
            dw_service_type: u32,
            dw_start_type: u32,
            dw_error_control: u32,
            lp_binary_path_name: *const u16,
            lp_load_order_group: *const u16,
            lpdw_tag_id: *mut u32,
            lp_dependencies: *const u16,
            lp_service_start_name: *const u16,
            lp_password: *const u16,
            lp_display_name: *const u16,
        ) -> i32;
        fn QueryServiceConfigW(
            h_service: *mut c_void,
            lp_service_config: *mut c_void,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
        ) -> i32;
    }

    #[repr(C)]
    struct QueryServiceConfigRaw {
        dw_service_type: u32,
        dw_start_type: u32,
        dw_error_control: u32,
        lp_binary_path_name: *mut u16,
        lp_load_order_group: *mut u16,
        dw_tag_id: u32,
        lp_dependencies: *mut u16,
        lp_service_start_name: *mut u16,
        lp_display_name: *mut u16,
    }

    #[repr(C)]
    struct WtsSessionInfoW {
        session_id: u32,
        win_station_name: *mut u16,
        state: i32,
    }

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> isize;
        #[link_name = "GetModuleHandleW"]
        fn GetModuleHandleWRaw(lp_module_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowTextW(h_wnd: *mut c_void, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetClassNameW(h_wnd: *mut c_void, lp_class_name: *mut u16, n_max_count: i32) -> i32;
    }

    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSSendMessageW(
            h_server: *mut c_void,
            session_id: u32,
            p_title: *const u16,
            title_length: u32,
            p_message: *const u16,
            message_length: u32,
            style: u32,
            timeout: u32,
            p_response: *mut u32,
            b_wait: i32,
        ) -> i32;
        fn WTSEnumerateSessionsW(
            h_server: *mut c_void,
            reserved: u32,
            version: u32,
            pp_session_info: *mut *mut WtsSessionInfoW,
            p_count: *mut u32,
        ) -> i32;
        fn WTSFreeMemory(p_memory: *mut c_void);
        fn WTSQueryUserToken(session_id: u32, ph_token: *mut *mut c_void) -> i32;
    }

    unsafe fn active_interactive_session_id() -> u32 {
        let mut infos: *mut WtsSessionInfoW = std::ptr::null_mut();
        let mut count: u32 = 0;
        if WTSEnumerateSessionsW(std::ptr::null_mut(), 0, 1, &mut infos, &mut count) != 0
            && !infos.is_null()
        {
            let slice = std::slice::from_raw_parts(infos, count as usize);
            // `WTSActive == 0`: handles both active Console sessions and active RDP sessions.
            let active_sid = slice
                .iter()
                .find(|s| s.state == 0 && s.session_id != 0 && s.session_id != 0xFFFF_FFFF)
                .map(|s| s.session_id);
            WTSFreeMemory(infos.cast::<c_void>());
            if let Some(sid) = active_sid {
                return sid;
            }
        }
        WTSGetActiveConsoleSessionId()
    }

    unsafe fn session_has_logged_in_user(session_id: u32) -> bool {
        if session_id == 0xFFFF_FFFF {
            return false;
        }
        let mut raw_token: *mut c_void = std::ptr::null_mut();
        if WTSQueryUserToken(session_id, &mut raw_token) != 0 && !raw_token.is_null() {
            let _ = CloseHandle(HANDLE(raw_token));
            true
        } else {
            false
        }
    }

    fn service_status_has_active_sharing() -> bool {
        let path = shared_programdata_dir().join("service_host_status.json");
        let Ok(raw) = std::fs::read_to_string(path) else {
            return false;
        };
        serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|v| {
                v.get("active_sharing_banner")
                    .and_then(|b| b.as_str())
                    .map(|s| !s.trim().is_empty())
            })
            .unwrap_or(false)
    }

    /// Returns `true` when an interactive AetherDesk GUI instance (hidden tray window) is active
    /// in the current desktop session so `--headless-host` can route manual approval requests to it.
    pub fn is_gui_instance_running() -> bool {
        unsafe {
            FindWindowW(w!("AetherDeskTrayWindow"), PCWSTR::null())
                .map(|h| !h.0.is_null())
                .unwrap_or(false)
        }
    }

    pub fn is_system_tray_available() -> bool {
        true
    }

    /// Displays a native Windows desktop confirmation modal via `WTSSendMessageW` in the active
    /// console session when `AetherDeskSvc` receives a connection while the GUI Launcher is closed.
    /// Returns `Some(true)` on Yes (`IDYES = 6`), `Some(false)` on No (`IDNO = 7`), or `None` on timeout/error.
    pub fn prompt_console_manual_approval(
        caller_code_pretty: &str,
        auth_method_zh: &str,
        timeout_secs: u32,
    ) -> Option<bool> {
        unsafe {
            let active_sid = WTSGetActiveConsoleSessionId();
            if active_sid == 0xFFFF_FFFF {
                return None;
            }
            let title = "AetherDesk 远程控制二次验证";
            let body = format!(
                "远程设备 {caller_code_pretty}（{auth_method_zh}）请求远程控制本机桌面。\n\n是否接受本次远程控制？（{timeout_secs} 秒未确认将自动拒绝）"
            );
            let mut title_w: Vec<u16> = title.encode_utf16().collect();
            let title_bytes = (title_w.len() * 2) as u32;
            title_w.push(0);

            let mut body_w: Vec<u16> = body.encode_utf16().collect();
            let body_bytes = (body_w.len() * 2) as u32;
            body_w.push(0);

            // MB_YESNO (0x04) | MB_ICONQUESTION (0x20) | MB_SETFOREGROUND (0x10000) | MB_TOPMOST (0x40000)
            const STYLE: u32 = 0x0005_0024;
            let mut response: u32 = 0;
            let ok = WTSSendMessageW(
                std::ptr::null_mut(),
                active_sid,
                title_w.as_ptr(),
                title_bytes,
                body_w.as_ptr(),
                body_bytes,
                STYLE,
                timeout_secs,
                &mut response,
                1,
            );
            if ok == 0 {
                return None;
            }
            match response {
                6 => Some(true),  // IDYES
                7 => Some(false), // IDNO
                _ => None,        // IDTIMEOUT (32000) or IDASYNC / error
            }
        }
    }

    static SERVICE_STOPPED_FLAG: AtomicBool = AtomicBool::new(false);
    static mut STATUS_HANDLE: SERVICE_STATUS_HANDLE = SERVICE_STATUS_HANDLE(std::ptr::null_mut());
    static mut TRAY_SHOW_CB: Option<Box<dyn Fn() + Send + Sync>> = None;
    static mut TRAY_QUIT_CB: Option<Box<dyn Fn() + Send + Sync>> = None;
    static TRAY_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
    static MAIN_SUBCLASS_HWND: std::sync::atomic::AtomicIsize =
        std::sync::atomic::AtomicIsize::new(0);

    const MAIN_WINDOW_SUBCLASS_ID: usize = 0xAE74_E201;
    const GWL_STYLE: i32 = -16;
    const GWL_EXSTYLE: i32 = -20;
    const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
    const WS_THICKFRAME: u32 = 0x0004_0000;
    const SWP_NOZORDER_RAW: u32 = 0x0004;
    const SWP_NOACTIVATE_RAW: u32 = 0x0010;
    const SWP_FRAMECHANGED_RAW: u32 = 0x0020;
    const SWP_NOMOVE_RAW: u32 = 0x0002;
    const SWP_NOSIZE_RAW: u32 = 0x0001;
    const WM_SIZE_RAW: u32 = 0x0005;
    const WM_SHOWWINDOW_RAW: u32 = 0x0018;
    const WM_DISPLAYCHANGE_RAW: u32 = 0x007E;
    const WM_NCDESTROY_RAW: u32 = 0x0082;
    const WM_DPICHANGED_RAW: u32 = 0x02E0;
    const SIZE_MINIMIZED_RAW: usize = 1;
    const RDW_INVALIDATE_RAW: u32 = 0x0001;
    const RDW_ALLCHILDREN_RAW: u32 = 0x0080;
    const RDW_UPDATENOW_RAW: u32 = 0x0100;
    const RDW_FRAME_RAW: u32 = 0x0400;
    const MONITOR_DEFAULTTONEAREST_RAW: u32 = 2;
    const LAUNCHER_LOGICAL_WIDTH: i32 = 920;
    const LAUNCHER_LOGICAL_HEIGHT: i32 = 620;
    const MF_BYCOMMAND_RAW: u32 = 0x0000_0000;
    const SC_SIZE_RAW: u32 = 0xF000;
    const SC_MAXIMIZE_RAW: u32 = 0xF030;
    static ENFORCING_WINDOW_SIZE: AtomicBool = AtomicBool::new(false);

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct RawRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct RawMonitorInfo {
        cb_size: u32,
        rc_monitor: RawRect,
        rc_work: RawRect,
        dw_flags: u32,
    }
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_TEXT_COLOR: u32 = 36;
    const DWMWCP_ROUND: u32 = 2;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
    const DWMWA_COLOR_DEFAULT: u32 = 0xFFFF_FFFF;
    // Pure white `#FFFFFF` caption, Slate-900 `#0F172A` text (0x00BBGGRR); use native
    // `DWMWA_COLOR_DEFAULT` instead of a custom RGB border color to avoid Windows 11 uDWM's
    // orphaned `CWindowBorder` 1px ghost outline across tray-hide and virtual-display hot-plugs.
    const MAIN_CAPTION_COLOR_LIGHT: u32 = 0x00FF_FFFF;
    const MAIN_TEXT_COLOR_LIGHT: u32 = 0x002A_170F;

    type MainSubclassProc = unsafe extern "system" fn(
        hwnd: isize,
        u_msg: u32,
        w_param: usize,
        l_param: isize,
        u_id_subclass: usize,
        dw_ref_data: usize,
    ) -> isize;

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongW(h_wnd: isize, n_index: i32) -> i32;
        fn SetWindowLongW(h_wnd: isize, n_index: i32, dw_new_long: i32) -> i32;
        fn GetSystemMenu(h_wnd: isize, b_revert: i32) -> isize;
        fn DeleteMenu(h_menu: isize, u_position: u32, u_flags: u32) -> i32;
        fn DrawMenuBar(h_wnd: isize) -> i32;
        fn IsZoomed(h_wnd: isize) -> i32;
        fn IsIconic(h_wnd: isize) -> i32;
        fn RedrawWindow(
            h_wnd: isize,
            lprc_update: *const c_void,
            hrgn_update: isize,
            flags: u32,
        ) -> i32;
        fn GetWindowRect(h_wnd: isize, lp_rect: *mut RawRect) -> i32;
        fn AdjustWindowRectEx(
            lp_rect: *mut RawRect,
            dw_style: u32,
            b_menu: i32,
            dw_ex_style: u32,
        ) -> i32;
        fn MonitorFromWindow(h_wnd: isize, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(h_monitor: isize, lpmi: *mut RawMonitorInfo) -> i32;
        #[link_name = "SetWindowPos"]
        fn SetWindowPosRaw(
            h_wnd: isize,
            h_wnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
    }

    #[link(name = "comctl32")]
    extern "system" {
        fn SetWindowSubclass(
            h_wnd: isize,
            pfn_subclass: MainSubclassProc,
            u_id_subclass: usize,
            dw_ref_data: usize,
        ) -> i32;
        fn RemoveWindowSubclass(
            h_wnd: isize,
            pfn_subclass: MainSubclassProc,
            u_id_subclass: usize,
        ) -> i32;
        fn DefSubclassProc(
            h_wnd: isize,
            u_msg: u32,
            w_param: usize,
            l_param: isize,
        ) -> isize;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    unsafe fn get_dpi_for_window_dyn(hwnd: isize) -> u32 {
        type GetDpiForWindowFn = unsafe extern "system" fn(isize) -> u32;
        let mod_w = wide_null("user32.dll");
        let hmod = GetModuleHandleWRaw(mod_w.as_ptr());
        if !hmod.is_null() {
            let p = GetProcAddress(hmod, b"GetDpiForWindow\0".as_ptr());
            if !p.is_null() {
                let f: GetDpiForWindowFn = std::mem::transmute(p);
                let dpi = f(hwnd);
                if (72..=480).contains(&dpi) {
                    return dpi;
                }
            }
        }
        96
    }

    unsafe fn adjust_window_rect_for_dpi_dyn(
        rc: &mut RawRect,
        style: u32,
        ex_style: u32,
        dpi: u32,
    ) {
        type AdjustWindowRectExForDpiFn =
            unsafe extern "system" fn(*mut RawRect, u32, i32, u32, u32) -> i32;
        let mod_w = wide_null("user32.dll");
        let hmod = GetModuleHandleWRaw(mod_w.as_ptr());
        if !hmod.is_null() {
            let p = GetProcAddress(hmod, b"AdjustWindowRectExForDpi\0".as_ptr());
            if !p.is_null() {
                let f: AdjustWindowRectExForDpiFn = std::mem::transmute(p);
                if f(rc, style, 0, ex_style, dpi) != 0 {
                    return;
                }
            }
        }
        let _ = AdjustWindowRectEx(rc, style, 0, ex_style);
    }

    unsafe fn set_dwm_border_color(hwnd: isize, color: u32) {
        if hwnd == 0 {
            return;
        }
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&color as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
    }

    /// Re-locks the fixed-size Launcher HWND to its exact DPI-scaled `920x620` logical client area
    /// after `WM_DPICHANGED` or `WM_DISPLAYCHANGE` (virtual display plug/unplug), preventing the
    /// Win32/Slint DPI-desync bug where the outer HWND stays 2x physical size with an empty void.
    unsafe fn enforce_main_window_fixed_dpi_size(hwnd: isize, dpi_hint: Option<u32>) {
        if hwnd == 0
            || !is_real_main_launcher_hwnd(HWND(hwnd as *mut c_void))
            || !IsWindowVisible(HWND(hwnd as *mut c_void)).as_bool()
            || IsIconic(hwnd) != 0
            || ENFORCING_WINDOW_SIZE.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let dpi = dpi_hint
            .filter(|&d| (72..=480).contains(&d))
            .unwrap_or_else(|| get_dpi_for_window_dyn(hwnd));
        let client_w = ((LAUNCHER_LOGICAL_WIDTH as u64 * dpi as u64 + 48) / 96) as i32;
        let client_h = ((LAUNCHER_LOGICAL_HEIGHT as u64 * dpi as u64 + 48) / 96) as i32;

        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        let mut target_rc = RawRect {
            left: 0,
            top: 0,
            right: client_w,
            bottom: client_h,
        };
        adjust_window_rect_for_dpi_dyn(&mut target_rc, style, ex_style, dpi);
        let mut win_w = (target_rc.right - target_rc.left).max(320);
        let mut win_h = (target_rc.bottom - target_rc.top).max(240);

        let mut cur_rc = RawRect::default();
        if GetWindowRect(hwnd, &mut cur_rc) != 0 {
            let mut x = cur_rc.left;
            let mut y = cur_rc.top;
            let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST_RAW);
            if hmon != 0 {
                let mut mi = RawMonitorInfo {
                    cb_size: std::mem::size_of::<RawMonitorInfo>() as u32,
                    rc_monitor: RawRect::default(),
                    rc_work: RawRect::default(),
                    dw_flags: 0,
                };
                if GetMonitorInfoW(hmon, &mut mi) != 0 {
                    let work_w = (mi.rc_work.right - mi.rc_work.left).max(320);
                    let work_h = (mi.rc_work.bottom - mi.rc_work.top).max(240);
                    if win_w > work_w {
                        win_w = work_w;
                    }
                    if win_h > work_h {
                        win_h = work_h;
                    }
                    let max_x = mi.rc_work.right.saturating_sub(win_w);
                    let max_y = mi.rc_work.bottom.saturating_sub(win_h);
                    x = x.clamp(mi.rc_work.left, max_x.max(mi.rc_work.left));
                    y = y.clamp(mi.rc_work.top, max_y.max(mi.rc_work.top));
                }
            }
            let cur_w = cur_rc.right - cur_rc.left;
            let cur_h = cur_rc.bottom - cur_rc.top;
            if (cur_w - win_w).abs() > 2
                || (cur_h - win_h).abs() > 2
                || x != cur_rc.left
                || y != cur_rc.top
            {
                let _ = SetWindowPosRaw(
                    hwnd,
                    0,
                    x,
                    y,
                    win_w,
                    win_h,
                    SWP_NOZORDER_RAW | SWP_NOACTIVATE_RAW,
                );
            }
        }
        ENFORCING_WINDOW_SIZE.store(false, Ordering::Release);
    }

    unsafe extern "system" fn main_window_subclass_proc(
        hwnd: isize,
        u_msg: u32,
        w_param: usize,
        l_param: isize,
        _u_id_subclass: usize,
        _dw_ref_data: usize,
    ) -> isize {
        if super::should_block_main_window_msg(u_msg, w_param) {
            return 0;
        }
        if u_msg == WM_SHOWWINDOW_RAW {
            if w_param == 0 {
                // Explicitly tear down Windows 11 DWM's `CWindowBorder` visual before hiding to
                // tray so virtual-display topology transitions can never orphan a 1px ghost frame.
                set_dwm_border_color(hwnd, DWMWA_COLOR_NONE);
                return DefSubclassProc(hwnd, u_msg, w_param, l_param);
            }
            let res = DefSubclassProc(hwnd, u_msg, w_param, l_param);
            set_dwm_border_color(hwnd, DWMWA_COLOR_DEFAULT);
            enforce_main_window_fixed_dpi_size(hwnd, None);
            return res;
        }
        if u_msg == WM_SIZE_RAW {
            if w_param == SIZE_MINIMIZED_RAW {
                set_dwm_border_color(hwnd, DWMWA_COLOR_NONE);
            } else if IsWindowVisible(HWND(hwnd as *mut c_void)).as_bool() {
                set_dwm_border_color(hwnd, DWMWA_COLOR_DEFAULT);
            }
            return DefSubclassProc(hwnd, u_msg, w_param, l_param);
        }
        if u_msg == WM_DPICHANGED_RAW {
            let res = DefSubclassProc(hwnd, u_msg, w_param, l_param);
            if IsWindowVisible(HWND(hwnd as *mut c_void)).as_bool() && IsIconic(hwnd) == 0 {
                let new_dpi = (w_param & 0xFFFF) as u32;
                enforce_main_window_fixed_dpi_size(hwnd, Some(new_dpi));
            }
            return res;
        }
        if u_msg == WM_DISPLAYCHANGE_RAW {
            let res = DefSubclassProc(hwnd, u_msg, w_param, l_param);
            if !IsWindowVisible(HWND(hwnd as *mut c_void)).as_bool() || IsIconic(hwnd) != 0 {
                set_dwm_border_color(hwnd, DWMWA_COLOR_NONE);
            } else {
                set_dwm_border_color(hwnd, DWMWA_COLOR_DEFAULT);
                enforce_main_window_fixed_dpi_size(hwnd, None);
                let _ = RedrawWindow(
                    hwnd,
                    std::ptr::null(),
                    0,
                    RDW_FRAME_RAW | RDW_INVALIDATE_RAW | RDW_ALLCHILDREN_RAW | RDW_UPDATENOW_RAW,
                );
            }
            return res;
        }
        if u_msg == WM_NCDESTROY_RAW {
            let _ = RemoveWindowSubclass(hwnd, main_window_subclass_proc, MAIN_WINDOW_SUBCLASS_ID);
            let _ = MAIN_SUBCLASS_HWND.compare_exchange(
                hwnd,
                0,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
        DefSubclassProc(hwnd, u_msg, w_param, l_param)
    }

    unsafe fn is_real_main_launcher_hwnd(hwnd: HWND) -> bool {
        let raw = hwnd.0 as isize;
        if raw == 0 || raw == TRAY_HWND.load(Ordering::Relaxed) {
            return false;
        }
        let mut pid: u32 = 0;
        let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid != GetCurrentProcessId() {
            return false;
        }
        let mut title_buf = [0u16; 128];
        let tlen = GetWindowTextW(hwnd.0, title_buf.as_mut_ptr(), title_buf.len() as i32);
        let title = if tlen > 0 {
            String::from_utf16_lossy(&title_buf[..tlen as usize])
        } else {
            String::new()
        };
        let mut cls_buf = [0u16; 128];
        let clen = GetClassNameW(hwnd.0, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
        let class_name = if clen > 0 {
            String::from_utf16_lossy(&cls_buf[..clen as usize])
        } else {
            String::new()
        };
        let style = GetWindowLongW(raw, GWL_STYLE) as u32;
        let ex_style = GetWindowLongW(raw, GWL_EXSTYLE) as u32;
        super::is_main_launcher_window_candidate(&title, &class_name, style, ex_style)
    }

    unsafe fn apply_main_window_chrome(target: HWND) {
        let raw = target.0 as isize;
        if raw == 0 || !is_real_main_launcher_hwnd(target) {
            return;
        }
        // 1. Strip maximize button and resize border styles so the Launcher stays cleanly fixed.
        let style = GetWindowLongW(raw, GWL_STYLE) as u32;
        let locked = style & !(WS_MAXIMIZEBOX | WS_THICKFRAME);
        if locked != style {
            let _ = SetWindowLongW(raw, GWL_STYLE, locked as i32);
            let _ = SetWindowPosRaw(
                raw,
                0,
                0,
                0,
                0,
                0,
                SWP_NOMOVE_RAW
                    | SWP_NOSIZE_RAW
                    | SWP_NOZORDER_RAW
                    | SWP_NOACTIVATE_RAW
                    | SWP_FRAMECHANGED_RAW,
            );
        }
        if IsZoomed(raw) != 0 {
            let _ = ShowWindow(target, SW_RESTORE);
        }

        // 2. Remove Maximize and Size from the Alt+Space system menu.
        let hmenu = GetSystemMenu(raw, 0);
        if hmenu != 0 {
            let _ = DeleteMenu(hmenu, SC_MAXIMIZE_RAW, MF_BYCOMMAND_RAW);
            let _ = DeleteMenu(hmenu, SC_SIZE_RAW, MF_BYCOMMAND_RAW);
            let _ = DrawMenuBar(raw);
        }

        // 3. Install idempotent Win32 subclass blocking double-click maximize & Win+Up/Snap maximize,
        //    and re-lock exact DPI-scaled 920x620 logical dimensions across display/DPI transitions.
        if MAIN_SUBCLASS_HWND.load(Ordering::Acquire) != raw
            && SetWindowSubclass(raw, main_window_subclass_proc, MAIN_WINDOW_SUBCLASS_ID, 0) != 0
        {
            MAIN_SUBCLASS_HWND.store(raw, Ordering::Release);
        }
        enforce_main_window_fixed_dpi_size(raw, None);

        // 4. Match Windows 11 native titlebar chrome to our refined Light UI header bar.
        let dark_off: u32 = 0;
        let _ = DwmSetWindowAttribute(
            raw,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_off as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        let round: u32 = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            raw,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&round as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        let caption: u32 = MAIN_CAPTION_COLOR_LIGHT;
        let _ = DwmSetWindowAttribute(
            raw,
            DWMWA_CAPTION_COLOR,
            (&caption as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        let text_col: u32 = MAIN_TEXT_COLOR_LIGHT;
        let _ = DwmSetWindowAttribute(
            raw,
            DWMWA_TEXT_COLOR,
            (&text_col as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        set_dwm_border_color(raw, DWMWA_COLOR_DEFAULT);
    }

    struct MainHwndSearch {
        visible: HWND,
        fallback: HWND,
    }

    unsafe fn locate_main_hwnd() -> HWND {
        let mut search = MainHwndSearch {
            visible: HWND(std::ptr::null_mut()),
            fallback: HWND(std::ptr::null_mut()),
        };
        let _ = EnumWindows(
            Some(find_main_hwnd_proc),
            LPARAM(&mut search as *mut MainHwndSearch as isize),
        );
        if !search.visible.0.is_null() {
            search.visible
        } else {
            search.fallback
        }
    }

    /// Disables the maximize button, double-click titlebar maximize, Aero-Snap maximize, and
    /// applies seamless Light Windows 11 DWM titlebar styling on AetherDesk's main Launcher window.
    pub fn configure_main_window_chrome() {
        unsafe {
            let target = locate_main_hwnd();
            if !target.0.is_null()
                && IsWindowVisible(target).as_bool()
                && IsIconic(target.0 as isize) == 0
            {
                apply_main_window_chrome(target);
            }
        }
    }

    /// If an existing AetherDesk instance is already running in the system tray, asks it to
    /// restore and jump to the foreground, returning `true` so the new process can exit cleanly.
    pub fn notify_existing_instance_to_show() -> bool {
        unsafe {
            let Ok(existing) = FindWindowW(w!("AetherDeskTrayWindow"), PCWSTR::null()) else {
                return false;
            };
            if existing.0.is_null() {
                return false;
            }
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            PostMessageW(existing, WM_WAKE_EXISTING, WPARAM(0), LPARAM(0)).is_ok()
        }
    }

    /// Destroys the current process's hidden tray window and removes its system tray icon before
    /// exiting or spawning a freshly self-updated process so single-instance detection never races.
    pub fn shutdown_system_tray() {
        let raw = TRAY_HWND.swap(0, Ordering::AcqRel);
        if raw == 0 {
            return;
        }
        unsafe {
            let hwnd = HWND(raw as *mut c_void);
            let mut nid = NOTIFYICONDATAW::default();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            let _ = PostMessageW(hwnd, WM_SHUTDOWN_TRAY, WPARAM(0), LPARAM(0));
        }
    }

    fn list_other_aether_desktop_pids() -> Vec<u32> {
        const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
        let my_pid = unsafe { GetCurrentProcessId() };
        let mut pids = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == 0 || snap == -1 {
                return pids;
            }
            let mut entry = ProcessEntry32W {
                dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
                cnt_usage: 0,
                th32_process_id: 0,
                th32_default_heap_id: 0,
                th32_module_id: 0,
                cnt_threads: 0,
                th32_parent_process_id: 0,
                pc_pri_class_base: 0,
                dw_flags: 0,
                sz_exe_file: [0u16; 260],
            };
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid = entry.th32_process_id;
                    if pid != 0 && pid != my_pid {
                        let len = entry
                            .sz_exe_file
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.sz_exe_file.len());
                        let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
                        if super::is_aether_desktop_image_name(&name) && !pids.contains(&pid) {
                            pids.push(pid);
                        }
                    }
                    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(HANDLE(snap as *mut c_void));
        }
        pids
    }

    /// Posts `WM_AETHER_FORCE_QUIT` to all top-level windows belonging to `target_pids` AND to any
    /// orphaned `aether-desktop.exe` viewport window (`"AetherDesk v..."`), returning every viewer
    /// PID that was signaled so the caller can wait briefly for clean `Disconnect` before force-kill.
    pub fn signal_force_quit_to_viewer_windows(known_pids: &[u32]) -> Vec<u32> {
        struct EnumCtx {
            my_pid: u32,
            known_pids: Vec<u32>,
            aether_pids: Vec<u32>,
            signaled_pids: Vec<u32>,
        }
        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = &mut *(lparam.0 as *mut EnumCtx);
            let mut pid: u32 = 0;
            let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid == 0 || pid == ctx.my_pid {
                return BOOL(1);
            }
            let mut matched = ctx.known_pids.contains(&pid);
            if !matched && ctx.aether_pids.contains(&pid) {
                let mut title = [0u16; 128];
                let len = GetWindowTextW(hwnd.0, title.as_mut_ptr(), title.len() as i32);
                if len > 0 {
                    let s = String::from_utf16_lossy(&title[..len as usize]);
                    if s.starts_with("AetherDesk v") {
                        matched = true;
                    }
                }
            }
            if matched {
                let _ = PostMessageW(
                    hwnd,
                    aether_proto::WM_AETHER_FORCE_QUIT,
                    WPARAM(0),
                    LPARAM(0),
                );
                if !ctx.signaled_pids.contains(&pid) {
                    ctx.signaled_pids.push(pid);
                }
            }
            BOOL(1)
        }

        let mut ctx = EnumCtx {
            my_pid: unsafe { GetCurrentProcessId() },
            known_pids: known_pids.to_vec(),
            aether_pids: list_other_aether_desktop_pids(),
            signaled_pids: known_pids.to_vec(),
        };
        unsafe {
            let _ = EnumWindows(
                Some(enum_proc),
                LPARAM((&mut ctx as *mut EnumCtx) as isize),
            );
        }
        ctx.signaled_pids
    }

    /// Terminates every other `aether-desktop.exe` / `aether-desktop.exe.old*` process (stale
    /// Launchers, orphaned `--internal-viewer` windows, orphaned `--headless-host` / `--clipboard-helper`
    /// workers) and waits until they exit cleanly from the OS kernel before self-update relaunch.
    pub fn terminate_all_other_aether_processes() {
        const PROCESS_TERMINATE: u32 = 0x0001;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        let pids = list_other_aether_desktop_pids();
        if pids.is_empty() {
            return;
        }
        let mut handles: Vec<HANDLE> = Vec::with_capacity(pids.len());
        unsafe {
            for pid in pids {
                let raw = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
                if raw != 0 {
                    let h = HANDLE(raw as *mut c_void);
                    let _ = TerminateProcess(h, 0);
                    handles.push(h);
                }
            }
            for h in handles {
                let _ = WaitForSingleObject(h, 1500);
                let _ = CloseHandle(h);
            }
        }
    }

    /// Waits briefly after a self-update relaunch for the previous instance's tray window to vanish.
    pub fn wait_for_previous_tray_exit(max_wait: std::time::Duration) {
        let deadline = std::time::Instant::now() + max_wait;
        while std::time::Instant::now() < deadline {
            let exists = unsafe {
                FindWindowW(w!("AetherDeskTrayWindow"), PCWSTR::null())
                    .map(|h| !h.0.is_null())
                    .unwrap_or(false)
            };
            if !exists {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(80));
        }
    }

    unsafe extern "system" fn find_main_hwnd_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if is_real_main_launcher_hwnd(hwnd) {
            let search = &mut *(lparam.0 as *mut MainHwndSearch);
            if IsWindowVisible(hwnd).as_bool() {
                search.visible = hwnd;
                return BOOL(0);
            }
            if search.fallback.0.is_null() {
                search.fallback = hwnd;
            }
        }
        BOOL(1)
    }

    /// Forces AetherDesk's main Slint window to restore from minimized/hidden state and rise
    /// cleanly to the very front above all other applications on Windows 10/11.
    pub fn bring_main_window_to_front() {
        unsafe {
            let target = locate_main_hwnd();
            if target.0.is_null() {
                return;
            }
            let raw = target.0 as isize;
            if !IsWindowVisible(target).as_bool() || IsIconic(raw) != 0 || IsZoomed(raw) != 0 {
                let _ = ShowWindow(target, SW_RESTORE);
            }
            apply_main_window_chrome(target);
            let fg = GetForegroundWindow();
            let fg_tid = if !fg.0.is_null() {
                GetWindowThreadProcessId(fg, None)
            } else {
                0
            };
            let cur_tid = GetCurrentThreadId();
            let attached = fg_tid != 0
                && fg_tid != cur_tid
                && AttachThreadInput(cur_tid, fg_tid, true).as_bool();
            let _ = BringWindowToTop(target);
            let _ = SetWindowPos(
                target,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
            let _ = SetWindowPos(
                target,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
            let _ = SetForegroundWindow(target);
            if attached {
                let _ = AttachThreadInput(cur_tid, fg_tid, false);
            }
        }
    }

    fn wide_null(s: &str) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn spawn_system_tray(
        on_show: impl Fn() + Send + Sync + 'static,
        on_quit: impl Fn() + Send + Sync + 'static,
    ) {
        unsafe {
            TRAY_SHOW_CB = Some(Box::new(on_show));
            TRAY_QUIT_CB = Some(Box::new(on_quit));
        }
        std::thread::spawn(|| unsafe {
            let hinst: HINSTANCE = GetModuleHandleW(None).unwrap_or_default().into();
            let class_name = w!("AetherDeskTrayWindow");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: hinst,
                lpszClassName: class_name,
                ..Default::default()
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                Default::default(),
                class_name,
                w!("AetherDesk Tray"),
                Default::default(),
                0,
                0,
                0,
                0,
                None,
                None,
                hinst,
                None,
            )
            .unwrap_or_default();
            TRAY_HWND.store(hwnd.0 as isize, Ordering::Relaxed);

            let mut nid = NOTIFYICONDATAW::default();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_CALLBACK;
            nid.hIcon = LoadIconW(hinst, PCWSTR(1 as *const u16))
                .or_else(|_| LoadIconW(None, IDI_APPLICATION))
                .unwrap_or_default();
            let tip = wide_null(concat!(
                "AetherDesk v",
                env!("CARGO_PKG_VERSION"),
                " - Remote Desktop Host"
            ));
            let copy_len = tip.len().min(nid.szTip.len());
            nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        });
    }
    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_WAKE_EXISTING => {
                let _ = AllowSetForegroundWindow(ASFW_ANY);
                if let Some(ref cb) = TRAY_SHOW_CB {
                    cb();
                }
                LRESULT(0)
            }
            WM_TRAY_CALLBACK => {
                let ev = (lparam.0 & 0xFFFF) as u32;
                if ev == WM_LBUTTONDBLCLK {
                    let _ = AllowSetForegroundWindow(ASFW_ANY);
                    if let Some(ref cb) = TRAY_SHOW_CB {
                        cb();
                    }
                } else if ev == WM_RBUTTONUP {
                    let mut pt = POINT::default();
                    let _ = GetCursorPos(&mut pt);
                    if let Ok(hmenu) = CreatePopupMenu() {
                        let _ = AppendMenuW(hmenu, MF_STRING, CMD_SHOW_WINDOW, w!("打开 AetherDesk"));
                        let _ = AppendMenuW(
                            hmenu,
                            MF_STRING,
                            CMD_QUIT_APP,
                            w!("退出 AetherDesk（断开连接）"),
                        );
                        let _ = SetForegroundWindow(hwnd);
                        let _ = TrackPopupMenu(
                            hmenu,
                            TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            None,
                        );
                        let _ = DestroyMenu(hmenu);
                    }
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                match wparam.0 & 0xFFFF {
                    CMD_SHOW_WINDOW => {
                        let _ = AllowSetForegroundWindow(ASFW_ANY);
                        if let Some(ref cb) = TRAY_SHOW_CB {
                            cb();
                        }
                    }
                    CMD_QUIT_APP => {
                        let _ = AllowSetForegroundWindow(ASFW_ANY);
                        if let Some(ref cb) = TRAY_QUIT_CB {
                            cb();
                        }
                    }
                    _ => {}
                }
                LRESULT(0)
            }
            WM_QUERYENDSESSION => {
                // Layer 3 zero-boot-risk guard: ensure any AetherDesk-managed MttVDD virtual
                // display is set to count=0 and soft-disabled BEFORE Windows reboots/shuts down.
                let _ = aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(false);
                LRESULT(1)
            }
            WM_ENDSESSION => {
                if wparam.0 != 0 {
                    let _ =
                        aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(false);
                }
                LRESULT(0)
            }
            WM_SHUTDOWN_TRAY => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    /// Ensures `C:\ProgramData\AetherDesk` exists and grants **ONLY** `SYSTEM` and `Administrators`
    /// full inherited control (`SY` + `BA`). Standard unprivileged `Authenticated Users` (`AU`) are
    /// explicitly excluded so local non-admin accounts cannot read/modify `service_host_status.json`,
    /// `service_host_cmd.json`, `trusted_peers.json`, `unattended_passcode.dpapi`, or driver staging.
    pub fn ensure_shared_programdata_acl(dir: &Path) {
        apply_protected_sddl(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    }

    fn apply_protected_sddl(dir: &Path, sddl: &str) {
        let _ = std::fs::create_dir_all(dir);
        if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
            tracing::error!(
                "refusing to apply privileged ACL to symlink directory: {}",
                dir.display()
            );
            return;
        }
        let dir_str = dir.to_string_lossy();
        let dir_w = wide_null(&dir_str);
        let sddl_w = wide_null(sddl);
        unsafe {
            let mut sd: *mut c_void = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) != 0
                && !sd.is_null()
            {
                let _ = SetFileSecurityW(dir_w.as_ptr(), DACL_SECURITY_INFORMATION, sd);
                let _ = LocalFree(sd);
            }
        }
    }

    /// Returns the protected `%ProgramFiles%\AetherDesk\aether-desktop.exe` path used by
    /// `AetherDeskSvc` (`SYSTEM`) and `AetherDeskVddBootGuard` so user-writable portable folders
    /// (`Downloads`, `Desktop`, `D:\`) are NEVER registered for `NT AUTHORITY\SYSTEM` execution.
    pub fn locked_service_binary_path() -> std::path::PathBuf {
        let base = std::env::var_os("ProgramFiles")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files"));
        base.join("AetherDesk").join("aether-desktop.exe")
    }

    fn files_equal_streaming(a: &Path, b: &Path) -> bool {
        use std::io::Read;
        let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else {
            return false;
        };
        if ma.len() != mb.len() {
            return false;
        }
        let (Ok(mut fa), Ok(mut fb)) = (std::fs::File::open(a), std::fs::File::open(b)) else {
            return false;
        };
        let mut ba = [0u8; 65_536];
        let mut bb = [0u8; 65_536];
        loop {
            let (Ok(na), Ok(nb)) = (fa.read(&mut ba), fb.read(&mut bb)) else {
                return false;
            };
            if na != nb {
                return false;
            }
            if na == 0 {
                return true;
            }
            if ba[..na] != bb[..nb] {
                return false;
            }
        }
    }

    /// Copies the currently running executable into `%ProgramFiles%\AetherDesk\aether-desktop.exe`
    /// under a protected `SY+BA` Full / `BU` Read+Execute-only DACL so `AetherDeskSvc` and
    /// `AetherDeskVddBootGuard` never execute from an unprivileged user-writable directory.
    pub fn provision_locked_service_binary(src_exe: &Path) -> anyhow::Result<std::path::PathBuf> {
        let dst = locked_service_binary_path();
        let dir = dst
            .parent()
            .ok_or_else(|| anyhow::anyhow!("invalid Program Files service path"))?;
        if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
            anyhow::bail!(
                "refusing to install service binary into symlink directory {}",
                dir.display()
            );
        }
        // SY = SYSTEM (Full), BA = Administrators (Full), BU = Built-in Users (Read & Execute only)
        apply_protected_sddl(
            dir,
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)",
        );
        if std::fs::symlink_metadata(&dst).is_ok_and(|m| m.file_type().is_symlink()) {
            let _ = std::fs::remove_file(&dst);
        }
        let same_path = std::fs::canonicalize(src_exe)
            .ok()
            .zip(std::fs::canonicalize(&dst).ok())
            .is_some_and(|(a, b)| a == b);
        if !same_path && !files_equal_streaming(src_exe, &dst) {
            let tmp = dir.join(format!("aether-desktop.svc.{}.tmp", std::process::id()));
            let _ = std::fs::remove_file(&tmp);
            std::fs::copy(src_exe, &tmp)?;
            if let Err(err) = std::fs::rename(&tmp, &dst) {
                let _ = std::fs::remove_file(&dst);
                if let Err(err2) = std::fs::rename(&tmp, &dst) {
                    let _ = std::fs::remove_file(&tmp);
                    anyhow::bail!(
                        "failed to stage locked service binary {}: {err}; retry: {err2}",
                        dst.display()
                    );
                }
            }
            apply_protected_sddl(
                &dst,
                "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)",
            );
        }
        Ok(dst)
    }

    /// Enables Windows `SoftwareSASGeneration = 3` policy so `sas.dll!SendSAS(FALSE)` works
    /// reliably from `AetherDeskSvc` on the Windows 10/11 Lock Screen & Winlogon desktop.
    pub fn ensure_software_sas_policy() {
        let sub_w = wide_null("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
        let val_w = wide_null("SoftwareSASGeneration");
        let val: u32 = 3; // Allow both services and Ease of Access apps to generate SAS
        unsafe {
            let mut hkey: isize = 0;
            if RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                sub_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            ) == 0
                && hkey != 0
            {
                let _ = RegSetValueExW(
                    hkey,
                    val_w.as_ptr(),
                    0,
                    REG_DWORD,
                    (&val as *const u32).cast::<u8>(),
                    std::mem::size_of::<u32>() as u32,
                );
                let _ = RegCloseKey(hkey);
            }
        }
    }

    unsafe fn enable_token_privilege(token: HANDLE, priv_name: &str) {
        let name_w = wide_null(priv_name);
        let mut luid = LuidRaw {
            low_part: 0,
            high_part: 0,
        };
        if LookupPrivilegeValueW(std::ptr::null(), name_w.as_ptr(), &mut luid) != 0 {
            let tp = TokenPrivilegesRaw {
                privilege_count: 1,
                privileges: [LuidAndAttributesRaw {
                    luid,
                    attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let _ = AdjustTokenPrivileges(
                token.0,
                0,
                &tp,
                std::mem::size_of::<TokenPrivilegesRaw>() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }

    fn shared_programdata_dir() -> std::path::PathBuf {
        std::env::var_os("ProgramData")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("C:\\ProgramData"))
            .join("AetherDesk")
    }

    pub fn is_autostart_enabled() -> bool {
        let sub_w = wide_null(AUTOSTART_RUN_SUBKEY);
        let val_w = wide_null(AUTOSTART_VALUE_NAME);
        unsafe {
            let mut hkey: isize = 0;
            if RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0
                || hkey == 0
            {
                return false;
            }
            let mut reg_type: u32 = 0;
            let mut buf = [0u16; 520];
            let mut cb_data = (buf.len() * 2) as u32;
            let rc = RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut cb_data,
            );
            let _ = RegCloseKey(hkey);
            if rc != 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) || cb_data < 4 {
                return false;
            }
            let u16_len = (cb_data as usize / 2).min(buf.len());
            let end = buf[..u16_len]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(u16_len);
            !String::from_utf16_lossy(&buf[..end]).trim().is_empty()
        }
    }

    pub fn set_autostart_enabled(enable: bool) -> anyhow::Result<()> {
        let sub_w = wide_null(AUTOSTART_RUN_SUBKEY);
        let val_w = wide_null(AUTOSTART_VALUE_NAME);
        if enable {
            let exe = std::env::current_exe()?;
            let cmd = format!("\"{}\" --autostart", exe.display());
            let data_w = wide_null(&cmd);
            unsafe {
                let mut hkey: isize = 0;
                let rc = RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    sub_w.as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    KEY_WRITE,
                    std::ptr::null(),
                    &mut hkey,
                    std::ptr::null_mut(),
                );
                if rc != 0 || hkey == 0 {
                    anyhow::bail!("打开开机自启注册表项失败 (错误码 {rc})");
                }
                let set_rc = RegSetValueExW(
                    hkey,
                    val_w.as_ptr(),
                    0,
                    REG_SZ,
                    data_w.as_ptr() as *const u8,
                    (data_w.len() * 2) as u32,
                );
                let _ = RegCloseKey(hkey);
                if set_rc != 0 {
                    anyhow::bail!("写入开机自启注册表值失败 (错误码 {set_rc})");
                }
            }
            Ok(())
        } else {
            unsafe {
                let mut hkey: isize = 0;
                let rc = RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    sub_w.as_ptr(),
                    0,
                    KEY_SET_VALUE,
                    &mut hkey,
                );
                if rc == ERROR_FILE_NOT_FOUND {
                    return Ok(());
                }
                if rc != 0 || hkey == 0 {
                    anyhow::bail!("打开开机自启注册表项失败 (错误码 {rc})");
                }
                let del_rc = RegDeleteValueW(hkey, val_w.as_ptr());
                let _ = RegCloseKey(hkey);
                if del_rc != 0 && del_rc != ERROR_FILE_NOT_FOUND {
                    anyhow::bail!("删除开机自启注册表值失败 (错误码 {del_rc})");
                }
            }
            Ok(())
        }
    }

    pub fn install_and_start_service() -> anyhow::Result<()> {
        ensure_shared_programdata_acl(&shared_programdata_dir());
        ensure_software_sas_policy();
        stop_service_if_running();
        let src_exe = std::env::current_exe()?;
        let exe = provision_locked_service_binary(&src_exe)?;
        unsafe {
            let bin_path = format!("\"{}\" --service", exe.display());
            let bin_w = wide_null(&bin_path);
            let name_w = wide_null(SERVICE_NAME_STR);
            let disp_w = wide_null("AetherDesk Unattended Host Service");

            let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)?;
            let svc = match OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
                Ok(h) => {
                    let _ = ChangeServiceConfigW(
                        h.0,
                        SERVICE_WIN32_OWN_PROCESS.0,
                        SERVICE_AUTO_START.0,
                        SERVICE_ERROR_NORMAL.0,
                        bin_w.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        disp_w.as_ptr(),
                    );
                    h
                }
                Err(_) => CreateServiceW(
                    scm,
                    PCWSTR(name_w.as_ptr()),
                    PCWSTR(disp_w.as_ptr()),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(bin_w.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )?,
            };
            let start_res = StartServiceW(svc, None);
            let started_ok = match &start_res {
                Ok(()) => true,
                Err(e) => e.code().0 as u32 == 0x8007_0420,
            };
            if started_ok {
                for _ in 0..40 {
                    let mut cur = SERVICE_STATUS::default();
                    if QueryServiceStatus(svc, &mut cur).is_ok()
                        && cur.dwCurrentState == SERVICE_RUNNING
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            if let Err(e) = start_res {
                if e.code().0 as u32 != 0x8007_0420 {
                    return Err(e.into());
                }
            }
            // Provision the offline-bundled dormant MttVDD driver once if not yet installed,
            // or sync its boot-guard exe path if already present (never re-downloads or reinstalls).
            if aether_vdd::pnp::query_vdd_device_state() == aether_vdd::VddDeviceState::NotInstalled {
                if let Err(err) = aether_vdd::installer::install_bundled_mttvdd(&exe) {
                    tracing::warn!(
                        "non-fatal: auto-install bundled MttVDD during service setup failed: {err}"
                    );
                }
            } else {
                let _ = aether_vdd::installer::ensure_installed_vdd_synced_after_update(&exe);
            }
            Ok(())
        }
    }

    /// Updates an already-installed `AetherDeskSvc` binary path to the current executable, restarts
    /// it if running an outdated version/identity, and ensures it is actively running.
    pub fn ensure_service_updated_and_running() -> anyhow::Result<()> {
        ensure_shared_programdata_acl(&shared_programdata_dir());
        ensure_software_sas_policy();
        stop_service_if_running();
        let src_exe = std::env::current_exe()?;
        let exe = provision_locked_service_binary(&src_exe)?;
        unsafe {
            let bin_path = format!("\"{}\" --service", exe.display());
            let bin_w = wide_null(&bin_path);
            let name_w = wide_null(SERVICE_NAME_STR);
            let disp_w = wide_null("AetherDesk Unattended Host Service");

            let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)?;
            let svc = match OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
                Ok(h) => h,
                Err(e) => {
                    let _ = CloseServiceHandle(scm);
                    return Err(e.into());
                }
            };
            let _ = ChangeServiceConfigW(
                svc.0,
                SERVICE_WIN32_OWN_PROCESS.0,
                SERVICE_AUTO_START.0,
                SERVICE_ERROR_NORMAL.0,
                bin_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                disp_w.as_ptr(),
            );
            let mut st = SERVICE_STATUS::default();
            if QueryServiceStatus(svc, &mut st).is_ok() && st.dwCurrentState != SERVICE_STOPPED {
                let mut stop_st = SERVICE_STATUS::default();
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut stop_st);
                for _ in 0..35 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    let mut cur = SERVICE_STATUS::default();
                    if QueryServiceStatus(svc, &mut cur).is_ok()
                        && cur.dwCurrentState == SERVICE_STOPPED
                    {
                        break;
                    }
                }
            }
            let start_res = StartServiceW(svc, None);
            let started_ok = match &start_res {
                Ok(()) => true,
                Err(e) => e.code().0 as u32 == 0x8007_0420,
            };
            if started_ok {
                for _ in 0..40 {
                    let mut cur = SERVICE_STATUS::default();
                    if QueryServiceStatus(svc, &mut cur).is_ok()
                        && cur.dwCurrentState == SERVICE_RUNNING
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            if let Err(e) = start_res {
                if e.code().0 as u32 != 0x8007_0420 {
                    return Err(e.into());
                }
            }
            let _ = aether_vdd::installer::ensure_installed_vdd_synced_after_update(&exe);
            Ok(())
        }
    }

    /// Stops `AetherDeskSvc` (and its `--headless-host` child) if currently running so in-place
    /// self-update binary replacement never hits a locked `.old` image. The newly launched version's
    /// startup hook (`ensure_service_updated_and_running`) restarts the service automatically.
    pub fn stop_service_if_running() {
        unsafe {
            let name_w = wide_null(SERVICE_NAME_STR);
            let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
            else {
                return;
            };
            if let Ok(svc) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
                let mut st = SERVICE_STATUS::default();
                if QueryServiceStatus(svc, &mut st).is_ok() && st.dwCurrentState != SERVICE_STOPPED
                {
                    let mut stop_st = SERVICE_STATUS::default();
                    let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut stop_st);
                    for _ in 0..35 {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        let mut cur = SERVICE_STATUS::default();
                        if QueryServiceStatus(svc, &mut cur).is_ok()
                            && cur.dwCurrentState == SERVICE_STOPPED
                        {
                            break;
                        }
                    }
                }
                let _ = CloseServiceHandle(svc);
            }
            let _ = CloseServiceHandle(scm);
        }
    }

    pub fn uninstall_service() -> anyhow::Result<()> {
        unsafe {
            let name_w = wide_null(SERVICE_NAME_STR);
            let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)?;
            if let Ok(svc) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
                let mut status = SERVICE_STATUS::default();
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
                for _ in 0..20 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    let mut cur = SERVICE_STATUS::default();
                    if QueryServiceStatus(svc, &mut cur).is_ok()
                        && cur.dwCurrentState == SERVICE_STOPPED
                    {
                        break;
                    }
                }
                let _ = DeleteService(svc);
                let _ = CloseServiceHandle(svc);
            }
            let _ = CloseServiceHandle(scm);
            Ok(())
        }
    }

    pub fn is_service_installed() -> bool {
        unsafe {
            let name_w = wide_null(SERVICE_NAME_STR);
            let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
                return false;
            };
            let installed = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS)
                .map(|h| {
                    let _ = CloseServiceHandle(h);
                    true
                })
                .unwrap_or(false);
            let _ = CloseServiceHandle(scm);
            installed
        }
    }

    /// Checks whether the installed `AetherDeskSvc` binary points to the locked `%ProgramFiles%`
    /// executable AND its image matches the currently running executable.
    pub fn installed_service_exe_matches_current() -> bool {
        const SERVICE_QUERY_CONFIG: u32 = 0x0001;
        let Ok(exe) = std::env::current_exe() else {
            return true;
        };
        let locked = locked_service_binary_path();
        if !files_equal_streaming(&exe, &locked) {
            return false;
        }
        let expected = format!("\"{}\" --service", locked.display()).to_ascii_lowercase();
        unsafe {
            let name_w = wide_null(SERVICE_NAME_STR);
            let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
                return true;
            };
            let matches = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_CONFIG)
                .map(|h| {
                    let mut buf = vec![0u8; 4096];
                    let mut needed: u32 = 0;
                    let ok = if QueryServiceConfigW(
                        h.0,
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf.len() as u32,
                        &mut needed,
                    ) != 0
                    {
                        let cfg = &*(buf.as_ptr().cast::<QueryServiceConfigRaw>());
                        if cfg.lp_binary_path_name.is_null() {
                            false
                        } else {
                            let mut len = 0usize;
                            while *cfg.lp_binary_path_name.add(len) != 0 && len < 1024 {
                                len += 1;
                            }
                            let slice = std::slice::from_raw_parts(cfg.lp_binary_path_name, len);
                            let actual = String::from_utf16_lossy(slice)
                                .trim()
                                .to_ascii_lowercase();
                            actual == expected
                        }
                    } else {
                        true
                    };
                    let _ = CloseServiceHandle(h);
                    ok
                })
                .unwrap_or(true);
            let _ = CloseServiceHandle(scm);
            matches
        }
    }

    pub fn is_service_running() -> bool {
        unsafe {
            let name_w = wide_null(SERVICE_NAME_STR);
            let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
                return false;
            };
            let running = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS)
                .map(|h| {
                    let mut st = SERVICE_STATUS::default();
                    // Treat `SERVICE_START_PENDING` as active so the interactive GUI NEVER
                    // races an asynchronous `StartServiceW` call by double-binding the same
                    // `EndpointId` (which evicts `AetherDeskSvc` from the Relay & Signal Server).
                    let ok = QueryServiceStatus(h, &mut st).is_ok()
                        && (st.dwCurrentState == SERVICE_RUNNING
                            || st.dwCurrentState == SERVICE_START_PENDING);
                    let _ = CloseServiceHandle(h);
                    ok
                })
                .unwrap_or(false);
            let _ = CloseServiceHandle(scm);
            running
        }
    }


    pub fn run_windows_service_dispatcher() -> anyhow::Result<()> {
        unsafe {
            let mut name_w = wide_null(SERVICE_NAME_STR);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: PWSTR(name_w.as_mut_ptr()),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW::default(),
            ];
            StartServiceCtrlDispatcherW(table.as_ptr())?;
            Ok(())
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let name_w = wide_null(SERVICE_NAME_STR);
        let Ok(handle) =
            RegisterServiceCtrlHandlerExW(PCWSTR(name_w.as_ptr()), Some(service_ctrl_handler), None)
        else {
            return;
        };
        STATUS_HANDLE = handle;
        report_service_status(SERVICE_START_PENDING, 0, 3000);
        // Layer 4 zero-boot-risk guard: disable any AetherDesk-managed MttVDD before Winlogon
        // even if the previous boot ended in hard power loss or BSOD.
        let _ = aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(true);
        ensure_shared_programdata_acl(&shared_programdata_dir());
        ensure_software_sas_policy();
        report_service_status(SERVICE_RUNNING, 0, 0);

        let mut last_session_id = u32::MAX;
        let mut last_had_user_token = false;
        let mut child_handle: Option<HANDLE> = None;

        while !SERVICE_STOPPED_FLAG.load(Ordering::Relaxed) {
            let active_sid = active_interactive_session_id();
            let has_user_token = session_has_logged_in_user(active_sid);
            let child_alive = child_handle.is_some_and(|h| {
                WaitForSingleObject(h, 0).0 == windows::Win32::Foundation::WAIT_TIMEOUT.0
            });
            // When Windows boots into Session 1 `Winlogon` before login, `--headless-host` starts
            // before any user desktop exists; once the user logs in (`false -> true`) and no remote
            // session is active, respawn cleanly onto the logged-in user's `winsta0\default`.
            let user_logged_in_transition = child_alive
                && active_sid == last_session_id
                && !last_had_user_token
                && has_user_token
                && !service_status_has_active_sharing();

            if active_sid != 0xFFFF_FFFF
                && (!child_alive || active_sid != last_session_id || user_logged_in_transition)
            {
                if let Some(h) = child_handle.take() {
                    let _ = TerminateProcess(h, 0);
                    let _ = WaitForSingleObject(h, 1500);
                    let _ = CloseHandle(h);
                }
                if let Some(h) = spawn_system_host_in_session(active_sid) {
                    child_handle = Some(h);
                    last_session_id = active_sid;
                    last_had_user_token = has_user_token;
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }

        // Layer 3 zero-boot-risk guard: before and after terminating `--headless-host`, enforce
        // `<count>0</count>` + `pnputil /disable-device` so reboot/shutdown can never boot into
        // an active virtual display black screen.
        let _ = aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(false);
        if let Some(h) = child_handle.take() {
            let _ = TerminateProcess(h, 0);
            let _ = WaitForSingleObject(h, 1500);
            let _ = CloseHandle(h);
        }
        let _ = aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(false);
        report_service_status(SERVICE_STOPPED, 0, 0);
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
                SERVICE_STOPPED_FLAG.store(true, Ordering::Relaxed);
                report_service_status(SERVICE_STOP_PENDING, 0, 5000);
            }
            SERVICE_CONTROL_SESSIONCHANGE | SERVICE_CONTROL_INTERROGATE => {}
            _ => {}
        }
        0
    }
    unsafe fn report_service_status(
        state: SERVICE_STATUS_CURRENT_STATE,
        exit_code: u32,
        wait_hint: u32,
    ) {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: SERVICE_ACCEPT_STOP
                | SERVICE_ACCEPT_SHUTDOWN
                | SERVICE_ACCEPT_PRESHUTDOWN
                | SERVICE_ACCEPT_SESSIONCHANGE,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        let _ = SetServiceStatus(STATUS_HANDLE, &status);
    }

    /// Clones the LocalSystem token into the active console session (including Winlogon / UAC
    /// Secure Desktop) and launches `--headless-host` so DXGI capture, input injection, LockWorkStation
    /// user-token impersonation, and SendSAS work reliably on Lock Screen & UAC Secure Desktop!
    unsafe fn spawn_system_host_in_session(session_id: u32) -> Option<HANDLE> {
        let exe = std::env::current_exe().ok()?;
        let mut cur_token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut cur_token).ok()?;
        enable_token_privilege(cur_token, "SeTcbPrivilege");
        enable_token_privilege(cur_token, "SeAssignPrimaryTokenPrivilege");
        enable_token_privilege(cur_token, "SeIncreaseQuotaPrivilege");
        let mut dup_token = HANDLE::default();
        let dup_res = DuplicateTokenEx(
            cur_token,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut dup_token,
        );
        let _ = CloseHandle(cur_token);
        dup_res.ok()?;

        enable_token_privilege(dup_token, "SeTcbPrivilege");
        enable_token_privilege(dup_token, "SeAssignPrimaryTokenPrivilege");
        enable_token_privilege(dup_token, "SeIncreaseQuotaPrivilege");

        let sid = session_id;
        if SetTokenInformation(
            dup_token,
            TokenSessionId,
            (&sid as *const u32) as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
        .is_err()
        {
            let _ = CloseHandle(dup_token);
            return None;
        }
        let ui_access: u32 = 1;
        if let Err(err) = SetTokenInformation(
            dup_token,
            TOKEN_UI_ACCESS_CLASS,
            (&ui_access as *const u32) as *const c_void,
            std::mem::size_of::<u32>() as u32,
        ) {
            tracing::warn!(
                "SetTokenInformation(TokenUIAccess=1) failed for session {session_id}: {err}"
            );
        }

        let cmd_str = format!("\"{}\" --headless-host", exe.display());
        for desktop_name in ["winsta0\\default", "winsta0\\winlogon"] {
            let mut cmd_w = wide_null(&cmd_str);
            let mut desktop_w = wide_null(desktop_name);
            let mut si = STARTUPINFOW::default();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = PWSTR(desktop_w.as_mut_ptr());
            let mut pi = PROCESS_INFORMATION::default();
            let ok = CreateProcessAsUserW(
                dup_token,
                PCWSTR::null(),
                PWSTR(cmd_w.as_mut_ptr()),
                None,
                None,
                false,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            );
            if ok.is_ok() {
                let _ = CloseHandle(dup_token);
                let _ = CloseHandle(pi.hThread);
                return Some(pi.hProcess);
            }
        }
        let _ = CloseHandle(dup_token);
        None
    }
}

#[cfg(target_os = "windows")]
pub fn platform_service_ui_strings() -> (bool, String, String, String) {
    (
        win_impl::is_service_installed(),
        String::new(),
        "安装 Windows 服务后可在锁屏界面与 UAC 弹窗下保持完整键鼠控制。".to_string(),
        String::new(),
    )
}

#[cfg(not(target_os = "windows"))]
mod win_impl {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    static LISTENER_STOP: AtomicBool = AtomicBool::new(false);
    static TRAY_AVAILABLE: AtomicBool = AtomicBool::new(false);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    const TRAY_ICON_PNG: &[u8] = include_bytes!("../assets/aetherdesk-256.png");

    #[cfg(target_os = "linux")]
    mod linux_tray {
        use super::{LISTENER_STOP, TRAY_AVAILABLE, TRAY_ICON_PNG};
        use std::collections::HashMap;
        use std::io::Cursor;
        use std::sync::atomic::Ordering;
        use std::sync::Arc;
        use std::time::Duration;
        use zbus::zvariant::{Array, Dict, OwnedObjectPath, OwnedValue, Str, StructureBuilder, Value};

        fn decode_tray_icon_pixmaps() -> Vec<(i32, i32, Vec<u8>)> {
            let mut decoder = png::Decoder::new(Cursor::new(TRAY_ICON_PNG));
            decoder.set_transformations(
                png::Transformations::EXPAND | png::Transformations::STRIP_16,
            );
            let Ok(mut reader) = decoder.read_info() else {
                return Vec::new();
            };
            let (width, height) = reader.info().size();
            let Some(buf_size) = reader.output_buffer_size() else {
                return Vec::new();
            };
            let mut raw = vec![0u8; buf_size];
            let Ok(info) = reader.next_frame(&mut raw) else {
                return Vec::new();
            };
            let slice = &raw[..info.buffer_size()];
            let pixels = (width as usize).saturating_mul(height as usize);
            let rgba: Vec<u8> = match info.color_type {
                png::ColorType::Rgba if slice.len() >= pixels * 4 => slice[..pixels * 4].to_vec(),
                png::ColorType::Rgb if slice.len() >= pixels * 3 => {
                    let mut out = Vec::with_capacity(pixels * 4);
                    for px in slice[..pixels * 3].chunks_exact(3) {
                        out.extend_from_slice(&[px[0], px[1], px[2], 255]);
                    }
                    out
                }
                _ => return Vec::new(),
            };
            let mut out = Vec::new();
            for &size in &[32usize, 64usize] {
                let argb = super::super::downsample_rgba_to_argb_be(
                    &rgba,
                    width as usize,
                    height as usize,
                    size,
                );
                if !argb.is_empty() {
                    out.push((size as i32, size as i32, argb));
                }
            }
            out
        }

        struct AetherSni {
            icon_pixmaps: Vec<(i32, i32, Vec<u8>)>,
            on_show: Arc<dyn Fn() + Send + Sync>,
        }

        #[zbus::interface(name = "org.kde.StatusNotifierItem")]
        impl AetherSni {
            #[zbus(property)]
            fn category(&self) -> String {
                "ApplicationStatus".to_string()
            }

            #[zbus(property)]
            fn id(&self) -> String {
                "aetherdesk".to_string()
            }

            #[zbus(property)]
            fn title(&self) -> String {
                "AetherDesk".to_string()
            }

            #[zbus(property)]
            fn status(&self) -> String {
                "Active".to_string()
            }

            #[zbus(property)]
            fn window_id(&self) -> u32 {
                0
            }

            #[zbus(property)]
            fn icon_name(&self) -> String {
                String::new()
            }

            #[zbus(property)]
            fn icon_theme_path(&self) -> String {
                String::new()
            }

            #[zbus(property)]
            fn icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
                self.icon_pixmaps.clone()
            }

            #[zbus(property)]
            fn overlay_icon_name(&self) -> String {
                String::new()
            }

            #[zbus(property)]
            fn overlay_icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
                Vec::new()
            }

            #[zbus(property)]
            fn attention_icon_name(&self) -> String {
                String::new()
            }

            #[zbus(property)]
            fn attention_icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
                Vec::new()
            }

            #[zbus(property)]
            fn attention_movie_name(&self) -> String {
                String::new()
            }

            #[zbus(property)]
            fn tool_tip(&self) -> (String, Vec<(i32, i32, Vec<u8>)>, String, String) {
                (
                    String::new(),
                    Vec::new(),
                    "AetherDesk".to_string(),
                    format!("AetherDesk v{} - 远程桌面", env!("CARGO_PKG_VERSION")),
                )
            }

            #[zbus(property)]
            fn item_is_menu(&self) -> bool {
                false
            }

            #[zbus(property)]
            fn menu(&self) -> OwnedObjectPath {
                OwnedObjectPath::try_from("/MenuBar").expect("static dbusmenu object path")
            }

            fn activate(&self, _x: i32, _y: i32) {
                (self.on_show)();
            }

            fn secondary_activate(&self, _x: i32, _y: i32) {
                (self.on_show)();
            }

            fn context_menu(&self, _x: i32, _y: i32) {}

            fn scroll(&self, _delta: i32, _orientation: &str) {}
        }

        struct AetherDbusMenu {
            on_show: Arc<dyn Fn() + Send + Sync>,
            on_quit: Arc<dyn Fn() + Send + Sync>,
        }

        impl AetherDbusMenu {
            fn item_props(id: i32) -> HashMap<String, OwnedValue> {
                let mut m = HashMap::new();
                match id {
                    0 => {
                        m.insert(
                            "children-display".to_string(),
                            OwnedValue::from(Str::from("submenu")),
                        );
                    }
                    1 => {
                        m.insert(
                            "label".to_string(),
                            OwnedValue::from(Str::from("打开 AetherDesk")),
                        );
                        m.insert("enabled".to_string(), OwnedValue::from(true));
                        m.insert("visible".to_string(), OwnedValue::from(true));
                    }
                    2 => {
                        m.insert(
                            "type".to_string(),
                            OwnedValue::from(Str::from("separator")),
                        );
                        m.insert("visible".to_string(), OwnedValue::from(true));
                    }
                    3 => {
                        m.insert(
                            "label".to_string(),
                            OwnedValue::from(Str::from("退出 AetherDesk（断开连接）")),
                        );
                        m.insert("enabled".to_string(), OwnedValue::from(true));
                        m.insert("visible".to_string(), OwnedValue::from(true));
                    }
                    _ => {}
                }
                m
            }

            fn pack_node(
                id: i32,
                props: HashMap<String, OwnedValue>,
                children: Vec<OwnedValue>,
            ) -> OwnedValue {
                let st = StructureBuilder::new()
                    .append_field(Value::I32(id))
                    .append_field(Value::Dict(Dict::from(props)))
                    .append_field(Value::Array(Array::from(children)))
                    .build();
                OwnedValue::try_from(st).expect("valid dbusmenu layout node")
            }

            fn handle_event(&self, id: i32, event_id: &str) {
                if event_id == "clicked" {
                    match id {
                        1 => (self.on_show)(),
                        3 => (self.on_quit)(),
                        _ => {}
                    }
                }
            }
        }

        #[zbus::interface(name = "com.canonical.dbusmenu")]
        impl AetherDbusMenu {
            #[zbus(property)]
            fn version(&self) -> u32 {
                3
            }

            #[zbus(property)]
            fn text_direction(&self) -> String {
                "ltr".to_string()
            }

            #[zbus(property)]
            fn status(&self) -> String {
                "normal".to_string()
            }

            #[zbus(property)]
            fn icon_theme_path(&self) -> Vec<String> {
                Vec::new()
            }

            fn get_layout(
                &self,
                parent_id: i32,
                recursion_depth: i32,
                _property_names: Vec<String>,
            ) -> (u32, (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>)) {
                let children = if parent_id == 0 && recursion_depth != 0 {
                    vec![
                        Self::pack_node(1, Self::item_props(1), Vec::new()),
                        Self::pack_node(2, Self::item_props(2), Vec::new()),
                        Self::pack_node(3, Self::item_props(3), Vec::new()),
                    ]
                } else {
                    Vec::new()
                };
                (1u32, (parent_id, Self::item_props(parent_id), children))
            }

            fn get_group_properties(
                &self,
                ids: Vec<i32>,
                _property_names: Vec<String>,
            ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
                ids.into_iter()
                    .map(|id| (id, Self::item_props(id)))
                    .collect()
            }

            fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<OwnedValue> {
                Self::item_props(id)
                    .remove(&name)
                    .ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("unknown property {name}")))
            }

            fn about_to_show(&self, _id: i32) -> bool {
                false
            }

            fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
                (Vec::new(), Vec::new())
            }

            fn event(&self, id: i32, event_id: String, _data: OwnedValue, _timestamp: u32) {
                self.handle_event(id, &event_id);
            }

            fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
                for (id, event_id, _, _) in events {
                    self.handle_event(id, &event_id);
                }
                Vec::new()
            }
        }

        async fn query_watcher_owner(conn: &zbus::Connection) -> Option<(String, &'static str)> {
            let dbus = zbus::Proxy::new(
                conn,
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
            )
            .await
            .ok()?;
            for dest in [
                "org.kde.StatusNotifierWatcher",
                "org.freedesktop.StatusNotifierWatcher",
            ] {
                if let Ok(owner) = dbus.call::<_, _, String>("GetNameOwner", &(dest,)).await {
                    if !owner.is_empty() {
                        return Some((owner, dest));
                    }
                }
            }
            None
        }

        async fn register_with_watcher(
            conn: &zbus::Connection,
            dest: &str,
            bus_name: &str,
        ) -> bool {
            let Ok(proxy) = zbus::Proxy::new(conn, dest, "/StatusNotifierWatcher", dest).await
            else {
                return false;
            };
            if proxy
                .call::<_, _, ()>("RegisterStatusNotifierItem", &(bus_name,))
                .await
                .is_ok()
            {
                return true;
            }
            proxy
                .call::<_, _, ()>("RegisterStatusNotifierItem", &("/StatusNotifierItem",))
                .await
                .is_ok()
        }

        pub fn spawn(
            on_show: Arc<dyn Fn() + Send + Sync>,
            on_quit: Arc<dyn Fn() + Send + Sync>,
        ) {
            std::thread::Builder::new()
                .name("aether-linux-tray".into())
                .spawn(move || {
                    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    else {
                        return;
                    };
                    rt.block_on(async move {
                        let bus_name =
                            format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
                        let sni = AetherSni {
                            icon_pixmaps: decode_tray_icon_pixmaps(),
                            on_show: on_show.clone(),
                        };
                        let menu = AetherDbusMenu { on_show, on_quit };
                        let Ok(builder) = zbus::connection::Builder::session() else {
                            tracing::debug!("Linux tray: D-Bus session bus unavailable");
                            return;
                        };
                        let Ok(builder) = builder.name(bus_name.as_str()) else {
                            return;
                        };
                        let Ok(builder) = builder.serve_at("/StatusNotifierItem", sni) else {
                            return;
                        };
                        let Ok(builder) = builder.serve_at("/MenuBar", menu) else {
                            return;
                        };
                        let Ok(conn) = builder.build().await else {
                            tracing::debug!("Linux tray: failed to connect to session D-Bus");
                            return;
                        };

                        let mut last_watcher_owner: Option<String> = None;
                        let mut ticks: u32 = 0;
                        while !LISTENER_STOP.load(Ordering::Acquire) {
                            if ticks % 15 == 0 {
                                match query_watcher_owner(&conn).await {
                                    Some((owner, dest)) => {
                                        if last_watcher_owner.as_deref() != Some(owner.as_str()) {
                                            if register_with_watcher(&conn, dest, &bus_name).await {
                                                tracing::info!(
                                                    "Linux system tray registered via {dest} ({bus_name})"
                                                );
                                                last_watcher_owner = Some(owner);
                                                TRAY_AVAILABLE.store(true, Ordering::Release);
                                            }
                                        }
                                    }
                                    None => {
                                        last_watcher_owner = None;
                                        TRAY_AVAILABLE.store(false, Ordering::Release);
                                    }
                                }
                            }
                            ticks = ticks.wrapping_add(1);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                        TRAY_AVAILABLE.store(false, Ordering::Release);
                    });
                })
                .ok();
        }
    }

    #[cfg(target_os = "macos")]
    #[allow(unexpected_cfgs)]
    mod macos_tray {
        use super::{TRAY_AVAILABLE, TRAY_ICON_PNG};
        use objc::declare::ClassDecl;
        use objc::runtime::{Class, Object, Sel, BOOL, NO, YES};
        use objc::{class, msg_send, sel, sel_impl};
        use std::ffi::{c_char, c_void, CString};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex, OnceLock};

        #[link(name = "AppKit", kind = "framework")]
        extern "C" {}
        #[link(name = "Foundation", kind = "framework")]
        extern "C" {}

        #[link(name = "objc")]
        extern "C" {
            fn object_getClass(obj: *const Object) -> *mut Class;
            fn class_addMethod(
                cls: *mut Class,
                name: Sel,
                imp: *const c_void,
                types: *const c_char,
            ) -> BOOL;
        }

        #[repr(C)]
        #[derive(Clone, Copy, Debug)]
        struct CGSize {
            width: f64,
            height: f64,
        }

        unsafe impl objc::Encode for CGSize {
            fn encode() -> objc::Encoding {
                unsafe { objc::Encoding::from_str("{CGSize=dd}") }
            }
        }

        static MAC_SHOW_CB: Mutex<Option<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(None);
        static MAC_QUIT_CB: Mutex<Option<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(None);
        static MAC_STATUS_ITEM: AtomicUsize = AtomicUsize::new(0);
        static MAC_TRAY_TARGET: AtomicUsize = AtomicUsize::new(0);
        static DOCK_REOPEN_HOOKED_CLS: AtomicUsize = AtomicUsize::new(0);

        unsafe fn nsstring(s: &str) -> *mut Object {
            let c = CString::new(s).unwrap_or_else(|_| CString::new("").unwrap());
            msg_send![class!(NSString), stringWithUTF8String: c.as_ptr()]
        }

        extern "C" fn handle_show_window(_this: &Object, _cmd: Sel, _sender: *mut Object) {
            bring_to_front();
            let cb = MAC_SHOW_CB.lock().ok().and_then(|g| g.clone());
            if let Some(f) = cb {
                f();
            }
        }

        extern "C" fn handle_quit_app(_this: &Object, _cmd: Sel, _sender: *mut Object) {
            let cb = MAC_QUIT_CB.lock().ok().and_then(|g| g.clone());
            if let Some(f) = cb {
                f();
            }
        }

        extern "C" fn handle_app_reopen(
            _this: &Object,
            _cmd: Sel,
            _sender: *mut Object,
            _has_visible_windows: BOOL,
        ) -> BOOL {
            bring_to_front();
            let cb = MAC_SHOW_CB.lock().ok().and_then(|g| g.clone());
            if let Some(f) = cb {
                f();
            }
            YES
        }

        /// Dynamically attaches `applicationShouldHandleReopen:hasVisibleWindows:` onto `winit`'s
        /// existing `WinitApplicationDelegate` class without replacing `[NSApp delegate]`, then
        /// re-binds the exact same delegate so AppKit refreshes its optional-selector bitmask.
        /// Clicking the macOS Dock icon after closing the window with the red `×` button then
        /// immediately restores and focuses AetherDesk's main window.
        pub fn install_dock_reopen_hook() {
            unsafe {
                let is_main: BOOL = msg_send![class!(NSThread), isMainThread];
                if is_main != YES {
                    return;
                }
                let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
                if app.is_null() {
                    return;
                }
                let del: *mut Object = msg_send![app, delegate];
                if del.is_null() {
                    return;
                }
                let del_cls: *mut Class = object_getClass(del);
                if del_cls.is_null() {
                    return;
                }
                let cls_addr = del_cls as usize;
                if DOCK_REOPEN_HOOKED_CLS.load(Ordering::Acquire) == cls_addr {
                    return;
                }
                #[cfg(target_arch = "aarch64")]
                let types = b"B@:@B\0".as_ptr() as *const c_char;
                #[cfg(not(target_arch = "aarch64"))]
                let types = b"c@:@c\0".as_ptr() as *const c_char;
                let _ = class_addMethod(
                    del_cls,
                    sel!(applicationShouldHandleReopen:hasVisibleWindows:),
                    handle_app_reopen
                        as extern "C" fn(&Object, Sel, *mut Object, BOOL) -> BOOL
                        as *const c_void,
                    types,
                );
                // Re-set the exact same delegate (retained across nil) so NSApplication rebuilds
                // its internal `_delegateFlags` cache and starts delivering Dock reopen clicks.
                let _: *mut Object = msg_send![del, retain];
                let _: () = msg_send![app, setDelegate: std::ptr::null_mut::<Object>()];
                let _: () = msg_send![app, setDelegate: del];
                let _: () = msg_send![del, release];
                DOCK_REOPEN_HOOKED_CLS.store(cls_addr, Ordering::Release);
            }
        }

        fn tray_target_class() -> &'static Class {
            static CLS: OnceLock<&'static Class> = OnceLock::new();
            CLS.get_or_init(|| {
                if let Some(existing) = Class::get("AetherDeskMacTrayTarget") {
                    return existing;
                }
                let mut decl = ClassDecl::new("AetherDeskMacTrayTarget", class!(NSObject))
                    .expect("register AetherDeskMacTrayTarget");
                unsafe {
                    decl.add_method(
                        sel!(aetherShowWindow:),
                        handle_show_window as extern "C" fn(&Object, Sel, *mut Object),
                    );
                    decl.add_method(
                        sel!(aetherQuitApp:),
                        handle_quit_app as extern "C" fn(&Object, Sel, *mut Object),
                    );
                }
                decl.register()
            })
        }

        pub fn init(
            on_show: Arc<dyn Fn() + Send + Sync>,
            on_quit: Arc<dyn Fn() + Send + Sync>,
        ) {
            if let Ok(mut g) = MAC_SHOW_CB.lock() {
                *g = Some(on_show);
            }
            if let Ok(mut g) = MAC_QUIT_CB.lock() {
                *g = Some(on_quit);
            }
            if MAC_STATUS_ITEM.load(Ordering::Acquire) != 0 {
                TRAY_AVAILABLE.store(true, Ordering::Release);
                return;
            }
            unsafe {
                let pool: *mut Object = msg_send![class!(NSAutoreleasePool), new];
                let _: *mut Object = msg_send![class!(NSApplication), sharedApplication];

                let status_bar: *mut Object = msg_send![class!(NSStatusBar), systemStatusBar];
                if status_bar.is_null() {
                    let _: () = msg_send![pool, drain];
                    return;
                }
                let item: *mut Object = msg_send![status_bar, statusItemWithLength: -1.0f64];
                if item.is_null() {
                    let _: () = msg_send![pool, drain];
                    return;
                }
                let _: *mut Object = msg_send![item, retain];
                MAC_STATUS_ITEM.store(item as usize, Ordering::Release);

                let button: *mut Object = msg_send![item, button];
                if !button.is_null() {
                    let data: *mut Object = msg_send![
                        class!(NSData),
                        dataWithBytes: TRAY_ICON_PNG.as_ptr() as *const c_void
                        length: TRAY_ICON_PNG.len()
                    ];
                    let img_alloc: *mut Object = msg_send![class!(NSImage), alloc];
                    let img: *mut Object = msg_send![img_alloc, initWithData: data];
                    if !img.is_null() {
                        let _: () = msg_send![img, setSize: CGSize { width: 18.0, height: 18.0 }];
                        let _: () = msg_send![img, setTemplate: NO];
                        let _: () = msg_send![button, setImage: img];
                        let _: () = msg_send![img, release];
                    } else {
                        let _: () = msg_send![button, setTitle: nsstring("AD")];
                    }
                    let tip = format!(
                        "AetherDesk v{} - Remote Desktop",
                        env!("CARGO_PKG_VERSION")
                    );
                    let _: () = msg_send![button, setToolTip: nsstring(&tip)];
                }

                let target_cls = tray_target_class();
                let target: *mut Object = msg_send![target_cls, new];
                MAC_TRAY_TARGET.store(target as usize, Ordering::Release);

                let menu_alloc: *mut Object = msg_send![class!(NSMenu), alloc];
                let menu: *mut Object = msg_send![menu_alloc, initWithTitle: nsstring("AetherDesk")];

                let show_alloc: *mut Object = msg_send![class!(NSMenuItem), alloc];
                let show_item: *mut Object = msg_send![
                    show_alloc,
                    initWithTitle: nsstring("打开 AetherDesk")
                    action: sel!(aetherShowWindow:)
                    keyEquivalent: nsstring("")
                ];
                let _: () = msg_send![show_item, setTarget: target];
                let _: () = msg_send![menu, addItem: show_item];
                let _: () = msg_send![show_item, release];

                let sep: *mut Object = msg_send![class!(NSMenuItem), separatorItem];
                let _: () = msg_send![menu, addItem: sep];

                let quit_alloc: *mut Object = msg_send![class!(NSMenuItem), alloc];
                let quit_item: *mut Object = msg_send![
                    quit_alloc,
                    initWithTitle: nsstring("退出 AetherDesk（断开连接）")
                    action: sel!(aetherQuitApp:)
                    keyEquivalent: nsstring("q")
                ];
                let _: () = msg_send![quit_item, setTarget: target];
                let _: () = msg_send![menu, addItem: quit_item];
                let _: () = msg_send![quit_item, release];

                let _: () = msg_send![item, setMenu: menu];
                let _: () = msg_send![menu, release];
                install_dock_reopen_hook();
                let _: () = msg_send![pool, drain];
                TRAY_AVAILABLE.store(true, Ordering::Release);
            }
        }

        pub fn bring_to_front() {
            install_dock_reopen_hook();
            unsafe {
                let is_main: BOOL = msg_send![class!(NSThread), isMainThread];
                if is_main != YES {
                    return;
                }
                let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
                if !app.is_null() {
                    // Keep standard Regular activation policy so the Dock icon stays visible.
                    let cur_policy: isize = msg_send![app, activationPolicy];
                    if cur_policy != 0 {
                        let _: BOOL = msg_send![app, setActivationPolicy: 0isize];
                    }
                    let _: () = msg_send![app, activateIgnoringOtherApps: YES];
                    // Deminiaturize any minimized app window when restoring from Dock or menu bar.
                    let windows: *mut Object = msg_send![app, windows];
                    if !windows.is_null() {
                        let count: usize = msg_send![windows, count];
                        for idx in 0..count {
                            let win: *mut Object = msg_send![windows, objectAtIndex: idx];
                            if !win.is_null() {
                                let mini: BOOL = msg_send![win, isMiniaturized];
                                if mini == YES {
                                    let _: () = msg_send![win, deminiaturize: std::ptr::null_mut::<Object>()];
                                }
                            }
                        }
                    }
                }
            }
        }

        pub fn shutdown() {
            TRAY_AVAILABLE.store(false, Ordering::Release);
            let item_ptr = MAC_STATUS_ITEM.swap(0, Ordering::AcqRel) as *mut Object;
            let target_ptr = MAC_TRAY_TARGET.swap(0, Ordering::AcqRel) as *mut Object;
            unsafe {
                let is_main: BOOL = msg_send![class!(NSThread), isMainThread];
                if is_main == YES && !item_ptr.is_null() {
                    let bar: *mut Object = msg_send![class!(NSStatusBar), systemStatusBar];
                    if !bar.is_null() {
                        let _: () = msg_send![bar, removeStatusItem: item_ptr];
                    }
                    let _: () = msg_send![item_ptr, release];
                }
                if !target_ptr.is_null() {
                    let _: () = msg_send![target_ptr, release];
                }
            }
        }
    }

    fn single_instance_sock_path() -> PathBuf {
        crate::app_data_dir(false).join("gui_instance.sock")
    }

    #[cfg(target_os = "macos")]
    fn launch_agent_plist_path() -> Option<PathBuf> {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("LaunchAgents")
                    .join("com.yijinglab.aetherdesk.plist")
            })
    }

    #[cfg(target_os = "linux")]
    fn systemd_user_unit_path() -> Option<PathBuf> {
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| {
                PathBuf::from(h)
                    .join(".config")
                    .join("systemd")
                    .join("user")
                    .join("aetherdesk.service")
            })
    }

    #[cfg(target_os = "linux")]
    fn write_and_enable_systemd_user_unit(exe: &std::path::Path) -> anyhow::Result<()> {
        let Some(unit_path) = systemd_user_unit_path() else {
            return Ok(());
        };
        if let Some(parent) = unit_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Bind to `graphical-session.target` with `--autostart` so Arch Linux + `niri-session`
        // (including autologin + instant lockscreen setups), GNOME, and KDE start AetherDesk
        // silently in the system tray right after `WAYLAND_DISPLAY` / `NIRI_SOCKET` are exported.
        let unit = super::format_systemd_user_unit(exe);
        std::fs::write(&unit_path, unit)?;
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        // Cleanly migrate any legacy `default.target.wants` symlink to `graphical-session.target.wants`.
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "aetherdesk.service"])
            .status();
        let _ = Command::new("systemctl")
            .args(["--user", "enable", "aetherdesk.service"])
            .status();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn xdg_autostart_desktop_path() -> Option<PathBuf> {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()) {
            return Some(PathBuf::from(xdg).join("autostart").join("aetherdesk.desktop"));
        }
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| {
                PathBuf::from(h)
                    .join(".config")
                    .join("autostart")
                    .join("aetherdesk.desktop")
            })
    }

    #[cfg(target_os = "macos")]
    fn write_macos_launch_agent() -> anyhow::Result<()> {
        let exe = std::env::current_exe()?;
        let exe_escaped = aether_vdd::xml::escape_xml_text(&exe.to_string_lossy());
        let Some(plist_path) = launch_agent_plist_path() else {
            anyhow::bail!("无法确定 macOS LaunchAgents 目录");
        };
        if let Some(parent) = plist_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.yijinglab.aetherdesk</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_escaped}</string>
        <string>--autostart</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
"#
        );
        std::fs::write(&plist_path, plist)?;
        Ok(())
    }

    pub fn is_autostart_enabled() -> bool {
        #[cfg(target_os = "macos")]
        {
            launch_agent_plist_path().is_some_and(|p| p.exists())
        }
        #[cfg(target_os = "linux")]
        {
            xdg_autostart_desktop_path().is_some_and(|p| p.exists())
                || systemd_user_unit_path().is_some_and(|p| p.exists())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    pub fn set_autostart_enabled(enable: bool) -> anyhow::Result<()> {
        #[cfg(target_os = "macos")]
        {
            if enable {
                write_macos_launch_agent()?;
            } else if let Some(plist_path) = launch_agent_plist_path() {
                if plist_path.exists() {
                    let _ = std::fs::remove_file(plist_path);
                }
            }
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            if enable {
                let exe = std::env::current_exe()?;
                let Some(desktop_path) = xdg_autostart_desktop_path() else {
                    anyhow::bail!("无法确定 XDG autostart 目录");
                };
                if let Some(parent) = desktop_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let desktop = format!(
                    "[Desktop Entry]\nType=Application\nName=AetherDesk\nComment=AetherDesk Remote Desktop\nExec=\"{}\" --autostart\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
                    exe.display()
                );
                std::fs::write(&desktop_path, desktop)?;
                // Also install & enable the `graphical-session.target` systemd user unit so
                // Wayland compositors like Arch + `niri-session` (which do not run XDG autostart
                // `.desktop` files by default) launch AetherDesk reliably on boot/autologin.
                let _ = write_and_enable_systemd_user_unit(&exe);
            } else {
                if let Some(desktop_path) = xdg_autostart_desktop_path() {
                    if desktop_path.exists() {
                        let _ = std::fs::remove_file(desktop_path);
                    }
                }
                if let Some(unit_path) = systemd_user_unit_path() {
                    if unit_path.exists() {
                        let _ = Command::new("systemctl")
                            .args(["--user", "disable", "aetherdesk.service"])
                            .status();
                        let _ = std::fs::remove_file(unit_path);
                        let _ = Command::new("systemctl")
                            .args(["--user", "daemon-reload"])
                            .status();
                    }
                }
            }
            return Ok(());
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = enable;
            anyhow::bail!("当前平台暂不支持开机自启配置")
        }
    }

    pub fn platform_service_ui_strings() -> (bool, String, String, String) {
        #[cfg(target_os = "macos")]
        {
            let screen_ok = aether_input::is_macos_screen_recording_trusted(false);
            let ax_ok = aether_input::is_macos_accessibility_trusted(false);
            let agent_ok = launch_agent_plist_path().is_some_and(|p| p.exists());
            let ready = screen_ok && ax_ok;
            let badge = if ready && agent_ok {
                "权限+自启就绪".to_string()
            } else if ready {
                "权限已就绪".to_string()
            } else if !screen_ok && !ax_ok {
                "需屏幕录制+辅助功能".to_string()
            } else if !screen_ok {
                "需屏幕录制权限".to_string()
            } else {
                "需辅助功能权限".to_string()
            };
            let desc = "macOS 作为被控端需授权「屏幕录制」与「辅助功能」权限（主控端无需额外权限；更新版本后若列表已勾选但无法操控，请先点「-」移除再重新勾选）；点击下方可引导授权并配置登录自启。".to_string();
            let action = if ready && agent_ok {
                "移除 macOS 登录自启".to_string()
            } else if ready {
                "启用 macOS 登录自启".to_string()
            } else {
                "授权 macOS 远控权限并开启自启".to_string()
            };
            return (ready && agent_ok, badge, desc, action);
        }
        #[cfg(target_os = "linux")]
        {
            let (input_ok, input_label) = aether_input::check_linux_input_readiness();
            let unit_ok = systemd_user_unit_path().is_some_and(|p| p.exists());
            let vdd_ok = aether_vdd::niri::is_drm_vdd_helper_installed();
            let ready = unit_ok && input_ok && vdd_ok;
            let badge = if ready {
                format!("{input_label} · 关屏虚拟屏 · 自启")
            } else if unit_ok && input_ok {
                format!("{input_label} · 需配虚拟屏")
            } else {
                input_label
            };
            let desc = "配置 /dev/uinput 权限、主显卡空闲接口关屏免密虚拟屏助手及 systemd 用户服务后，可在 Ubuntu 及 Arch Linux (Wayland + Niri) 下实现关屏直连、免弹窗新建虚拟屏与无人值守远控。".to_string();
            let action = if ready {
                "卸载 systemd 用户服务".to_string()
            } else {
                "一键配置权限、关屏虚拟屏与后台服务".to_string()
            };
            return (ready, badge, desc, action);
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            (false, "未配置".into(), "当前平台运行在前台模式。".into(), "配置后台服务".into())
        }
    }

    pub fn spawn_system_tray(
        on_show: impl Fn() + Send + Sync + 'static,
        on_quit: impl Fn() + Send + Sync + 'static,
    ) {
        LISTENER_STOP.store(false, Ordering::Release);
        let on_show: Arc<dyn Fn() + Send + Sync> = Arc::new(on_show);
        let on_quit: Arc<dyn Fn() + Send + Sync> = Arc::new(on_quit);

        #[cfg(target_os = "linux")]
        linux_tray::spawn(on_show.clone(), on_quit.clone());

        #[cfg(target_os = "macos")]
        macos_tray::init(on_show.clone(), on_quit.clone());

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = &on_quit;

        let sock_path = single_instance_sock_path();
        if let Some(parent) = sock_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(&sock_path);
        let Ok(listener) = UnixListener::bind(&sock_path) else {
            return;
        };
        let _ = listener.set_nonblocking(true);
        std::thread::Builder::new()
            .name("aether-single-instance".into())
            .spawn(move || {
                while !LISTENER_STOP.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let mut buf = [0u8; 32];
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
                            if let Ok(n) = stream.read(&mut buf) {
                                if buf[..n].starts_with(b"SHOW") {
                                    on_show();
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(120));
                        }
                        Err(_) => break,
                    }
                }
                let _ = std::fs::remove_file(&sock_path);
            })
            .ok();
    }

    pub fn install_and_start_service() -> anyhow::Result<()> {
        #[cfg(target_os = "macos")]
        {
            let screen_ok = aether_input::is_macos_screen_recording_trusted(true);
            let ax_ok = aether_input::is_macos_accessibility_trusted(true);
            if !ax_ok {
                aether_input::open_macos_accessibility_settings();
            } else if !screen_ok {
                aether_input::open_macos_screen_recording_settings();
            }
            write_macos_launch_agent()?;
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let exe = std::env::current_exe()?;
            write_and_enable_systemd_user_unit(&exe)?;
            let needs_uinput = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/uinput")
                .is_err();
            let needs_vdd = !aether_vdd::niri::is_drm_vdd_helper_installed();
            if needs_uinput || needs_vdd {
                let user = aether_vdd::niri::current_linux_username();
                let uinput_script = concat!(
                    "set -e\n",
                    "printf 'KERNEL==\"uinput\", SUBSYSTEM==\"misc\", MODE=\"0660\", GROUP=\"input\", OPTIONS+=\"static_node=uinput\"\\n' > /etc/udev/rules.d/99-aetherdesk-uinput.rules\n",
                    "groupadd -f input\n",
                    "[ -z \"$1\" ] || usermod -aG input \"$1\"\n",
                    "modprobe uinput || true\n",
                    "udevadm control --reload-rules\n",
                    "udevadm trigger /dev/uinput || true\n",
                    "if [ -e /dev/uinput ]; then chgrp input /dev/uinput && chmod 0660 /dev/uinput || true; fi\n"
                );
                let vdd_script = aether_vdd::niri::drm_vdd_helper_install_shell_snippet();
                let script = format!("{uinput_script}{vdd_script}");
                let st = Command::new("pkexec")
                    .args(["sh", "-c", &script, "_", &user])
                    .status();
                if !st.is_ok_and(|s| s.success()) {
                    anyhow::bail!(
                        "未能通过 pkexec 完成 Linux 权限与关屏虚拟屏配置（请手动执行 sudo install-linux.sh）"
                    );
                }
            }
            return Ok(());
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            anyhow::bail!("unsupported platform")
        }
    }

    pub fn ensure_service_updated_and_running() -> anyhow::Result<()> {
        Ok(())
    }

    pub fn uninstall_service() -> anyhow::Result<()> {
        #[cfg(target_os = "macos")]
        {
            if let Some(plist_path) = launch_agent_plist_path() {
                let _ = std::fs::remove_file(plist_path);
            }
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", "aetherdesk.service"])
                .status();
            if let Some(unit_path) = systemd_user_unit_path() {
                let _ = std::fs::remove_file(unit_path);
            }
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
            return Ok(());
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            anyhow::bail!("unsupported platform")
        }
    }

    pub fn is_service_installed() -> bool {
        #[cfg(target_os = "macos")]
        {
            let screen_ok = aether_input::is_macos_screen_recording_trusted(false);
            let ax_ok = aether_input::is_macos_accessibility_trusted(false);
            let agent_ok = launch_agent_plist_path().is_some_and(|p| p.exists());
            screen_ok && ax_ok && agent_ok
        }
        #[cfg(target_os = "linux")]
        {
            let (input_ok, _) = aether_input::check_linux_input_readiness();
            let unit_ok = systemd_user_unit_path().is_some_and(|p| p.exists());
            let vdd_ok = aether_vdd::niri::is_drm_vdd_helper_installed();
            input_ok && unit_ok && vdd_ok
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    pub fn installed_service_exe_matches_current() -> bool {
        true
    }
    pub fn is_service_running() -> bool {
        false
    }
    pub fn is_gui_instance_running() -> bool {
        UnixStream::connect(single_instance_sock_path()).is_ok()
    }
    pub fn is_system_tray_available() -> bool {
        TRAY_AVAILABLE.load(Ordering::Acquire)
    }
    pub fn prompt_console_manual_approval(
        _caller_code_pretty: &str,
        _auth_method_zh: &str,
        _timeout_secs: u32,
    ) -> Option<bool> {
        None
    }
    pub fn ensure_shared_programdata_acl(_dir: &Path) {}
    pub fn ensure_software_sas_policy() {}
    pub fn run_windows_service_dispatcher() -> anyhow::Result<()> {
        anyhow::bail!("Windows only")
    }
    pub fn notify_existing_instance_to_show() -> bool {
        if let Ok(mut stream) = UnixStream::connect(single_instance_sock_path()) {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            return stream.write_all(b"SHOW\n").is_ok();
        }
        false
    }
    pub fn shutdown_system_tray() {
        LISTENER_STOP.store(true, Ordering::Release);
        #[cfg(target_os = "macos")]
        macos_tray::shutdown();
        let _ = std::fs::remove_file(single_instance_sock_path());
    }
    pub fn wait_for_previous_tray_exit(_max_wait: std::time::Duration) {}
    pub fn stop_service_if_running() {}
    pub fn bring_main_window_to_front() {
        #[cfg(target_os = "macos")]
        macos_tray::bring_to_front();
    }
    pub fn configure_main_window_chrome() {
        #[cfg(target_os = "macos")]
        macos_tray::install_dock_reopen_hook();
    }
    pub fn signal_force_quit_to_viewer_windows(known_pids: &[u32]) -> Vec<u32> {
        known_pids.to_vec()
    }
    pub fn terminate_all_other_aether_processes() {}
}

/// Formats `~/.config/systemd/user/aetherdesk.service` synchronized with
/// `deploy/linux/aetherdesk.service`: quotes/escapes `ExecStart` so paths with spaces or special
/// characters stay valid, and bounds shutdown with `TimeoutStopSec=5` + `KillMode=mixed` so
/// `SIGTERM` triggers timely Linux virtual-display cleanup without stalling logout/reboot.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn format_systemd_user_unit(exe: &std::path::Path) -> String {
    let raw = exe.to_string_lossy();
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str(r"\\"),
            '"' => escaped.push_str(r#"\""#),
            '%' => escaped.push_str("%%"),
            '\n' | '\r' => {}
            _ => escaped.push(ch),
        }
    }
    format!(
        "[Unit]\n\
Description=AetherDesk Remote Desktop Host\n\
PartOf=graphical-session.target\n\
After=graphical-session.target pipewire.service wireplumber.service\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart=\"{escaped}\" --autostart\n\
Restart=on-failure\n\
RestartSec=3\n\
TimeoutStopSec=5\n\
KillMode=mixed\n\
\n\
[Install]\n\
WantedBy=graphical-session.target\n"
    )
}

/// Box-downsamples an RGBA8 image into a square `dst_size x dst_size` network-byte-order ARGB32
/// (`[A, R, G, B]`) pixmap as required by Linux `org.kde.StatusNotifierItem.IconPixmap`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn downsample_rgba_to_argb_be(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    dst_size: usize,
) -> Vec<u8> {
    if src_w == 0 || src_h == 0 || dst_size == 0 || src.len() < src_w * src_h * 4 {
        return Vec::new();
    }
    let mut out = vec![0u8; dst_size * dst_size * 4];
    for dy in 0..dst_size {
        let y0 = dy * src_h / dst_size;
        let y1 = ((dy + 1) * src_h / dst_size).max(y0 + 1).min(src_h);
        for dx in 0..dst_size {
            let x0 = dx * src_w / dst_size;
            let x1 = ((dx + 1) * src_w / dst_size).max(x0 + 1).min(src_w);
            let mut sum_a = 0u64;
            let mut sum_r = 0u64;
            let mut sum_g = 0u64;
            let mut sum_b = 0u64;
            let mut count = 0u64;
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let i = (sy * src_w + sx) * 4;
                    let a = u64::from(src[i + 3]);
                    sum_a += a;
                    sum_r += u64::from(src[i]) * a;
                    sum_g += u64::from(src[i + 1]) * a;
                    sum_b += u64::from(src[i + 2]) * a;
                    count += 1;
                }
            }
            let oi = (dy * dst_size + dx) * 4;
            let avg_a = (sum_a / count.max(1)).min(255) as u8;
            out[oi] = avg_a;
            if sum_a > 0 {
                out[oi + 1] = (sum_r / sum_a).min(255) as u8;
                out[oi + 2] = (sum_g / sum_a).min(255) as u8;
                out[oi + 3] = (sum_b / sum_a).min(255) as u8;
            }
        }
    }
    out
}

/// Returns `true` for Win32 window messages that attempt to maximize or edge-resize the fixed-size
/// Launcher window (non-client double-click `WM_NCLBUTTONDBLCLK`, `SC_MAXIMIZE` including the
/// double-click `0xF032` variant, and `SC_SIZE`).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn should_block_main_window_msg(u_msg: u32, w_param: usize) -> bool {
    const WM_NCLBUTTONDBLCLK: u32 = 0x00A3;
    const WM_SYSCOMMAND: u32 = 0x0112;
    const SC_SIZE: usize = 0xF000;
    const SC_MAXIMIZE: usize = 0xF030;

    if u_msg == WM_NCLBUTTONDBLCLK {
        return true;
    }
    if u_msg == WM_SYSCOMMAND {
        let cmd = w_param & 0xFFF0;
        return cmd == SC_MAXIMIZE || cmd == SC_SIZE;
    }
    false
}

/// Returns `true` ONLY for the real Slint `MainWindow` top-level window (never `winit`'s
/// invisible `WS_VISIBLE | WS_POPUP` + `WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW |
/// WS_EX_NOACTIVATE` `"Winit Thread Event Target"` helper window, never `AetherDeskTrayWindow`,
/// and never IME/tooltip helper windows).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn is_main_launcher_window_candidate(
    title: &str,
    class_name: &str,
    style: u32,
    ex_style: u32,
) -> bool {
    const WS_CAPTION_MASK: u32 = 0x00C0_0000;
    const HELPER_EX_MASK: u32 = 0x0000_0020 // WS_EX_TRANSPARENT
        | 0x0000_0080                       // WS_EX_TOOLWINDOW
        | 0x0008_0000                       // WS_EX_LAYERED
        | 0x0800_0000; // WS_EX_NOACTIVATE

    if title != "AetherDesk" && title != "Slint Window" {
        return false;
    }
    if class_name.eq_ignore_ascii_case("AetherDeskTrayWindow")
        || class_name.contains("Event Target")
    {
        return false;
    }
    if (style & WS_CAPTION_MASK) != WS_CAPTION_MASK {
        return false;
    }
    if (ex_style & HELPER_EX_MASK) != 0 {
        return false;
    }
    true
}

/// Returns `true` for executable filenames belonging to AetherDesk (`aether-desktop.exe`,
/// `aether-desktop.exe.old*`, `aether-desktop.exe.new*`).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn is_aether_desktop_image_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "aether-desktop.exe"
        || lower.starts_with("aether-desktop.exe.old")
        || lower.starts_with("aether-desktop.exe.new")
}

#[cfg(target_os = "windows")]
pub use win_impl::provision_locked_service_binary;

#[cfg(not(target_os = "windows"))]
pub use win_impl::platform_service_ui_strings;

pub use win_impl::{
    bring_main_window_to_front, configure_main_window_chrome, ensure_service_updated_and_running,
    ensure_shared_programdata_acl, ensure_software_sas_policy, install_and_start_service,
    installed_service_exe_matches_current, is_autostart_enabled, is_gui_instance_running,
    is_service_installed, is_service_running, is_system_tray_available,
    notify_existing_instance_to_show,
    prompt_console_manual_approval, run_windows_service_dispatcher, set_autostart_enabled,
    shutdown_system_tray, signal_force_quit_to_viewer_windows, spawn_system_tray,
    stop_service_if_running, terminate_all_other_aether_processes, uninstall_service,
    wait_for_previous_tray_exit,
};

#[cfg(test)]
mod tests {
    use super::{
        downsample_rgba_to_argb_be, format_systemd_user_unit, is_aether_desktop_image_name,
        is_main_launcher_window_candidate, should_block_main_window_msg,
    };

    #[test]
    fn converts_rgba_to_big_endian_argb32_tray_pixmap() {
        // 2x2 solid RGBA (#112233, alpha 0xFF) -> 1x1 big-endian ARGB32 [0xFF, 0x11, 0x22, 0x33].
        let src = [
            0x11, 0x22, 0x33, 0xFF, 0x11, 0x22, 0x33, 0xFF,
            0x11, 0x22, 0x33, 0xFF, 0x11, 0x22, 0x33, 0xFF,
        ];
        assert_eq!(downsample_rgba_to_argb_be(&src, 2, 2, 1), vec![0xFF, 0x11, 0x22, 0x33]);
        assert!(downsample_rgba_to_argb_be(&[], 2, 2, 1).is_empty());
    }

    #[test]
    fn rejects_winit_thread_event_target_and_matches_real_launcher_only() {
        const WS_VISIBLE: u32 = 0x1000_0000;
        const WS_POPUP: u32 = 0x8000_0000;
        const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
        const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
        const WS_THICKFRAME: u32 = 0x0004_0000;
        const WINIT_HELPER_EX: u32 = 0x0800_0000 | 0x0000_0020 | 0x0008_0000 | 0x0000_0080;

        // Exact winit 0.30 `create_event_target_window()` properties that previously triggered
        // the 920x620 transparent 1px rounded ghost border at (0, 0):
        assert!(!is_main_launcher_window_candidate(
            "",
            "Winit Thread Event Target",
            WS_VISIBLE | WS_POPUP,
            WINIT_HELPER_EX,
        ));
        // Even if a popup/layered helper ever had the AetherDesk title, reject it.
        assert!(!is_main_launcher_window_candidate(
            "AetherDesk",
            "Window Class",
            WS_VISIBLE | WS_POPUP,
            WINIT_HELPER_EX,
        ));
        assert!(!is_main_launcher_window_candidate(
            "AetherDesk Tray",
            "AetherDeskTrayWindow",
            0,
            0,
        ));
        // Real Slint MainWindow before and after stripping WS_MAXIMIZEBOX | WS_THICKFRAME:
        assert!(is_main_launcher_window_candidate(
            "AetherDesk",
            "Window Class",
            WS_VISIBLE | WS_OVERLAPPEDWINDOW,
            0x0000_0100,
        ));
        assert!(is_main_launcher_window_candidate(
            "AetherDesk",
            "Window Class",
            WS_VISIBLE | (WS_OVERLAPPEDWINDOW & !(WS_MAXIMIZEBOX | WS_THICKFRAME)),
            0x0000_0100,
        ));
        assert!(is_main_launcher_window_candidate(
            "Slint Window",
            "Window Class",
            WS_VISIBLE | WS_OVERLAPPEDWINDOW,
            0,
        ));
    }

    #[test]
    fn matches_aether_desktop_and_staged_update_images_only() {
        assert!(is_aether_desktop_image_name("aether-desktop.exe"));
        assert!(is_aether_desktop_image_name("Aether-Desktop.EXE"));
        assert!(is_aether_desktop_image_name("aether-desktop.exe.old"));
        assert!(is_aether_desktop_image_name("aether-desktop.exe.old.1765500000"));
        assert!(is_aether_desktop_image_name("aether-desktop.exe.new.1234.abcd"));
        assert!(!is_aether_desktop_image_name("aether-relay.exe"));
        assert!(!is_aether_desktop_image_name("explorer.exe"));
    }

    #[test]
    fn blocks_main_window_maximize_and_dblclick_messages_only() {
        // WM_NCLBUTTONDBLCLK (titlebar / frame double-click)
        assert!(should_block_main_window_msg(0x00A3, 2));
        // WM_SYSCOMMAND: SC_MAXIMIZE (0xF030) and titlebar dblclick maximize (0xF032)
        assert!(should_block_main_window_msg(0x0112, 0xF030));
        assert!(should_block_main_window_msg(0x0112, 0xF032));
        // WM_SYSCOMMAND: SC_SIZE (0xF000)
        assert!(should_block_main_window_msg(0x0112, 0xF000));
        // Minimize (0xF020), Move (0xF010), Close (0xF060), Restore (0xF120) must pass through
        assert!(!should_block_main_window_msg(0x0112, 0xF020));
        assert!(!should_block_main_window_msg(0x0112, 0xF010));
        assert!(!should_block_main_window_msg(0x0112, 0xF060));
        assert!(!should_block_main_window_msg(0x0112, 0xF120));
    }

    #[test]
    fn formats_systemd_user_unit_with_quoted_exec_and_stop_guards() {
        let std_unit = format_systemd_user_unit(std::path::Path::new("/usr/bin/aether-desktop"));
        assert!(std_unit.contains("ExecStart=\"/usr/bin/aether-desktop\" --autostart\n"));
        assert!(std_unit.contains("TimeoutStopSec=5\n"));
        assert!(std_unit.contains("KillMode=mixed\n"));
        assert!(std_unit.contains("PartOf=graphical-session.target\n"));
        assert!(std_unit.contains("WantedBy=graphical-session.target\n"));

        let spaced = format_systemd_user_unit(std::path::Path::new(
            "/opt/My \"Aether\" 100%/aether-desktop",
        ));
        assert!(spaced.contains(
            "ExecStart=\"/opt/My \\\"Aether\\\" 100%%/aether-desktop\" --autostart\n"
        ));
    }
}

