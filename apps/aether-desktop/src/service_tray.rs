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
        DefWindowProcW, DestroyMenu, DispatchMessageW, EnumWindows, FindWindowW, GetCursorPos,
        GetForegroundWindow, GetMessageW, GetWindowThreadProcessId, IsWindowVisible, LoadIconW,
        PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetWindowPos,
        ShowWindow, TrackPopupMenu, TranslateMessage, ASFW_ANY, CW_USEDEFAULT, HWND_NOTOPMOST,
        HWND_TOPMOST, IDI_APPLICATION, MF_STRING, MSG, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW,
        SW_RESTORE, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPEDWINDOW,
    };

    const SERVICE_NAME_STR: &str = "AetherDeskSvc";
    const WM_TRAY_CALLBACK: u32 = WM_APP + 42;
    const WM_WAKE_EXISTING: u32 = WM_APP + 43;
    const CMD_SHOW_WINDOW: usize = 1001;
    const CMD_QUIT_APP: usize = 1002;
    const HKEY_LOCAL_MACHINE: isize = (0x8000_0002u32 as i32) as isize;
    const KEY_WRITE: u32 = 0x0002_0006;
    const REG_DWORD: u32 = 4;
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
        fn RegSetValueExW(
            h_key: isize,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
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
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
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
    /// spawning a freshly self-updated process so single-instance detection never races.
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
            let _ = PostMessageW(hwnd, WM_DESTROY, WPARAM(0), LPARAM(0));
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
        let mut pid: u32 = 0;
        let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == GetCurrentProcessId()
            && hwnd.0 as isize != TRAY_HWND.load(Ordering::Relaxed)
            && IsWindowVisible(hwnd).as_bool()
        {
            *(lparam.0 as *mut HWND) = hwnd;
            return BOOL(0);
        }
        BOOL(1)
    }

    /// Forces AetherDesk's main Slint window to restore from minimized/hidden state and rise
    /// cleanly to the very front above all other applications on Windows 10/11.
    pub fn bring_main_window_to_front() {
        unsafe {
            let mut target = HWND(std::ptr::null_mut());
            let _ = EnumWindows(
                Some(find_main_hwnd_proc),
                LPARAM(&mut target as *mut HWND as isize),
            );
            if target.0.is_null() {
                if let Ok(found) = FindWindowW(PCWSTR::null(), w!("AetherDesk")) {
                    target = found;
                }
            }
            if target.0.is_null() {
                return;
            }
            let _ = ShowWindow(target, SW_RESTORE);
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
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                100,
                100,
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
                        let _ = AppendMenuW(hmenu, MF_STRING, CMD_SHOW_WINDOW, w!("Show AetherDesk"));
                        let _ = AppendMenuW(hmenu, MF_STRING, CMD_QUIT_APP, w!("Quit AetherDesk"));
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
                        if let Some(ref cb) = TRAY_QUIT_CB {
                            cb();
                        }
                        PostQuitMessage(0);
                    }
                    _ => {}
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    /// Ensures `C:\ProgramData\AetherDesk` exists and grants SYSTEM, Administrators, and
    /// Authenticated Users read/write/modify inheritance so the interactive GUI and `AetherDeskSvc`
    /// can share unified machine identity, settings, and atomic IPC files seamlessly.
    pub fn ensure_shared_programdata_acl(dir: &Path) {
        let _ = std::fs::create_dir_all(dir);
        let dir_str = dir.to_string_lossy();
        let dir_w = wide_null(&dir_str);
        // SY = SYSTEM (Full), BA = Built-in Administrators (Full), AU = Authenticated Users (Modify)
        let sddl_w = wide_null("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)");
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

    pub fn install_and_start_service() -> anyhow::Result<()> {
        ensure_shared_programdata_acl(&shared_programdata_dir());
        ensure_software_sas_policy();
        unsafe {
            let exe = std::env::current_exe()?;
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
            Ok(())
        }
    }

    /// Updates an already-installed `AetherDeskSvc` binary path to the current executable, restarts
    /// it if running an outdated version/identity, and ensures it is actively running.
    pub fn ensure_service_updated_and_running() -> anyhow::Result<()> {
        ensure_shared_programdata_acl(&shared_programdata_dir());
        ensure_software_sas_policy();
        unsafe {
            let exe = std::env::current_exe()?;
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
        ensure_shared_programdata_acl(&shared_programdata_dir());
        ensure_software_sas_policy();
        report_service_status(SERVICE_RUNNING, 0, 0);

        let mut last_session_id = u32::MAX;
        let mut child_handle: Option<HANDLE> = None;

        while !SERVICE_STOPPED_FLAG.load(Ordering::Relaxed) {
            let active_sid = WTSGetActiveConsoleSessionId();
            let child_alive = child_handle.is_some_and(|h| {
                WaitForSingleObject(h, 0).0 == windows::Win32::Foundation::WAIT_TIMEOUT.0
            });

            if active_sid != 0xFFFF_FFFF && (!child_alive || active_sid != last_session_id) {
                if let Some(h) = child_handle.take() {
                    let _ = TerminateProcess(h, 0);
                    let _ = WaitForSingleObject(h, 1500);
                    let _ = CloseHandle(h);
                }
                if let Some(h) = spawn_system_host_in_session(active_sid) {
                    child_handle = Some(h);
                    last_session_id = active_sid;
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }

        if let Some(h) = child_handle.take() {
            let _ = TerminateProcess(h, 0);
            let _ = WaitForSingleObject(h, 1500);
            let _ = CloseHandle(h);
        }
        report_service_status(SERVICE_STOPPED, 0, 0);
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                SERVICE_STOPPED_FLAG.store(true, Ordering::Relaxed);
                report_service_status(SERVICE_STOP_PENDING, 0, 3000);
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
        let _ = SetTokenInformation(
            dup_token,
            TOKEN_UI_ACCESS_CLASS,
            (&ui_access as *const u32) as *const c_void,
            std::mem::size_of::<u32>() as u32,
        );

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

#[cfg(not(target_os = "windows"))]
mod win_impl {
    use std::path::Path;
    pub fn spawn_system_tray(_on_show: impl Fn() + Send + Sync + 'static, _on_quit: impl Fn() + Send + Sync + 'static) {}
    pub fn install_and_start_service() -> anyhow::Result<()> { anyhow::bail!("Windows only") }
    pub fn ensure_service_updated_and_running() -> anyhow::Result<()> { anyhow::bail!("Windows only") }
    pub fn uninstall_service() -> anyhow::Result<()> { anyhow::bail!("Windows only") }
    pub fn is_service_installed() -> bool { false }
    pub fn is_service_running() -> bool { false }
    pub fn is_gui_instance_running() -> bool { false }
    pub fn prompt_console_manual_approval(
        _caller_code_pretty: &str,
        _auth_method_zh: &str,
        _timeout_secs: u32,
    ) -> Option<bool> {
        None
    }
    pub fn ensure_shared_programdata_acl(_dir: &Path) {}
    pub fn ensure_software_sas_policy() {}
    pub fn run_windows_service_dispatcher() -> anyhow::Result<()> { anyhow::bail!("Windows only") }
    pub fn notify_existing_instance_to_show() -> bool { false }
    pub fn shutdown_system_tray() {}
    pub fn wait_for_previous_tray_exit(_max_wait: std::time::Duration) {}
    pub fn stop_service_if_running() {}
    pub fn bring_main_window_to_front() {}
}

pub use win_impl::{
    bring_main_window_to_front, ensure_service_updated_and_running, ensure_shared_programdata_acl,
    ensure_software_sas_policy, install_and_start_service, is_gui_instance_running,
    is_service_installed, is_service_running, notify_existing_instance_to_show,
    prompt_console_manual_approval, run_windows_service_dispatcher, shutdown_system_tray,
    spawn_system_tray, stop_service_if_running, uninstall_service, wait_for_previous_tray_exit,
};

