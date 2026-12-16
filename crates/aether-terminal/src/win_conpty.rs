//! Native Windows 10/11 ConPTY (`CreatePseudoConsole`) backend with dynamic symbol resolution
//! (100% `cargo-xwin` link-safe) and automatic `NT AUTHORITY\SYSTEM -> Interactive User` token
//! delegation when running under `AetherDeskSvc --headless-host`.

use std::{
    ffi::c_void,
    fs::File,
    io::Write,
    mem::size_of,
    os::windows::io::FromRawHandle,
    path::{Path, PathBuf},
    ptr,
    sync::Mutex,
};

type Handle = *mut c_void;
type Hpcon = *mut c_void;
type Hmodule = *mut c_void;
type Hresult = i32;

const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const STILL_ACTIVE: u32 = 259;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const TOKEN_ELEVATION_CLASS: u32 = 20;

#[repr(C)]
#[derive(Clone, Copy)]
struct Coord {
    x: i16,
    y: i16,
}

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[repr(C)]
struct WtsSessionInfoW {
    session_id: u32,
    win_station_name: *mut u16,
    state: i32,
}

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

type FnCreatePseudoConsole =
    unsafe extern "system" fn(Coord, Handle, Handle, u32, *mut Hpcon) -> Hresult;
type FnResizePseudoConsole = unsafe extern "system" fn(Hpcon, Coord) -> Hresult;
type FnClosePseudoConsole = unsafe extern "system" fn(Hpcon);
type FnCreateEnvironmentBlock =
    unsafe extern "system" fn(*mut *mut c_void, Handle, i32) -> i32;
type FnDestroyEnvironmentBlock = unsafe extern "system" fn(*mut c_void) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleA(lp_module_name: *const u8) -> Hmodule;
    fn LoadLibraryA(lp_lib_file_name: *const u8) -> Hmodule;
    fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const u8) -> *const c_void;
    fn CreatePipe(
        h_read_pipe: *mut Handle,
        h_write_pipe: *mut Handle,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: u32,
    ) -> i32;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut c_void,
        dw_attribute_count: u32,
        dw_flags: u32,
        lp_size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut c_void,
        dw_flags: u32,
        attribute: usize,
        lp_value: *const c_void,
        cb_size: usize,
        lp_previous_value: *mut c_void,
        lp_return_size: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoExW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> i32;
    fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> i32;
    fn CloseHandle(h_object: Handle) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn WTSGetActiveConsoleSessionId() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process_handle: Handle,
        desired_access: u32,
        token_handle: *mut Handle,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: Handle,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn IsWellKnownSid(p_sid: *mut c_void, well_known_sid_type: i32) -> i32;
    fn CreateProcessAsUserW(
        h_token: Handle,
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoExW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
}

#[link(name = "wtsapi32")]
extern "system" {
    fn WTSQueryUserToken(session_id: u32, ph_token: *mut Handle) -> i32;
    fn WTSEnumerateSessionsW(
        h_server: Handle,
        reserved: u32,
        version: u32,
        pp_session_info: *mut *mut WtsSessionInfoW,
        p_count: *mut u32,
    ) -> i32;
    fn WTSFreeMemory(p_memory: *mut c_void);
}

struct ConPtyApi {
    create: FnCreatePseudoConsole,
    resize: FnResizePseudoConsole,
    close: FnClosePseudoConsole,
}

unsafe fn load_conpty_api() -> anyhow::Result<ConPtyApi> {
    let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
    if k32.is_null() {
        anyhow::bail!("GetModuleHandleA(kernel32.dll) failed");
    }
    let create_ptr = GetProcAddress(k32, b"CreatePseudoConsole\0".as_ptr());
    let resize_ptr = GetProcAddress(k32, b"ResizePseudoConsole\0".as_ptr());
    let close_ptr = GetProcAddress(k32, b"ClosePseudoConsole\0".as_ptr());
    if create_ptr.is_null() || resize_ptr.is_null() || close_ptr.is_null() {
        anyhow::bail!("当前 Windows 版本不支持 ConPTY（需 Windows 10 1809+ 或 Windows 11）");
    }
    Ok(ConPtyApi {
        create: std::mem::transmute::<*const c_void, FnCreatePseudoConsole>(create_ptr),
        resize: std::mem::transmute::<*const c_void, FnResizePseudoConsole>(resize_ptr),
        close: std::mem::transmute::<*const c_void, FnClosePseudoConsole>(close_ptr),
    })
}

unsafe fn load_userenv_api() -> Option<(FnCreateEnvironmentBlock, FnDestroyEnvironmentBlock)> {
    let hmod = LoadLibraryA(b"userenv.dll\0".as_ptr());
    if hmod.is_null() {
        return None;
    }
    let create_ptr = GetProcAddress(hmod, b"CreateEnvironmentBlock\0".as_ptr());
    let destroy_ptr = GetProcAddress(hmod, b"DestroyEnvironmentBlock\0".as_ptr());
    if create_ptr.is_null() || destroy_ptr.is_null() {
        return None;
    }
    Some((
        std::mem::transmute::<*const c_void, FnCreateEnvironmentBlock>(create_ptr),
        std::mem::transmute::<*const c_void, FnDestroyEnvironmentBlock>(destroy_ptr),
    ))
}

/// Returns `(is_local_system, is_elevated)`.
unsafe fn query_process_privilege() -> (bool, bool) {
    let mut token: Handle = ptr::null_mut();
    if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
        return (false, false);
    }
    let mut is_sys = false;
    let mut need = 0u32;
    let _ = GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut need);
    if need > 0 && need < 4096 {
        let mut buf = vec![0u8; need as usize];
        if GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast(),
            need,
            &mut need,
        ) != 0
        {
            let tu = &*(buf.as_ptr().cast::<TokenUser>());
            // `WinLocalSystemSid = 22` in `WELL_KNOWN_SID_TYPE`.
            if !tu.user.sid.is_null() && IsWellKnownSid(tu.user.sid, 22) != 0 {
                is_sys = true;
            }
        }
    }
    let mut elev = TokenElevation {
        token_is_elevated: 0,
    };
    let mut ret_len = 0u32;
    let is_elev = GetTokenInformation(
        token,
        TOKEN_ELEVATION_CLASS,
        (&mut elev as *mut TokenElevation).cast(),
        size_of::<TokenElevation>() as u32,
        &mut ret_len,
    ) != 0
        && elev.token_is_elevated != 0;
    let _ = CloseHandle(token);
    (is_sys, is_elev)
}

unsafe fn active_interactive_session_id() -> Option<u32> {
    let console_sid = WTSGetActiveConsoleSessionId();
    if console_sid != 0xFFFF_FFFF && console_sid != 0 {
        return Some(console_sid);
    }
    let mut p_info: *mut WtsSessionInfoW = ptr::null_mut();
    let mut count = 0u32;
    if WTSEnumerateSessionsW(ptr::null_mut(), 0, 1, &mut p_info, &mut count) != 0
        && !p_info.is_null()
    {
        let slice = std::slice::from_raw_parts(p_info, count as usize);
        let found = slice
            .iter()
            .find(|s| s.state == 0 && s.session_id != 0)
            .map(|s| s.session_id);
        WTSFreeMemory(p_info.cast());
        return found;
    }
    None
}

unsafe fn extract_env_var_from_unicode_block(env_block: *const c_void, key_upper: &str) -> Option<String> {
    if env_block.is_null() {
        return None;
    }
    let mut p = env_block.cast::<u16>();
    for _ in 0..512 {
        if *p == 0 {
            break;
        }
        let mut len = 0usize;
        while *p.add(len) != 0 && len < 4096 {
            len += 1;
        }
        let entry = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        if let Some((k, v)) = entry.split_once('=') {
            if k.eq_ignore_ascii_case(key_upper) && !v.is_empty() {
                return Some(v.to_string());
            }
        }
        p = p.add(len + 1);
    }
    None
}

pub(crate) struct DetectedWinShell {
    pub id: String,
    pub label: String,
    pub cmdline: String,
}

fn find_in_path(exe: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(exe);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub(crate) fn detect_windows_shells() -> Vec<DetectedWinShell> {
    let mut out = Vec::new();
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let prog_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());

    // 1. PowerShell 7 (`pwsh.exe`)
    let pwsh_candidates = [
        PathBuf::from(&prog_files).join(r"PowerShell\7\pwsh.exe"),
        PathBuf::from(&prog_files).join(r"PowerShell\7-preview\pwsh.exe"),
    ];
    let pwsh_path = pwsh_candidates
        .into_iter()
        .find(|p| p.is_file())
        .or_else(|| find_in_path("pwsh.exe"));
    if let Some(p) = pwsh_path {
        out.push(DetectedWinShell {
            id: "pwsh".into(),
            label: "PowerShell 7".into(),
            cmdline: format!("\"{}\" -NoLogo", p.display()),
        });
    }

    // 2. Windows PowerShell 5.1 (`powershell.exe`)
    let ps_path = PathBuf::from(&sys_root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    if ps_path.is_file() {
        out.push(DetectedWinShell {
            id: "powershell".into(),
            label: "PowerShell".into(),
            cmdline: format!("\"{}\" -NoLogo", ps_path.display()),
        });
    }

    // 3. Command Prompt (`cmd.exe`)
    let cmd_path = PathBuf::from(&sys_root).join(r"System32\cmd.exe");
    out.push(DetectedWinShell {
        id: "cmd".into(),
        label: "CMD".into(),
        cmdline: format!("\"{}\"", cmd_path.display()),
    });

    // 4. Git Bash (`bash.exe`)
    let git_bash = PathBuf::from(&prog_files).join(r"Git\bin\bash.exe");
    if git_bash.is_file() {
        out.push(DetectedWinShell {
            id: "git-bash".into(),
            label: "Git Bash".into(),
            cmdline: format!("\"{}\" --login -i", git_bash.display()),
        });
    }

    // 5. WSL (`wsl.exe`)
    let wsl_path = PathBuf::from(&sys_root).join(r"System32\wsl.exe");
    if wsl_path.is_file() {
        out.push(DetectedWinShell {
            id: "wsl".into(),
            label: "WSL".into(),
            cmdline: format!("\"{}\"", wsl_path.display()),
        });
    }

    out
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct HpconGuard {
    hpc: Hpcon,
    resize_fn: FnResizePseudoConsole,
    close_fn: FnClosePseudoConsole,
}

unsafe impl Send for HpconGuard {}

impl Drop for HpconGuard {
    fn drop(&mut self) {
        if !self.hpc.is_null() {
            unsafe {
                (self.close_fn)(self.hpc);
            }
            self.hpc = ptr::null_mut();
        }
    }
}

pub(crate) struct WinConPty {
    hpc: Mutex<HpconGuard>,
    h_process: usize,
    writer: File,
}

impl WinConPty {
    pub fn spawn(
        requested_shell: Option<&str>,
        cols: u16,
        rows: u16,
    ) -> anyhow::Result<(Self, File, String, Vec<(String, String)>, Option<String>)> {
        let shells = detect_windows_shells();
        let chosen = requested_shell
            .and_then(|req| {
                let r = req.trim();
                shells
                    .iter()
                    .find(|s| s.id.eq_ignore_ascii_case(r) || s.label.eq_ignore_ascii_case(r))
            })
            .or_else(|| shells.first())
            .ok_or_else(|| anyhow::anyhow!("未检测到可用的 Windows Shell"))?;
        let active_shell = chosen.label.clone();
        let cmdline = chosen.cmdline.clone();
        let available_shells: Vec<(String, String)> =
            shells.iter().map(|s| (s.id.clone(), s.label.clone())).collect();

        unsafe {
            let api = load_conpty_api()?;

            let mut pty_in_rd: Handle = ptr::null_mut();
            let mut pty_in_wr: Handle = ptr::null_mut();
            let mut pty_out_rd: Handle = ptr::null_mut();
            let mut pty_out_wr: Handle = ptr::null_mut();

            let sa = SecurityAttributes {
                n_length: size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: ptr::null_mut(),
                b_inherit_handle: 0,
            };
            if CreatePipe(&mut pty_in_rd, &mut pty_in_wr, &sa, 0) == 0 {
                anyhow::bail!("CreatePipe(pty_in) failed: {}", std::io::Error::last_os_error());
            }
            if CreatePipe(&mut pty_out_rd, &mut pty_out_wr, &sa, 0) == 0 {
                let _ = CloseHandle(pty_in_rd);
                let _ = CloseHandle(pty_in_wr);
                anyhow::bail!("CreatePipe(pty_out) failed: {}", std::io::Error::last_os_error());
            }

            let mut hpc: Hpcon = ptr::null_mut();
            let hr = (api.create)(
                Coord {
                    x: cols.min(i16::MAX as u16) as i16,
                    y: rows.min(i16::MAX as u16) as i16,
                },
                pty_in_rd,
                pty_out_wr,
                0,
                &mut hpc,
            );
            // ConPTY duplicates the slave pipe handles internally; close our copies now so EOF
            // propagates immediately when the console host exits.
            let _ = CloseHandle(pty_in_rd);
            let _ = CloseHandle(pty_out_wr);
            if hr < 0 || hpc.is_null() {
                let _ = CloseHandle(pty_in_wr);
                let _ = CloseHandle(pty_out_rd);
                anyhow::bail!("CreatePseudoConsole failed (HRESULT=0x{:08X})", hr as u32);
            }

            let mut attr_size = 0usize;
            let _ = InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
            let mut attr_buf = vec![0u8; attr_size.max(64)];
            if InitializeProcThreadAttributeList(
                attr_buf.as_mut_ptr().cast(),
                1,
                0,
                &mut attr_size,
            ) == 0
            {
                (api.close)(hpc);
                let _ = CloseHandle(pty_in_wr);
                let _ = CloseHandle(pty_out_rd);
                anyhow::bail!(
                    "InitializeProcThreadAttributeList failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            if UpdateProcThreadAttribute(
                attr_buf.as_mut_ptr().cast(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                hpc,
                size_of::<Hpcon>(),
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            {
                DeleteProcThreadAttributeList(attr_buf.as_mut_ptr().cast());
                (api.close)(hpc);
                let _ = CloseHandle(pty_in_wr);
                let _ = CloseHandle(pty_out_rd);
                anyhow::bail!(
                    "UpdateProcThreadAttribute(PSEUDOCONSOLE) failed: {}",
                    std::io::Error::last_os_error()
                );
            }

            let mut si: StartupInfoExW = std::mem::zeroed();
            si.startup_info.cb = size_of::<StartupInfoExW>() as u32;
            si.lp_attribute_list = attr_buf.as_mut_ptr().cast();

            let mut pi: ProcessInformation = std::mem::zeroed();
            let (is_sys, is_elev) = query_process_privilege();
            let mut elevated_tag: Option<String> = None;
            let mut spawned = false;

            // When running inside `AetherDeskSvc` (`NT AUTHORITY\SYSTEM`), launch the shell under
            // the logged-in interactive user's token + environment so `%USERPROFILE%`, `PATH`,
            // git/node/python/SSH keys all match the user's real local terminal!
            if is_sys {
                if let Some(sid) = active_interactive_session_id() {
                    let mut user_token: Handle = ptr::null_mut();
                    if WTSQueryUserToken(sid, &mut user_token) != 0 && !user_token.is_null() {
                        let userenv = load_userenv_api();
                        let mut env_block: *mut c_void = ptr::null_mut();
                        let env_ok = userenv
                            .as_ref()
                            .is_some_and(|(create_env, _)| {
                                create_env(&mut env_block, user_token, 0) != 0
                                    && !env_block.is_null()
                            });
                        let cwd_w = if env_ok {
                            extract_env_var_from_unicode_block(env_block, "USERPROFILE")
                                .filter(|p| Path::new(p).is_dir())
                                .map(|p| to_wide_nul(&p))
                        } else {
                            None
                        };
                        let mut cmd_w = to_wide_nul(&cmdline);
                        let flags = EXTENDED_STARTUPINFO_PRESENT
                            | if env_ok {
                                CREATE_UNICODE_ENVIRONMENT
                            } else {
                                0
                            };
                        let ok = CreateProcessAsUserW(
                            user_token,
                            ptr::null(),
                            cmd_w.as_mut_ptr(),
                            ptr::null(),
                            ptr::null(),
                            0,
                            flags,
                            if env_ok { env_block.cast_const() } else { ptr::null() },
                            cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                            &si,
                            &mut pi,
                        ) != 0;
                        if env_ok {
                            if let Some((_, destroy_env)) = userenv {
                                let _ = destroy_env(env_block);
                            }
                        }
                        let _ = CloseHandle(user_token);
                        if ok {
                            spawned = true;
                            tracing::info!(
                                "ConPTY spawned '{active_shell}' under interactive user session {sid}"
                            );
                        } else {
                            tracing::warn!(
                                "ConPTY CreateProcessAsUserW failed ({}); falling back to SYSTEM",
                                std::io::Error::last_os_error()
                            );
                        }
                    }
                }
            }

            if !spawned {
                let cwd_w = std::env::var("USERPROFILE")
                    .ok()
                    .filter(|p| Path::new(p).is_dir())
                    .map(|p| to_wide_nul(&p));
                let mut cmd_w = to_wide_nul(&cmdline);
                let ok = CreateProcessW(
                    ptr::null(),
                    cmd_w.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT,
                    ptr::null(),
                    cwd_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                    &si,
                    &mut pi,
                ) != 0;
                if !ok {
                    let err = std::io::Error::last_os_error();
                    DeleteProcThreadAttributeList(attr_buf.as_mut_ptr().cast());
                    (api.close)(hpc);
                    let _ = CloseHandle(pty_in_wr);
                    let _ = CloseHandle(pty_out_rd);
                    anyhow::bail!("ConPTY CreateProcessW('{cmdline}') failed: {err}");
                }
                if is_sys {
                    elevated_tag = Some("SYSTEM".into());
                } else if is_elev {
                    elevated_tag = Some("Admin".into());
                }
            }

            DeleteProcThreadAttributeList(attr_buf.as_mut_ptr().cast());
            if !pi.h_thread.is_null() && pi.h_thread != INVALID_HANDLE_VALUE {
                let _ = CloseHandle(pi.h_thread);
            }

            let writer = File::from_raw_handle(pty_in_wr);
            let reader = File::from_raw_handle(pty_out_rd);
            let pty = Self {
                hpc: Mutex::new(HpconGuard {
                    hpc,
                    resize_fn: api.resize,
                    close_fn: api.close,
                }),
                h_process: pi.h_process as usize,
                writer,
            };
            Ok((pty, reader, active_shell, available_shells, elevated_tag))
        }
    }

    pub fn write_all(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.writer.write_all(bytes)?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> anyhow::Result<()> {
        let guard = self.hpc.lock().map_err(|_| anyhow::anyhow!("ConPTY lock poisoned"))?;
        if guard.hpc.is_null() {
            return Ok(());
        }
        let hr = unsafe {
            (guard.resize_fn)(
                guard.hpc,
                Coord {
                    x: cols.min(i16::MAX as u16) as i16,
                    y: rows.min(i16::MAX as u16) as i16,
                },
            )
        };
        if hr < 0 {
            anyhow::bail!("ResizePseudoConsole failed (HRESULT=0x{:08X})", hr as u32);
        }
        Ok(())
    }

    pub fn wait_exit_code(&self) -> i32 {
        let hp = self.h_process as Handle;
        if hp.is_null() || hp == INVALID_HANDLE_VALUE {
            return 0;
        }
        unsafe {
            let _ = WaitForSingleObject(hp, 1500);
            let mut code = 0u32;
            if GetExitCodeProcess(hp, &mut code) != 0 && code != STILL_ACTIVE {
                code as i32
            } else {
                0
            }
        }
    }
}

impl Drop for WinConPty {
    fn drop(&mut self) {
        // Close pseudo-console FIRST so the shell receives console-close / EOF cleanly.
        if let Ok(mut g) = self.hpc.lock() {
            if !g.hpc.is_null() {
                unsafe {
                    (g.close_fn)(g.hpc);
                }
                g.hpc = ptr::null_mut();
            }
        }
        let hp = self.h_process as Handle;
        if !hp.is_null() && hp != INVALID_HANDLE_VALUE {
            unsafe {
                let mut code = 0u32;
                if GetExitCodeProcess(hp, &mut code) != 0 && code == STILL_ACTIVE {
                    let _ = WaitForSingleObject(hp, 150);
                    if GetExitCodeProcess(hp, &mut code) != 0 && code == STILL_ACTIVE {
                        let _ = TerminateProcess(hp, 0);
                    }
                }
                let _ = CloseHandle(hp);
            }
            self.h_process = 0;
        }
    }
}
