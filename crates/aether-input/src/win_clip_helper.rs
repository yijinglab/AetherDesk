//! Interactive user-session clipboard helper process for Windows `NT AUTHORITY\SYSTEM`
//! (`AetherDeskSvc --headless-host`), modeled directly on RustDesk's `_cm` user-session architecture.
//!
//! Why this is required on Windows 10/11:
//! When `--headless-host` runs as `NT AUTHORITY\SYSTEM` (`0x4000` + `uiAccess=1`), direct
//! `OpenClipboard` / `GetClipboardData` / `SetClipboardData` across SID and integrity boundaries
//! breaks OLE Delayed Rendering (`WM_RENDERFORMAT`) and AppContainer/WinUI3 clipboard interop
//! (Windows 11 Notepad, Explorer, Chrome, Edge, WeChat, Excel, Typora).
//! Spawning `--clipboard-helper` under the logged-in user's own `WTSQueryUserToken` primary token
//! on `WinSta0\Default` gives native, same-SID, same-IL access to every desktop application while
//! keeping zero UI footprint and exiting immediately on parent EOF.

use crate::{
    clip_ipc::{read_cmd, read_event, write_cmd, write_event, HelperCmd, HelperEvent},
    clipboard::{ClipboardBridge, ClipboardItem},
    win_clipboard::active_interactive_session_id,
};
use std::{
    ffi::c_void,
    fs::File,
    io::{BufReader, BufWriter, Write},
    mem::size_of,
    os::windows::io::FromRawHandle,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};
use windows::{
    core::{w, PCWSTR, PWSTR},
    Win32::{
        Foundation::{CloseHandle, BOOL, HANDLE},
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::Threading::{
            CreateProcessAsUserW, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
            PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
        },
    },
};

const HANDLE_FLAG_INHERIT_RAW: u32 = 0x0000_0001;
const GENERIC_WRITE_RAW: u32 = 0x4000_0000;

#[link(name = "kernel32")]
extern "system" {
    fn CreatePipe(
        h_read_pipe: *mut *mut c_void,
        h_write_pipe: *mut *mut c_void,
        lp_pipe_attributes: *const SECURITY_ATTRIBUTES,
        n_size: u32,
    ) -> i32;
    fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
}

#[link(name = "wtsapi32")]
extern "system" {
    fn WTSQueryUserToken(session_id: u32, ph_token: *mut *mut c_void) -> i32;
}

/// Entrypoint invoked by `aether-desktop.exe --clipboard-helper` inside the active user's desktop
/// session (`WinSta0\Default`). Communicates strictly via binary-framed `stdin` / `stdout`.
pub fn run_windows_clipboard_helper_stdio() -> anyhow::Result<()> {
    let mut stdin_reader = BufReader::new(std::io::stdin().lock());
    let stdout_writer = Arc::new(Mutex::new(BufWriter::new(std::io::stdout())));

    let send_evt = |writer: &Arc<Mutex<BufWriter<std::io::Stdout>>>, evt: &HelperEvent| -> bool {
        if let Ok(mut g) = writer.lock() {
            write_event(&mut *g, evt).is_ok()
        } else {
            false
        }
    };

    let Some(HelperCmd::Configure {
        allow_files,
        staging_root,
    }) = read_cmd(&mut stdin_reader)?
    else {
        return Ok(());
    };

    let out_cb = stdout_writer.clone();
    let bridge = match ClipboardBridge::spawn_direct_windows(
        PathBuf::from(staging_root),
        allow_files,
        false,
        None,
        move |item| {
            let evt = match item {
                ClipboardItem::Text(t) => HelperEvent::LocalText(t),
                ClipboardItem::ImagePng {
                    width,
                    height,
                    png_bytes,
                } => HelperEvent::LocalImagePng {
                    width,
                    height,
                    png_bytes,
                },
                ClipboardItem::Files(paths) => HelperEvent::LocalFiles(
                    paths
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect(),
                ),
                ClipboardItem::OversizedNotice(msg) => HelperEvent::OversizedNotice(msg),
            };
            send_evt(&out_cb, &evt)
        },
    ) {
        Ok(b) => b,
        Err(err) => {
            let _ = send_evt(
                &stdout_writer,
                &HelperEvent::Log {
                    is_warn: true,
                    message: format!("clipboard-helper direct engine init failed: {err:#}"),
                },
            );
            return Err(err);
        }
    };

    if !send_evt(
        &stdout_writer,
        &HelperEvent::Ready {
            pid: std::process::id(),
        },
    ) {
        return Ok(());
    }

    loop {
        match read_cmd(&mut stdin_reader) {
            Ok(Some(HelperCmd::ApplyText { sync_ack, text })) => {
                if sync_ack {
                    bridge.apply_remote_text_sync(text);
                    if !send_evt(
                        &stdout_writer,
                        &HelperEvent::ApplyAck {
                            ok: true,
                            error: String::new(),
                        },
                    ) {
                        break;
                    }
                } else {
                    bridge.apply_remote(text);
                }
            }
            Ok(Some(HelperCmd::ApplyImagePng {
                sync_ack,
                png_bytes,
            })) => {
                bridge.apply_remote_image_png(png_bytes);
                if sync_ack
                    && !send_evt(
                        &stdout_writer,
                        &HelperEvent::ApplyAck {
                            ok: true,
                            error: String::new(),
                        },
                    )
                {
                    break;
                }
            }
            Ok(Some(HelperCmd::ApplyFiles { sync_ack, paths })) => {
                let pb: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
                bridge.apply_remote_files(pb);
                if sync_ack
                    && !send_evt(
                        &stdout_writer,
                        &HelperEvent::ApplyAck {
                            ok: true,
                            error: String::new(),
                        },
                    )
                {
                    break;
                }
            }
            Ok(Some(HelperCmd::RecheckNow)) => {
                bridge.recheck_now();
            }
            Ok(Some(HelperCmd::Configure { .. })) => {}
            Ok(Some(HelperCmd::Shutdown)) | Ok(None) | Err(_) => break,
        }
    }
    Ok(())
}

/// Parent-side handle held by `NT AUTHORITY\SYSTEM` `--headless-host` to communicate with its
/// interactive user-session `--clipboard-helper` child process.
pub(crate) struct UserSessionClipboardClient {
    session_id: u32,
    child_pid: u32,
    h_process: HANDLE,
    stdin_wr: Option<BufWriter<File>>,
    ack_rx: mpsc::Receiver<Result<(), String>>,
    alive: Arc<AtomicBool>,
}

impl UserSessionClipboardClient {
    pub fn spawn(
        staging_root: &Path,
        allow_files: bool,
        mut on_local_item: impl FnMut(ClipboardItem) -> bool + Send + 'static,
    ) -> anyhow::Result<Self> {
        let session_id = unsafe { active_interactive_session_id() }
            .ok_or_else(|| anyhow::anyhow!("no active interactive Windows user session"))?;
        let exe = std::env::current_exe()?;

        let mut user_token_raw: *mut c_void = std::ptr::null_mut();
        if unsafe { WTSQueryUserToken(session_id, &mut user_token_raw) } == 0
            || user_token_raw.is_null()
        {
            anyhow::bail!(
                "WTSQueryUserToken(session={session_id}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let user_token = HANDLE(user_token_raw);

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: BOOL(1),
        };

        let mut child_in_rd: *mut c_void = std::ptr::null_mut();
        let mut parent_in_wr: *mut c_void = std::ptr::null_mut();
        let mut parent_out_rd: *mut c_void = std::ptr::null_mut();
        let mut child_out_wr: *mut c_void = std::ptr::null_mut();

        unsafe {
            if CreatePipe(&mut child_in_rd, &mut parent_in_wr, &sa, 0) == 0 {
                let _ = CloseHandle(user_token);
                anyhow::bail!("CreatePipe(stdin) failed: {}", std::io::Error::last_os_error());
            }
            if CreatePipe(&mut parent_out_rd, &mut child_out_wr, &sa, 0) == 0 {
                let _ = CloseHandle(HANDLE(child_in_rd));
                let _ = CloseHandle(HANDLE(parent_in_wr));
                let _ = CloseHandle(user_token);
                anyhow::bail!("CreatePipe(stdout) failed: {}", std::io::Error::last_os_error());
            }
            let _ = SetHandleInformation(parent_in_wr, HANDLE_FLAG_INHERIT_RAW, 0);
            let _ = SetHandleInformation(parent_out_rd, HANDLE_FLAG_INHERIT_RAW, 0);

            let nul_err = CreateFileW(
                w!("NUL"),
                GENERIC_WRITE_RAW,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                Some(&sa as *const SECURITY_ATTRIBUTES),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .unwrap_or_default();

            let mut cmd_w: Vec<u16> = format!("\"{}\" --clipboard-helper", exe.display())
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut desk_w: Vec<u16> = "winsta0\\default"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            let mut si = STARTUPINFOW::default();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = PWSTR(desk_w.as_mut_ptr());
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = HANDLE(child_in_rd);
            si.hStdOutput = HANDLE(child_out_wr);
            si.hStdError = nul_err;

            let mut pi = PROCESS_INFORMATION::default();
            let spawn_res = CreateProcessAsUserW(
                user_token,
                PCWSTR::null(),
                PWSTR(cmd_w.as_mut_ptr()),
                None,
                None,
                true,
                CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            );

            // Always close child pipe ends and user token in parent immediately.
            let _ = CloseHandle(HANDLE(child_in_rd));
            let _ = CloseHandle(HANDLE(child_out_wr));
            if !nul_err.0.is_null() {
                let _ = CloseHandle(nul_err);
            }
            let _ = CloseHandle(user_token);

            if let Err(err) = spawn_res {
                let _ = CloseHandle(HANDLE(parent_in_wr));
                let _ = CloseHandle(HANDLE(parent_out_rd));
                anyhow::bail!("CreateProcessAsUserW(--clipboard-helper) failed: {err}");
            }
            let _ = CloseHandle(pi.hThread);

            let mut stdin_wr = BufWriter::new(File::from_raw_handle(parent_in_wr));
            let stdout_rd = File::from_raw_handle(parent_out_rd);

            let cfg = HelperCmd::Configure {
                allow_files,
                staging_root: staging_root.to_string_lossy().into_owned(),
            };
            if let Err(err) = write_cmd(&mut stdin_wr, &cfg) {
                let _ = TerminateProcess(pi.hProcess, 1);
                let _ = CloseHandle(pi.hProcess);
                anyhow::bail!("failed writing Configure to clipboard-helper: {err}");
            }

            let alive = Arc::new(AtomicBool::new(true));
            let alive_rd = alive.clone();
            let (ready_tx, ready_rx) = mpsc::sync_channel::<u32>(1);
            let (ack_tx, ack_rx) = mpsc::channel::<Result<(), String>>();

            thread::Builder::new()
                .name("aether-clip-helper-rx".into())
                .spawn(move || {
                    let mut reader = BufReader::new(stdout_rd);
                    let mut ready_slot = Some(ready_tx);
                    loop {
                        match read_event(&mut reader) {
                            Ok(Some(HelperEvent::Ready { pid })) => {
                                if let Some(tx) = ready_slot.take() {
                                    let _ = tx.send(pid);
                                }
                            }
                            Ok(Some(HelperEvent::ApplyAck { ok, error })) => {
                                let res = if ok { Ok(()) } else { Err(error) };
                                let _ = ack_tx.send(res);
                            }
                            Ok(Some(HelperEvent::LocalText(text))) => {
                                if !on_local_item(ClipboardItem::Text(text)) {
                                    break;
                                }
                            }
                            Ok(Some(HelperEvent::LocalImagePng {
                                width,
                                height,
                                png_bytes,
                            })) => {
                                if !on_local_item(ClipboardItem::ImagePng {
                                    width,
                                    height,
                                    png_bytes,
                                }) {
                                    break;
                                }
                            }
                            Ok(Some(HelperEvent::LocalFiles(paths))) => {
                                let pb: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
                                if !on_local_item(ClipboardItem::Files(pb)) {
                                    break;
                                }
                            }
                            Ok(Some(HelperEvent::OversizedNotice(msg))) => {
                                if !on_local_item(ClipboardItem::OversizedNotice(msg)) {
                                    break;
                                }
                            }
                            Ok(Some(HelperEvent::Log { is_warn, message })) => {
                                if is_warn {
                                    tracing::warn!("[clipboard-helper] {message}");
                                } else {
                                    tracing::info!("[clipboard-helper] {message}");
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    alive_rd.store(false, Ordering::Release);
                })?;

            match ready_rx.recv_timeout(Duration::from_millis(2500)) {
                Ok(child_pid) => {
                    tracing::info!(
                        "Host user-session clipboard helper ready (session={session_id}, pid={child_pid})"
                    );
                    Ok(Self {
                        session_id,
                        child_pid,
                        h_process: pi.hProcess,
                        stdin_wr: Some(stdin_wr),
                        ack_rx,
                        alive,
                    })
                }
                Err(_) => {
                    drop(stdin_wr);
                    let _ = TerminateProcess(pi.hProcess, 1);
                    let _ = CloseHandle(pi.hProcess);
                    anyhow::bail!("clipboard-helper timed out waiting for Ready (session={session_id})");
                }
            }
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn send_cmd(&mut self, cmd: &HelperCmd, wait_ack: bool) -> anyhow::Result<()> {
        let Some(ref mut w) = self.stdin_wr else {
            anyhow::bail!("clipboard-helper stdin closed");
        };
        write_cmd(w, cmd)?;
        if wait_ack {
            match self.ack_rx.recv_timeout(Duration::from_millis(1500)) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => anyhow::bail!("clipboard-helper apply error: {e}"),
                Err(_) => anyhow::bail!("clipboard-helper apply ack timed out"),
            }
        } else {
            Ok(())
        }
    }
}

impl Drop for UserSessionClipboardClient {
    fn drop(&mut self) {
        tracing::info!(
            "Shutting down user-session clipboard helper (session={}, pid={})",
            self.session_id,
            self.child_pid
        );
        if let Some(mut w) = self.stdin_wr.take() {
            let _ = write_cmd(&mut w, &HelperCmd::Shutdown);
            let _ = w.flush();
            drop(w);
        }
        unsafe {
            let wait = WaitForSingleObject(self.h_process, 250);
            if wait.0 != 0 {
                let _ = TerminateProcess(self.h_process, 0);
            }
            let _ = CloseHandle(self.h_process);
        }
    }
}
