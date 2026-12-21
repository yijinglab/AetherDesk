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
    clipboard::{ClipboardBridge, ClipboardItem, LazyClipboardProvider, LazyFileRangeReader},
    win_clipboard::active_interactive_session_id,
};
use std::{
    collections::HashMap,
    ffi::c_void,
    fs::File,
    io::{BufReader, BufWriter, Write},
    mem::size_of,
    os::windows::io::FromRawHandle,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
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

enum PendingIpcReply {
    Image(mpsc::SyncSender<anyhow::Result<(u32, u32, Vec<u8>)>>),
    FileRange(mpsc::SyncSender<anyhow::Result<Vec<u8>>>),
    Files(mpsc::SyncSender<anyhow::Result<Vec<PathBuf>>>),
}

struct IpcLazyProvider {
    stdout_writer: Arc<Mutex<BufWriter<std::io::Stdout>>>,
    next_req_id: Arc<AtomicU64>,
    next_stream_id: Arc<AtomicU64>,
    pending: Arc<Mutex<HashMap<u64, PendingIpcReply>>>,
}

impl IpcLazyProvider {
    fn new(stdout_writer: Arc<Mutex<BufWriter<std::io::Stdout>>>) -> Arc<Self> {
        Arc::new(Self {
            stdout_writer,
            next_req_id: Arc::new(AtomicU64::new(1)),
            next_stream_id: Arc::new(AtomicU64::new(1)),
            pending: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    fn send_evt(&self, evt: &HelperEvent) -> anyhow::Result<()> {
        let mut g = self
            .stdout_writer
            .lock()
            .map_err(|_| anyhow::anyhow!("clipboard-helper stdout poisoned"))?;
        write_event(&mut *g, evt)?;
        Ok(())
    }
}

struct IpcLazyFileRangeReader {
    provider: Arc<IpcLazyProvider>,
    stream_id: u64,
    offer_id: u64,
    entry_index: u32,
    file_size: u64,
}

impl LazyFileRangeReader for IpcLazyFileRangeReader {
    fn read_range(&mut self, offset: u64, len: u32) -> anyhow::Result<Vec<u8>> {
        let req_id = self.provider.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(1);
        self.provider
            .pending
            .lock()
            .map_err(|_| anyhow::anyhow!("pending map poisoned"))?
            .insert(req_id, PendingIpcReply::FileRange(tx));
        if let Err(err) = self.provider.send_evt(&HelperEvent::PullFileRangeReq {
            req_id,
            stream_id: self.stream_id,
            offer_id: self.offer_id,
            entry_index: self.entry_index,
            file_size: self.file_size,
            offset,
            len,
        }) {
            if let Ok(mut g) = self.provider.pending.lock() {
                g.remove(&req_id);
            }
            return Err(err);
        }
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(res) => res,
            Err(_) => {
                if let Ok(mut g) = self.provider.pending.lock() {
                    g.remove(&req_id);
                }
                anyhow::bail!("clipboard-helper timed out waiting for file range chunk")
            }
        }
    }
}

impl Drop for IpcLazyFileRangeReader {
    fn drop(&mut self) {
        let _ = self.provider.send_evt(&HelperEvent::CloseFileRange {
            stream_id: self.stream_id,
        });
    }
}

impl LazyClipboardProvider for IpcLazyProvider {
    fn pull_image(&self, offer_id: u64) -> anyhow::Result<(u32, u32, Vec<u8>)> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(1);
        self.pending
            .lock()
            .map_err(|_| anyhow::anyhow!("pending map poisoned"))?
            .insert(req_id, PendingIpcReply::Image(tx));
        if let Err(err) = self.send_evt(&HelperEvent::PullImageReq { req_id, offer_id }) {
            if let Ok(mut g) = self.pending.lock() {
                g.remove(&req_id);
            }
            return Err(err);
        }
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(res) => res,
            Err(_) => {
                if let Ok(mut g) = self.pending.lock() {
                    g.remove(&req_id);
                }
                anyhow::bail!("clipboard-helper timed out waiting for lazy image")
            }
        }
    }

    fn open_file_range_reader(
        &self,
        offer_id: u64,
        entry_index: u32,
        file_size: u64,
    ) -> anyhow::Result<Box<dyn LazyFileRangeReader>> {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(IpcLazyFileRangeReader {
            provider: Arc::new(Self {
                stdout_writer: Arc::clone(&self.stdout_writer),
                next_req_id: Arc::clone(&self.next_req_id),
                next_stream_id: Arc::clone(&self.next_stream_id),
                pending: Arc::clone(&self.pending),
            }),
            stream_id,
            offer_id,
            entry_index,
            file_size,
        }))
    }

    fn pull_files_to_cache(&self, offer_id: u64) -> anyhow::Result<Vec<PathBuf>> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(1);
        self.pending
            .lock()
            .map_err(|_| anyhow::anyhow!("pending map poisoned"))?
            .insert(req_id, PendingIpcReply::Files(tx));
        if let Err(err) = self.send_evt(&HelperEvent::PullFilesReq { req_id, offer_id }) {
            if let Ok(mut g) = self.pending.lock() {
                g.remove(&req_id);
            }
            return Err(err);
        }
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(res) => res,
            Err(_) => {
                if let Ok(mut g) = self.pending.lock() {
                    g.remove(&req_id);
                }
                anyhow::bail!("clipboard-helper timed out waiting for lazy files")
            }
        }
    }
}

/// Entrypoint invoked by `aether-desktop.exe --clipboard-helper` inside the active user's desktop
/// session (`WinSta0\Default`). Communicates strictly via binary-framed `stdin` / `stdout`.
pub fn run_windows_clipboard_helper_stdio() -> anyhow::Result<()> {
    let mut stdin_reader = BufReader::new(std::io::stdin().lock());
    let stdout_writer = Arc::new(Mutex::new(BufWriter::new(std::io::stdout())));
    let ipc_lazy_provider = IpcLazyProvider::new(Arc::clone(&stdout_writer));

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
            Ok(Some(HelperCmd::RegisterLazyImage { offer_id })) => {
                bridge.register_remote_lazy_image(
                    offer_id,
                    Arc::clone(&ipc_lazy_provider) as Arc<dyn LazyClipboardProvider>,
                );
            }
            Ok(Some(HelperCmd::RegisterLazyFiles { offer_id, entries })) => {
                bridge.register_remote_lazy_files(
                    offer_id,
                    entries,
                    Arc::clone(&ipc_lazy_provider) as Arc<dyn LazyClipboardProvider>,
                );
            }
            Ok(Some(HelperCmd::ClearLazyClipboard)) => {
                bridge.clear_remote_lazy_clipboard();
            }
            Ok(Some(HelperCmd::PullImageReply {
                req_id,
                ok,
                width,
                height,
                png_bytes,
                error,
            })) => {
                if let Ok(mut g) = ipc_lazy_provider.pending.lock() {
                    if let Some(PendingIpcReply::Image(tx)) = g.remove(&req_id) {
                        let _ = tx.send(if ok {
                            Ok((width, height, png_bytes))
                        } else {
                            Err(anyhow::anyhow!(error))
                        });
                    }
                }
            }
            Ok(Some(HelperCmd::PullFileRangeReply {
                req_id,
                ok,
                data,
                error,
            })) => {
                if let Ok(mut g) = ipc_lazy_provider.pending.lock() {
                    if let Some(PendingIpcReply::FileRange(tx)) = g.remove(&req_id) {
                        let _ = tx.send(if ok {
                            Ok(data)
                        } else {
                            Err(anyhow::anyhow!(error))
                        });
                    }
                }
            }
            Ok(Some(HelperCmd::PullFilesReply {
                req_id,
                ok,
                paths,
                error,
            })) => {
                if let Ok(mut g) = ipc_lazy_provider.pending.lock() {
                    if let Some(PendingIpcReply::Files(tx)) = g.remove(&req_id) {
                        let _ = tx.send(if ok {
                            Ok(paths.into_iter().map(PathBuf::from).collect())
                        } else {
                            Err(anyhow::anyhow!(error))
                        });
                    }
                }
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
    stdin_wr: Arc<Mutex<Option<BufWriter<File>>>>,
    lazy_provider: Arc<Mutex<Option<Arc<dyn LazyClipboardProvider>>>>,
    ack_rx: mpsc::Receiver<Result<(), String>>,
    alive: Arc<AtomicBool>,
}

impl UserSessionClipboardClient {
    pub fn spawn(
        staging_root: &Path,
        allow_files: bool,
        lazy_provider: Arc<Mutex<Option<Arc<dyn LazyClipboardProvider>>>>,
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

            let stdin_wr_shared = Arc::new(Mutex::new(Some(stdin_wr)));
            let stdin_for_rx = Arc::clone(&stdin_wr_shared);
            let prov_for_rx = Arc::clone(&lazy_provider);
            let alive = Arc::new(AtomicBool::new(true));
            let alive_rd = alive.clone();
            let (ready_tx, ready_rx) = mpsc::sync_channel::<u32>(1);
            let (ack_tx, ack_rx) = mpsc::channel::<Result<(), String>>();
            let active_streams: Arc<Mutex<HashMap<u64, Arc<Mutex<Box<dyn LazyFileRangeReader>>>>>> =
                Arc::new(Mutex::new(HashMap::new()));

            thread::Builder::new()
                .name("aether-clip-helper-rx".into())
                .spawn(move || {
                    let mut reader = BufReader::new(stdout_rd);
                    let mut ready_slot = Some(ready_tx);
                    let send_reply = |wr: &Arc<Mutex<Option<BufWriter<File>>>>, cmd: &HelperCmd| {
                        if let Ok(mut g) = wr.lock() {
                            if let Some(ref mut w) = *g {
                                let _ = write_cmd(w, cmd);
                            }
                        }
                    };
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
                            Ok(Some(HelperEvent::PullImageReq { req_id, offer_id })) => {
                                let prov_opt = prov_for_rx.lock().ok().and_then(|g| g.clone());
                                let wr = Arc::clone(&stdin_for_rx);
                                thread::spawn(move || {
                                    let reply = match prov_opt {
                                        Some(p) => match p.pull_image(offer_id) {
                                            Ok((width, height, png_bytes)) => {
                                                HelperCmd::PullImageReply {
                                                    req_id,
                                                    ok: true,
                                                    width,
                                                    height,
                                                    png_bytes,
                                                    error: String::new(),
                                                }
                                            }
                                            Err(err) => HelperCmd::PullImageReply {
                                                req_id,
                                                ok: false,
                                                width: 0,
                                                height: 0,
                                                png_bytes: Vec::new(),
                                                error: err.to_string(),
                                            },
                                        },
                                        None => HelperCmd::PullImageReply {
                                            req_id,
                                            ok: false,
                                            width: 0,
                                            height: 0,
                                            png_bytes: Vec::new(),
                                            error: "lazy provider unavailable".into(),
                                        },
                                    };
                                    if let Ok(mut g) = wr.lock() {
                                        if let Some(ref mut w) = *g {
                                            let _ = write_cmd(w, &reply);
                                        }
                                    }
                                });
                            }
                            Ok(Some(HelperEvent::PullFileRangeReq {
                                req_id,
                                stream_id,
                                offer_id,
                                entry_index,
                                file_size,
                                offset,
                                len,
                            })) => {
                                let prov_opt = prov_for_rx.lock().ok().and_then(|g| g.clone());
                                let wr = Arc::clone(&stdin_for_rx);
                                let streams = Arc::clone(&active_streams);
                                thread::spawn(move || {
                                    let reader_arc = {
                                        let existing = streams
                                            .lock()
                                            .ok()
                                            .and_then(|g| g.get(&stream_id).cloned());
                                        match existing {
                                            Some(r) => Ok(r),
                                            None => match prov_opt {
                                                Some(p) => p
                                                    .open_file_range_reader(
                                                        offer_id,
                                                        entry_index,
                                                        file_size,
                                                    )
                                                    .map(|r| {
                                                        let arc = Arc::new(Mutex::new(r));
                                                        if let Ok(mut g) = streams.lock() {
                                                            g.insert(stream_id, Arc::clone(&arc));
                                                        }
                                                        arc
                                                    }),
                                                None => Err(anyhow::anyhow!(
                                                    "lazy provider unavailable"
                                                )),
                                            },
                                        }
                                    };
                                    let reply = match reader_arc.and_then(|r| {
                                        r.lock()
                                            .map_err(|_| anyhow::anyhow!("reader lock poisoned"))?
                                            .read_range(offset, len)
                                    }) {
                                        Ok(data) => HelperCmd::PullFileRangeReply {
                                            req_id,
                                            ok: true,
                                            data,
                                            error: String::new(),
                                        },
                                        Err(err) => {
                                            if let Ok(mut g) = streams.lock() {
                                                g.remove(&stream_id);
                                            }
                                            HelperCmd::PullFileRangeReply {
                                                req_id,
                                                ok: false,
                                                data: Vec::new(),
                                                error: err.to_string(),
                                            }
                                        }
                                    };
                                    if let Ok(mut g) = wr.lock() {
                                        if let Some(ref mut w) = *g {
                                            let _ = write_cmd(w, &reply);
                                        }
                                    }
                                });
                            }
                            Ok(Some(HelperEvent::CloseFileRange { stream_id })) => {
                                if let Ok(mut g) = active_streams.lock() {
                                    g.remove(&stream_id);
                                }
                            }
                            Ok(Some(HelperEvent::PullFilesReq { req_id, offer_id })) => {
                                let prov_opt = prov_for_rx.lock().ok().and_then(|g| g.clone());
                                let wr = Arc::clone(&stdin_for_rx);
                                thread::spawn(move || {
                                    let reply = match prov_opt {
                                        Some(p) => match p.pull_files_to_cache(offer_id) {
                                            Ok(paths) => HelperCmd::PullFilesReply {
                                                req_id,
                                                ok: true,
                                                paths: paths
                                                    .into_iter()
                                                    .map(|p| p.to_string_lossy().into_owned())
                                                    .collect(),
                                                error: String::new(),
                                            },
                                            Err(err) => HelperCmd::PullFilesReply {
                                                req_id,
                                                ok: false,
                                                paths: Vec::new(),
                                                error: err.to_string(),
                                            },
                                        },
                                        None => HelperCmd::PullFilesReply {
                                            req_id,
                                            ok: false,
                                            paths: Vec::new(),
                                            error: "lazy provider unavailable".into(),
                                        },
                                    };
                                    if let Ok(mut g) = wr.lock() {
                                        if let Some(ref mut w) = *g {
                                            let _ = write_cmd(w, &reply);
                                        }
                                    }
                                });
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
                    let _ = send_reply;
                    if let Ok(mut g) = active_streams.lock() {
                        g.clear();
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
                        stdin_wr: stdin_wr_shared,
                        lazy_provider,
                        ack_rx,
                        alive,
                    })
                }
                Err(_) => {
                    if let Ok(mut g) = stdin_wr_shared.lock() {
                        *g = None;
                    }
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

    pub fn set_lazy_provider(&self, provider: Option<Arc<dyn LazyClipboardProvider>>) {
        if let Ok(mut g) = self.lazy_provider.lock() {
            *g = provider;
        }
    }

    pub fn send_cmd(&mut self, cmd: &HelperCmd, wait_ack: bool) -> anyhow::Result<()> {
        {
            let mut guard = self
                .stdin_wr
                .lock()
                .map_err(|_| anyhow::anyhow!("clipboard-helper stdin lock poisoned"))?;
            let Some(ref mut w) = *guard else {
                anyhow::bail!("clipboard-helper stdin closed");
            };
            write_cmd(w, cmd)?;
        }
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
        if let Ok(mut g) = self.stdin_wr.lock() {
            if let Some(mut w) = g.take() {
                let _ = write_cmd(&mut w, &HelperCmd::Shutdown);
                let _ = w.flush();
            }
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
