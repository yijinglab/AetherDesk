use aether_codec::{CodecPreference, StreamResolution};
use aether_crypto::DeviceIdentity;
use aether_proto::{
    AUTH_REJECT_INVALID_DUAL_PASSCODE, AUTH_REJECT_INVALID_PASSCODE,
    AUTH_REJECT_MANUAL_DECLINED, AUTH_REJECT_MANUAL_TIMEOUT,
};
use aether_render::DisplayScaleMode;
use aether_viewer::{
    format_peer_display_label, normalize_target_key, run_multi_viewer_host, run_viewer_session,
    MultiViewerCommand, MultiViewerLifecycleEvent, ViewerSessionConfig,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::{ChildStdin, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};

const VIEWER_EVT_PREFIX: &str = "@@AETHER_VIEWER_EVT@@";

fn default_fps() -> u8 {
    0
}

fn default_bitrate_mbps() -> u32 {
    0
}

fn default_audio_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewerLaunchSpec {
    pub target: String,
    /// Optional user-configured device remark/alias displayed alongside the code (`HOME(000-111-111)`).
    #[serde(default)]
    pub peer_alias: String,
    pub passcode: String,
    pub signal_url: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    pub yuv444: bool,
    /// Stream resolution policy: `native` (follow host), `auto` (match window), `2160p`, `1440p`, `1080p` or `720p`.
    #[serde(default)]
    pub resolution: String,
    /// Display scaling mode: `fit`, `100%`, `150%` or `stretch`.
    #[serde(default)]
    pub scale: String,
    /// Target frame rate: `0` = Auto (30..=120), or manual `30` / `60` / `90` / `120`.
    #[serde(default = "default_fps")]
    pub fps: u8,
    /// Target video bitrate in Mbps (`0` = Auto 8..=1000, or manual `8` / `10-1000`).
    #[serde(default = "default_bitrate_mbps")]
    pub bitrate_mbps: u32,
    /// Video codec preference: `auto` (H.265 when supported), `h264` or `h265`.
    #[serde(default)]
    pub codec: String,
    /// Whether desktop loopback audio streaming is requested.
    #[serde(default = "default_audio_enabled")]
    pub audio_enabled: bool,
    /// Weak-network degradation mode: `false` = OfficeSharp (default, lock native resolution, lower bitrate + FPS),
    /// `true` = FluidMotion (lock native resolution and FPS, lower bitrate only).
    #[serde(default)]
    pub fluid_motion: bool,
}

/// Structured lifecycle & localized error events reported by the shared `--internal-viewer`
/// child process back to the main Launcher GUI.
#[derive(Debug, Clone)]
pub enum ViewerProcessEvent {
    Connecting {
        target_label: String,
    },
    Connected {
        target_label: String,
    },
    SessionEnded {
        target_label: String,
    },
    WrongPasscode {
        target_label: String,
        was_empty: bool,
    },
    ManualApprovalRejected {
        target_label: String,
        timed_out: bool,
    },
    ConnectionFailed {
        target_label: String,
        zh_message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ViewerHostCommand {
    OpenOrFocus {
        session_id: u64,
        spec: ViewerLaunchSpec,
    },
    FocusSession {
        session_id: u64,
    },
    UpdateAlias {
        target_key: String,
        alias: String,
    },
    CloseSession {
        session_id: u64,
    },
    ForceQuitAll,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum ViewerHostEvent {
    Connected {
        session_id: u64,
        target: String,
    },
    SessionEnded {
        session_id: u64,
        target: String,
    },
    SessionFailed {
        session_id: u64,
        target: String,
        error: String,
    },
}

struct TrackedSession {
    session_id: u64,
    target_key: String,
    spec: ViewerLaunchSpec,
    display_label: String,
    passcode_was_empty: bool,
    connected: bool,
    on_event: Arc<dyn Fn(ViewerProcessEvent) + Send + Sync>,
}

struct SharedViewerHost {
    host_id: u64,
    pid: u32,
    stdin: ChildStdin,
    sessions: Arc<Mutex<Vec<TrackedSession>>>,
    suppressed_for_update: Arc<AtomicBool>,
}

static NEXT_HOST_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static SHARED_HOST: OnceLock<Mutex<Option<SharedViewerHost>>> = OnceLock::new();

fn shared_host() -> &'static Mutex<Option<SharedViewerHost>> {
    SHARED_HOST.get_or_init(|| Mutex::new(None))
}

fn write_host_command(stdin: &mut ChildStdin, cmd: &ViewerHostCommand) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(cmd)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    stdin.write_all(&line)?;
    stdin.flush()
}

#[cfg(target_os = "windows")]
fn allow_child_foreground(pid: u32) {
    #[link(name = "user32")]
    extern "system" {
        fn AllowSetForegroundWindow(dw_process_id: u32) -> i32;
    }
    unsafe {
        let _ = AllowSetForegroundWindow(pid);
    }
}

#[cfg(target_os = "windows")]
fn wait_for_pids_exit(pids: &[u32], timeout_ms: u32) {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> isize;
        fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: isize) -> i32;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(u64::from(timeout_ms));
    for &pid in pids {
        let remaining = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis() as u32;
        unsafe {
            let h = OpenProcess(SYNCHRONIZE, 0, pid);
            if h != 0 {
                let _ = WaitForSingleObject(h, remaining);
                let _ = CloseHandle(h);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn terminate_viewer_pid(pid: u32) {
    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> isize;
        fn TerminateProcess(h_process: isize, u_exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: isize) -> i32;
    }
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
        if h != 0 {
            let _ = TerminateProcess(h, 0);
            let _ = WaitForSingleObject(h, 1000);
            let _ = CloseHandle(h);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn terminate_viewer_pid(pid: u32) {
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
}

fn preserve_session_log(src: &Path, dir: &Path) {
    let has_content = std::fs::metadata(src).is_ok_and(|m| m.len() > 0);
    if has_content {
        let latest = dir.join("viewer_last_session.log");
        let _ = std::fs::copy(src, &latest);
    } else {
        let _ = std::fs::remove_file(src);
    }
    // Retain only the 5 newest timestamped `viewer_err_*.log` files so diagnostics stay
    // inspectable after sudden non-crash disconnects without accumulating unbounded files.
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut logs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with("viewer_err_") && s.ends_with(".log"))
            })
            .collect();
        logs.sort();
        if logs.len() > 5 {
            for old in &logs[..logs.len() - 5] {
                let _ = std::fs::remove_file(old);
            }
        }
    }
}

fn classify_viewer_error(
    err_txt: &str,
    target_label: String,
    passcode_was_empty: bool,
    fallback_summary: Option<String>,
) -> ViewerProcessEvent {
    let lines: Vec<&str> = err_txt.lines().collect();
    let panic_summary = lines
        .iter()
        .position(|l| l.contains("panicked at"))
        .and_then(|i| {
            let message = lines.get(i + 1).copied()?.trim();
            let location = lines[i]
                .split("panicked at ")
                .nth(1)
                .map(|s| s.trim().trim_end_matches(':'))
                .unwrap_or_default();
            Some(if location.is_empty() {
                message.to_string()
            } else {
                format!("{message} @ {location}")
            })
        });
    let summary_line = panic_summary
        .or_else(|| {
            lines
                .iter()
                .rev()
                .copied()
                .find(|l| !l.trim().is_empty() && !l.starts_with("note:"))
                .map(str::to_string)
        })
        .or(fallback_summary)
        .unwrap_or_else(|| "远控连接失败".to_string());
    let summary: String = summary_line.trim().chars().take(220).collect();
    let err_lower = err_txt.to_ascii_lowercase();

    if err_txt.contains(AUTH_REJECT_MANUAL_DECLINED) {
        ViewerProcessEvent::ManualApprovalRejected {
            target_label,
            timed_out: false,
        }
    } else if err_txt.contains(AUTH_REJECT_MANUAL_TIMEOUT) {
        ViewerProcessEvent::ManualApprovalRejected {
            target_label,
            timed_out: true,
        }
    } else if err_txt.contains(AUTH_REJECT_INVALID_PASSCODE)
        || err_txt.contains(AUTH_REJECT_INVALID_DUAL_PASSCODE)
        || err_lower.contains("invalid passcode")
        || err_txt.contains("ConfirmationMacMismatch")
        || err_lower.contains("confirmation mac")
        || err_lower.contains("incorrect passcode")
    {
        ViewerProcessEvent::WrongPasscode {
            target_label,
            was_empty: passcode_was_empty,
        }
    } else if err_lower.contains("lan_ip_unreachable") {
        ViewerProcessEvent::ConnectionFailed {
            target_label: target_label.clone(),
            zh_message: format!(
                "无法通过局域网 IP 连接 {target_label}：目标主机未响应 UDP 3479 探测，请确认对方已运行 AetherDesk、在同一局域网/VPN 内且防火墙已放行 UDP 3479。"
            ),
        }
    } else if err_lower.contains("corrupted aether://") {
        ViewerProcessEvent::ConnectionFailed {
            target_label: target_label.clone(),
            zh_message: "aether:// 短链格式无效或已被截断，请重新复制完整的直连票据。".into(),
        }
    } else if err_lower.contains("not found")
        || err_txt.contains("404")
        || err_lower.contains("signal resolution failed")
        || err_txt.contains("InvalidShortCode")
        || err_lower.contains("invalid short code")
    {
        ViewerProcessEvent::ConnectionFailed {
            target_label: target_label.clone(),
            zh_message: format!(
                "未找到设备 {target_label} 或对方当前不在线，请检查 9 位设备代码与信令服务配置。"
            ),
        }
    } else if err_lower.contains("timed out") || err_lower.contains("timeout") {
        ViewerProcessEvent::ConnectionFailed {
            target_label: target_label.clone(),
            zh_message: format!(
                "连接设备 {target_label} 握手超时，请检查双方网络连接或中继服务器状态后重试。"
            ),
        }
    } else if err_lower.contains("protocol version")
        || err_lower.contains("identity mismatch")
        || err_lower.contains("pubkey mismatch")
    {
        ViewerProcessEvent::ConnectionFailed {
            target_label: target_label.clone(),
            zh_message: format!(
                "设备 {target_label} 版本或身份校验不匹配，请将双方客户端升级至最新版。"
            ),
        }
    } else {
        ViewerProcessEvent::ConnectionFailed {
            target_label: target_label.clone(),
            zh_message: format!("连接设备 {target_label} 失败：{summary}"),
        }
    }
}

/// Updates the remark/alias of any open session targeting `target` inside the shared viewer window.
pub fn update_active_viewer_alias(target: &str, alias: &str) {
    let target_key = normalize_target_key(target);
    let clean_alias = alias.trim().to_string();
    let mut guard = shared_host()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let Some(ref mut host) = *guard else {
        return;
    };
    {
        let mut sessions = host
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for s in sessions.iter_mut() {
            if s.target_key == target_key {
                s.spec.peer_alias = clean_alias.clone();
                s.display_label = format_peer_display_label(&clean_alias, &s.spec.target);
            }
        }
    }
    let _ = write_host_command(
        &mut host.stdin,
        &ViewerHostCommand::UpdateAlias {
            target_key,
            alias: clean_alias,
        },
    );
}

/// Disconnects and terminates the shared `--internal-viewer` window (and any orphaned viewer
/// windows from previous launches on Windows):
/// - `for_update == false` (User tray/window Quit): sends `ForceQuitAll` + `WM_AETHER_FORCE_QUIT`
///   so every hosted session sends clean `ControlMessage::Disconnect` to its remote Host and
///   uninstalls `WH_KEYBOARD_LL`, waits up to 420 ms, then force-terminates any stragglers.
/// - `for_update == true` (Self-update handoff): force-terminates the tracked pre-update viewer
///   host synchronously without sending explicit user-disconnect, returning ALL hosted session
///   specs so `--after-update` relaunches every device back into one shared window on the new binary.
pub fn disconnect_and_terminate_all_viewers(for_update: bool) -> Vec<ViewerLaunchSpec> {
    let host_opt = {
        let mut guard = shared_host()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.take()
    };

    let mut specs = Vec::new();
    let mut known_pids = Vec::new();
    if let Some(mut host) = host_opt {
        host.suppressed_for_update.store(true, Ordering::Release);
        known_pids.push(host.pid);
        {
            let mut sessions = host
                .sessions
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for entry in sessions.drain(..) {
                specs.push(entry.spec);
            }
        }
        if !for_update {
            let _ = write_host_command(&mut host.stdin, &ViewerHostCommand::ForceQuitAll);
        }
    }

    if !for_update {
        let all_pids = crate::service_tray::signal_force_quit_to_viewer_windows(&known_pids);
        #[cfg(target_os = "windows")]
        if !all_pids.is_empty() {
            wait_for_pids_exit(&all_pids, 420);
        }
        for pid in all_pids {
            terminate_viewer_pid(pid);
        }
    } else {
        for pid in known_pids {
            terminate_viewer_pid(pid);
        }
    }
    specs
}

/// Snapshots all currently open sessions in the shared `--internal-viewer` window, suppresses
/// disconnect error dialogs on the outgoing Launcher UI, and terminates the stale pre-update
/// viewer process so `--after-update` can seamlessly relaunch them all into one window.
pub fn drain_active_viewers_for_update_handoff() -> Vec<ViewerLaunchSpec> {
    disconnect_and_terminate_all_viewers(true)
}

/// Opens a remote session inside the single shared `--internal-viewer` window (reusing the
/// existing viewer window when already open instead of creating extra OS windows!).
pub fn spawn_remote_viewer_process(
    spec: ViewerLaunchSpec,
    on_event: impl Fn(ViewerProcessEvent) + Send + Sync + 'static,
) {
    let on_event: Arc<dyn Fn(ViewerProcessEvent) + Send + Sync> = Arc::new(on_event);
    std::thread::spawn(move || {
        let target_key = normalize_target_key(&spec.target);
        let display_label = format_peer_display_label(&spec.peer_alias, &spec.target);
        let passcode_was_empty = spec.passcode.trim().is_empty();

        enum DispatchResult {
            FocusedExisting(String),
            SentToExisting,
            SpawnFailed(String),
            SpawnedNew,
        }

        let dispatch_res = 'dispatch: {
            let mut guard = shared_host()
                .lock()
                .unwrap_or_else(|p| p.into_inner());

            // 1. Try reusing the already-running single viewer window first!
            let mut reuse_outcome: Option<DispatchResult> = None;
            let mut drop_dead_host = false;
            if let Some(ref mut host) = *guard {
                let existing_match = {
                    let mut sessions = host
                        .sessions
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    sessions
                        .iter_mut()
                        .find(|s| s.target_key == target_key)
                        .and_then(|s| {
                            if s.connected
                                && (spec.passcode.trim().is_empty()
                                    || s.spec.passcode == spec.passcode)
                            {
                                if !spec.peer_alias.trim().is_empty() {
                                    s.spec.peer_alias = spec.peer_alias.trim().to_string();
                                    s.display_label = format_peer_display_label(
                                        &s.spec.peer_alias,
                                        &s.spec.target,
                                    );
                                }
                                Some((s.session_id, s.display_label.clone()))
                            } else {
                                None
                            }
                        })
                };

                if let Some((existing_sid, existing_lbl)) = existing_match {
                    let cmd = ViewerHostCommand::FocusSession {
                        session_id: existing_sid,
                    };
                    if write_host_command(&mut host.stdin, &cmd).is_ok() {
                        #[cfg(target_os = "windows")]
                        allow_child_foreground(host.pid);
                        reuse_outcome = Some(DispatchResult::FocusedExisting(existing_lbl));
                    } else {
                        drop_dead_host = true;
                    }
                } else {
                    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
                    let cmd = ViewerHostCommand::OpenOrFocus {
                        session_id,
                        spec: spec.clone(),
                    };
                    // Push tracked entry BEFORE writing command so fast `Connected`/`Failed`
                    // events on the stdout pump thread always find this session!
                    {
                        let mut sessions = host
                            .sessions
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        sessions.push(TrackedSession {
                            session_id,
                            target_key: target_key.clone(),
                            spec: spec.clone(),
                            display_label: display_label.clone(),
                            passcode_was_empty,
                            connected: false,
                            on_event: on_event.clone(),
                        });
                    }
                    if write_host_command(&mut host.stdin, &cmd).is_ok() {
                        #[cfg(target_os = "windows")]
                        allow_child_foreground(host.pid);
                        reuse_outcome = Some(DispatchResult::SentToExisting);
                    } else {
                        let mut sessions = host
                            .sessions
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        sessions.retain(|s| s.session_id != session_id);
                        drop_dead_host = true;
                    }
                }
            }
            if drop_dead_host {
                *guard = None;
            }

            if let Some(done) = reuse_outcome {
                done
            } else {
                // 2. Spawn ONE single shared `--internal-viewer --multi-session` host process.
                let exe_path = match std::env::current_exe() {
                    Ok(p) => p,
                    Err(err) => {
                        break 'dispatch DispatchResult::SpawnFailed(format!(
                            "无法定位客户端程序路径：{err}"
                        ));
                    }
                };

                let err_log_dir = crate::app_data_dir(false).join("logs");
                let _ = std::fs::create_dir_all(&err_log_dir);
                let ts_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                let err_log_path =
                    err_log_dir.join(format!("viewer_err_{ts_ms}_{}.log", std::process::id()));
                let stderr_cfg = std::fs::File::create(&err_log_path)
                    .map(Stdio::from)
                    .unwrap_or_else(|_| Stdio::null());

                let mut child = match Command::new(exe_path)
                    .arg("--internal-viewer")
                    .arg("--multi-session")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(stderr_cfg)
                    .spawn()
                {
                    Ok(c) => c,
                    Err(err) => {
                        let _ = std::fs::remove_file(&err_log_path);
                        break 'dispatch DispatchResult::SpawnFailed(format!(
                            "启动远控窗口进程失败：{err}"
                        ));
                    }
                };

                let child_pid = child.id();
                #[cfg(target_os = "windows")]
                allow_child_foreground(child_pid);

                let Some(mut child_stdin) = child.stdin.take() else {
                    let _ = child.kill();
                    let _ = std::fs::remove_file(&err_log_path);
                    break 'dispatch DispatchResult::SpawnFailed(
                        "初始化远控窗口控制通道失败（stdin 不可用）".into(),
                    );
                };
                let Some(child_stdout) = child.stdout.take() else {
                    let _ = child.kill();
                    let _ = std::fs::remove_file(&err_log_path);
                    break 'dispatch DispatchResult::SpawnFailed(
                        "初始化远控窗口事件通道失败（stdout 不可用）".into(),
                    );
                };

                let host_id = NEXT_HOST_ID.fetch_add(1, Ordering::Relaxed);
                let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
                let suppressed_for_update = Arc::new(AtomicBool::new(false));
                let sessions = Arc::new(Mutex::new(vec![TrackedSession {
                    session_id,
                    target_key,
                    spec: spec.clone(),
                    display_label: display_label.clone(),
                    passcode_was_empty,
                    connected: false,
                    on_event: on_event.clone(),
                }]));

                if let Err(err) = write_host_command(
                    &mut child_stdin,
                    &ViewerHostCommand::OpenOrFocus { session_id, spec },
                ) {
                    let _ = child.kill();
                    let _ = std::fs::remove_file(&err_log_path);
                    DispatchResult::SpawnFailed(format!("下发远控连接参数失败：{err}"))
                } else {
                    *guard = Some(SharedViewerHost {
                        host_id,
                        pid: child_pid,
                        stdin: child_stdin,
                        sessions: sessions.clone(),
                        suppressed_for_update: suppressed_for_update.clone(),
                    });

                    // Dedicated monitor thread pumps per-session stdout events and awaits process exit.
                    std::thread::spawn(move || {
                        let reader = BufReader::new(child_stdout);
                        for line_res in reader.lines() {
                            let Ok(line) = line_res else {
                                break;
                            };
                            let Some(json_part) = line.strip_prefix(VIEWER_EVT_PREFIX) else {
                                continue;
                            };
                            let Ok(evt) = serde_json::from_str::<ViewerHostEvent>(json_part) else {
                                continue;
                            };
                            if suppressed_for_update.load(Ordering::Acquire) {
                                continue;
                            }
                            match evt {
                                ViewerHostEvent::Connected { session_id, .. } => {
                                    let cb_info = {
                                        let mut g = sessions
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner());
                                        g.iter_mut()
                                            .find(|s| s.session_id == session_id)
                                            .map(|s| {
                                                s.connected = true;
                                                (s.display_label.clone(), s.on_event.clone())
                                            })
                                    };
                                    if let Some((lbl, cb)) = cb_info {
                                        cb(ViewerProcessEvent::Connected { target_label: lbl });
                                    }
                                }
                                ViewerHostEvent::SessionEnded { session_id, .. } => {
                                    let removed = {
                                        let mut g = sessions
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner());
                                        g.iter()
                                            .position(|s| s.session_id == session_id)
                                            .map(|i| g.remove(i))
                                    };
                                    if let Some(entry) = removed {
                                        (entry.on_event)(ViewerProcessEvent::SessionEnded {
                                            target_label: entry.display_label,
                                        });
                                    }
                                }
                                ViewerHostEvent::SessionFailed {
                                    session_id, error, ..
                                } => {
                                    let removed = {
                                        let mut g = sessions
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner());
                                        g.iter()
                                            .position(|s| s.session_id == session_id)
                                            .map(|i| g.remove(i))
                                    };
                                    if let Some(entry) = removed {
                                        let ev = classify_viewer_error(
                                            &error,
                                            entry.display_label,
                                            entry.passcode_was_empty,
                                            None,
                                        );
                                        (entry.on_event)(ev);
                                    }
                                }
                            }
                        }

                        let wait_res = child.wait();
                        {
                            let mut h_guard = shared_host()
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            if h_guard.as_ref().is_some_and(|h| h.host_id == host_id) {
                                *h_guard = None;
                            }
                        }

                        if suppressed_for_update.load(Ordering::Acquire) {
                            preserve_session_log(&err_log_path, &err_log_dir);
                            return;
                        }

                        let remaining: Vec<TrackedSession> = {
                            let mut g = sessions
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            std::mem::take(&mut *g)
                        };
                        if remaining.is_empty() {
                            preserve_session_log(&err_log_path, &err_log_dir);
                            return;
                        }

                        match wait_res {
                            Ok(status) if status.success() => {
                                preserve_session_log(&err_log_path, &err_log_dir);
                                for entry in remaining {
                                    (entry.on_event)(ViewerProcessEvent::SessionEnded {
                                        target_label: entry.display_label,
                                    });
                                }
                            }
                            Ok(status) => {
                                let err_txt = std::fs::read_to_string(&err_log_path)
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string();
                                preserve_session_log(&err_log_path, &err_log_dir);
                                let fallback = match status.code() {
                                    Some(code) => {
                                        format!("退出码 {code} (0x{:08X})", code as u32)
                                    }
                                    None => "远控进程异常退出".to_string(),
                                };
                                for entry in remaining {
                                    let ev = classify_viewer_error(
                                        &err_txt,
                                        entry.display_label,
                                        entry.passcode_was_empty,
                                        Some(fallback.clone()),
                                    );
                                    (entry.on_event)(ev);
                                }
                            }
                            Err(err) => {
                                let _ = std::fs::remove_file(&err_log_path);
                                for entry in remaining {
                                    (entry.on_event)(ViewerProcessEvent::ConnectionFailed {
                                        target_label: entry.display_label,
                                        zh_message: format!("等待远控窗口进程失败：{err}"),
                                    });
                                }
                            }
                        }
                    });

                    DispatchResult::SpawnedNew
                }
            }
        };

        match dispatch_res {
            DispatchResult::FocusedExisting(lbl) => {
                on_event(ViewerProcessEvent::Connected { target_label: lbl });
            }
            DispatchResult::SentToExisting | DispatchResult::SpawnedNew => {
                on_event(ViewerProcessEvent::Connecting {
                    target_label: display_label,
                });
            }
            DispatchResult::SpawnFailed(zh_message) => {
                on_event(ViewerProcessEvent::ConnectionFailed {
                    target_label: display_label,
                    zh_message,
                });
            }
        }
    });
}

fn spec_to_session_config(
    spec: ViewerLaunchSpec,
    identity: Arc<DeviceIdentity>,
) -> ViewerSessionConfig {
    ViewerSessionConfig {
        target: spec.target,
        peer_alias: spec.peer_alias,
        passcode: spec.passcode,
        signal_url: Some(spec.signal_url),
        relay_url: spec.relay_url,
        identity,
        resolution: StreamResolution::parse(&spec.resolution).unwrap_or_default(),
        scale: DisplayScaleMode::parse(&spec.scale).unwrap_or_default(),
        codec: CodecPreference::parse(&spec.codec).unwrap_or_default(),
        yuv444: spec.yuv444,
        fps: spec.fps,
        bitrate_mbps: spec.bitrate_mbps,
        audio_enabled: spec.audio_enabled,
        initial_monitor: 0,
        fluid_motion: spec.fluid_motion,
    }
}

pub fn run_isolated_viewer_from_stdin() -> anyhow::Result<()> {
    // Always load the exact unified machine/user Ed25519 identity displayed in Launcher's
    // "复制公钥" so Host public-key whitelist (`TrustedPeerStore`) verifies passwordless connections.
    let identity = Arc::new(crate::unify_machine_identity_and_settings()?);
    if std::env::args().any(|a| a == "--multi-session") {
        return run_multi_session_viewer_from_stdin(identity);
    }
    let mut raw_stdin = Vec::new();
    std::io::stdin().read_to_end(&mut raw_stdin)?;
    let spec: ViewerLaunchSpec = serde_json::from_slice(&raw_stdin)?;
    run_viewer_session(spec_to_session_config(spec, identity))
}

#[allow(dead_code)]
pub fn run_isolated_viewer_from_stdin_with_identity(
    identity: Arc<DeviceIdentity>,
) -> anyhow::Result<()> {
    if std::env::args().any(|a| a == "--multi-session") {
        return run_multi_session_viewer_from_stdin(identity);
    }
    let mut raw_stdin = Vec::new();
    std::io::stdin().read_to_end(&mut raw_stdin)?;
    let spec: ViewerLaunchSpec = serde_json::from_slice(&raw_stdin)?;
    run_viewer_session(spec_to_session_config(spec, identity))
}

fn run_multi_session_viewer_from_stdin(identity: Arc<DeviceIdentity>) -> anyhow::Result<()> {
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel::<MultiViewerCommand>();

    let id_reader = identity.clone();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let reader = BufReader::new(stdin.lock());
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(host_cmd) = serde_json::from_str::<ViewerHostCommand>(trimmed) else {
                tracing::warn!("ignoring malformed viewer host command line");
                continue;
            };
            let mapped = match host_cmd {
                ViewerHostCommand::OpenOrFocus { session_id, spec } => {
                    MultiViewerCommand::OpenOrFocus {
                        session_id,
                        config: spec_to_session_config(spec, id_reader.clone()),
                    }
                }
                ViewerHostCommand::FocusSession { session_id } => {
                    MultiViewerCommand::FocusSession { session_id }
                }
                ViewerHostCommand::UpdateAlias { target_key, alias } => {
                    MultiViewerCommand::UpdateAlias { target_key, alias }
                }
                ViewerHostCommand::CloseSession { session_id } => {
                    MultiViewerCommand::CloseSession { session_id }
                }
                ViewerHostCommand::ForceQuitAll => MultiViewerCommand::ForceQuitAll,
            };
            if cmd_tx.send(mapped).is_err() {
                break;
            }
        }
    });

    let stdout_writer = Arc::new(Mutex::new(BufWriter::new(std::io::stdout())));
    let on_lifecycle: Arc<dyn Fn(MultiViewerLifecycleEvent) + Send + Sync> =
        Arc::new(move |evt| {
            let wire = match evt {
                MultiViewerLifecycleEvent::Connected { session_id, target } => {
                    ViewerHostEvent::Connected { session_id, target }
                }
                MultiViewerLifecycleEvent::SessionEnded { session_id, target } => {
                    ViewerHostEvent::SessionEnded { session_id, target }
                }
                MultiViewerLifecycleEvent::SessionFailed {
                    session_id,
                    target,
                    error,
                } => ViewerHostEvent::SessionFailed {
                    session_id,
                    target,
                    error,
                },
            };
            if let Ok(json) = serde_json::to_string(&wire) {
                if let Ok(mut w) = stdout_writer.lock() {
                    let _ = writeln!(w, "{VIEWER_EVT_PREFIX}{json}");
                    let _ = w.flush();
                }
            }
        });

    run_multi_viewer_host(cmd_rx, on_lifecycle)
}
