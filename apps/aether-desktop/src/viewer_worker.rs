use aether_codec::{CodecPreference, StreamResolution};
use aether_crypto::DeviceIdentity;
use aether_proto::{
    summarize_target_label, AUTH_REJECT_INVALID_DUAL_PASSCODE, AUTH_REJECT_INVALID_PASSCODE,
    AUTH_REJECT_MANUAL_DECLINED, AUTH_REJECT_MANUAL_TIMEOUT,
};
use aether_render::DisplayScaleMode;
use aether_viewer::{run_viewer_session, ViewerSessionConfig};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};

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

/// Structured lifecycle & localized error events reported by an isolated `--internal-viewer`
/// child process back to the main Launcher GUI.
#[derive(Debug, Clone)]
pub enum ViewerProcessEvent {
    Connecting {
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

struct ActiveViewerEntry {
    id: u64,
    pid: u32,
    spec: ViewerLaunchSpec,
    suppressed_for_update: Arc<AtomicBool>,
}

static NEXT_VIEWER_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_VIEWERS: OnceLock<Mutex<Vec<ActiveViewerEntry>>> = OnceLock::new();

fn active_viewers() -> &'static Mutex<Vec<ActiveViewerEntry>> {
    ACTIVE_VIEWERS.get_or_init(|| Mutex::new(Vec::new()))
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

/// Disconnects and terminates ALL open `--internal-viewer` sessions (including any orphaned
/// viewer windows from previous launches on Windows):
/// - `for_update == false` (User tray/window Quit): first posts `WM_AETHER_FORCE_QUIT` so each
///   viewer sends a clean `ControlMessage::Disconnect` to its remote Host and uninstalls its
///   `WH_KEYBOARD_LL` hook, waits up to 420 ms, then force-terminates any stragglers.
/// - `for_update == true` (Self-update handoff): force-terminates tracked pre-update viewer
///   processes synchronously (`WaitForSingleObject`) without sending explicit user-disconnect,
///   returning their specs so `--after-update` relaunches them cleanly on the new binary.
pub fn disconnect_and_terminate_all_viewers(for_update: bool) -> Vec<ViewerLaunchSpec> {
    let entries: Vec<ActiveViewerEntry> = {
        let mut guard = active_viewers()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        std::mem::take(&mut *guard)
    };
    let mut specs = Vec::with_capacity(entries.len());
    let mut known_pids = Vec::with_capacity(entries.len());
    for entry in entries {
        entry.suppressed_for_update.store(true, Ordering::Release);
        known_pids.push(entry.pid);
        specs.push(entry.spec);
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

/// Snapshots all currently open `--internal-viewer` child sessions, suppresses disconnect error
/// dialogs on the outgoing Launcher UI, and terminates the stale pre-update child processes so the
/// freshly updated `--after-update` Launcher can seamlessly relaunch them onto the new binary.
pub fn drain_active_viewers_for_update_handoff() -> Vec<ViewerLaunchSpec> {
    disconnect_and_terminate_all_viewers(true)
}

fn normalize_viewer_target_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(code) = aether_proto::normalize_short_code(trimmed) {
        code
    } else {
        trimmed.to_ascii_lowercase()
    }
}

pub fn spawn_remote_viewer_process(
    spec: ViewerLaunchSpec,
    on_event: impl Fn(ViewerProcessEvent) + Send + Sync + 'static,
) {
    std::thread::spawn(move || {
        // Terminate any existing/frozen `--internal-viewer` targeting the exact same peer before
        // spawning a fresh reconnect window so stale reconnect loops never compete for the peer.
        let target_key = normalize_viewer_target_key(&spec.target);
        let stale_entries: Vec<ActiveViewerEntry> = {
            let mut guard = active_viewers()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut removed = Vec::new();
            let mut idx = 0;
            while idx < guard.len() {
                if normalize_viewer_target_key(&guard[idx].spec.target) == target_key {
                    removed.push(guard.remove(idx));
                } else {
                    idx += 1;
                }
            }
            removed
        };
        for stale in stale_entries {
            stale.suppressed_for_update.store(true, Ordering::Release);
            terminate_viewer_pid(stale.pid);
        }

        let short_label = summarize_target_label(&spec.target);
        let passcode_was_empty = spec.passcode.trim().is_empty();
        on_event(ViewerProcessEvent::Connecting {
            target_label: short_label.clone(),
        });

        let exe_path = match std::env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                on_event(ViewerProcessEvent::ConnectionFailed {
                    target_label: short_label,
                    zh_message: format!("无法定位客户端程序路径：{err}"),
                });
                return;
            }
        };

        // Redirect child stderr to a dedicated file instead of a parent-owned anonymous pipe so
        // self-updating & restarting the parent Launcher NEVER breaks an open remote control session!
        let err_log_dir = crate::app_data_dir(false).join("logs");
        let _ = std::fs::create_dir_all(&err_log_dir);
        let ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let err_log_path = err_log_dir.join(format!("viewer_err_{ts_ms}_{}.log", std::process::id()));
        let stderr_cfg = std::fs::File::create(&err_log_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut child = match Command::new(exe_path)
            .arg("--internal-viewer")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(stderr_cfg)
            .spawn()
        {
            Ok(c) => c,
            Err(err) => {
                let _ = std::fs::remove_file(&err_log_path);
                on_event(ViewerProcessEvent::ConnectionFailed {
                    target_label: short_label,
                    zh_message: format!("启动远控窗口进程失败：{err}"),
                });
                return;
            }
        };

        let child_pid = child.id();
        #[cfg(target_os = "windows")]
        allow_child_foreground(child_pid);

        let entry_id = NEXT_VIEWER_ID.fetch_add(1, Ordering::Relaxed);
        let suppressed_for_update = Arc::new(AtomicBool::new(false));
        active_viewers()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(ActiveViewerEntry {
                id: entry_id,
                pid: child_pid,
                spec: spec.clone(),
                suppressed_for_update: suppressed_for_update.clone(),
            });

        if let Some(mut stdin) = child.stdin.take() {
            if let Ok(json_bytes) = serde_json::to_vec(&spec) {
                let _ = stdin.write_all(&json_bytes);
            }
        }

        let preserve_session_log = |src: &std::path::Path, dir: &std::path::Path| {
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
                let mut logs: Vec<std::path::PathBuf> = entries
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
        };

        let wait_res = child.wait();
        active_viewers()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|e| e.id != entry_id);
        if suppressed_for_update.load(Ordering::Acquire) {
            preserve_session_log(&err_log_path, &err_log_dir);
            return;
        }

        match wait_res {
            Ok(status) if status.success() => {
                preserve_session_log(&err_log_path, &err_log_dir);
                on_event(ViewerProcessEvent::SessionEnded {
                    target_label: short_label,
                });
            }
            Ok(status) => {
                let err_txt = std::fs::read_to_string(&err_log_path)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                preserve_session_log(&err_log_path, &err_log_dir);
                let lines: Vec<&str> = err_txt.lines().collect();
                // A panic prints `thread '..' panicked at <file>:<line>:<col>:` and the message on the
                // next line. Keep both: the message alone does not say where to look.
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
                    .unwrap_or_else(|| match status.code() {
                        Some(code) => {
                            format!("退出码 {code} (0x{:08X})", code as u32)
                        }
                        None => "远控进程异常退出".to_string(),
                    });
                let summary: String = summary_line.trim().chars().take(220).collect();
                let err_lower = err_txt.to_ascii_lowercase();

                if err_txt.contains(AUTH_REJECT_MANUAL_DECLINED) {
                    on_event(ViewerProcessEvent::ManualApprovalRejected {
                        target_label: short_label,
                        timed_out: false,
                    });
                } else if err_txt.contains(AUTH_REJECT_MANUAL_TIMEOUT) {
                    on_event(ViewerProcessEvent::ManualApprovalRejected {
                        target_label: short_label,
                        timed_out: true,
                    });
                } else if err_txt.contains(AUTH_REJECT_INVALID_PASSCODE)
                    || err_txt.contains(AUTH_REJECT_INVALID_DUAL_PASSCODE)
                    || err_lower.contains("invalid passcode")
                    || err_txt.contains("ConfirmationMacMismatch")
                    || err_lower.contains("confirmation mac")
                    || err_lower.contains("incorrect passcode")
                {
                    on_event(ViewerProcessEvent::WrongPasscode {
                        target_label: short_label,
                        was_empty: passcode_was_empty,
                    });
                } else if err_lower.contains("not found")
                    || err_txt.contains("404")
                    || err_lower.contains("signal resolution failed")
                    || err_txt.contains("InvalidShortCode")
                    || err_lower.contains("invalid short code")
                {
                    on_event(ViewerProcessEvent::ConnectionFailed {
                        target_label: short_label.clone(),
                        zh_message: format!(
                            "未找到设备 {short_label} 或对方当前不在线，请检查 9 位设备代码与信令服务配置。"
                        ),
                    });
                } else if err_lower.contains("timed out") {
                    on_event(ViewerProcessEvent::ConnectionFailed {
                        target_label: short_label.clone(),
                        zh_message: format!(
                            "连接设备 {short_label} 超时，请检查双方网络连接或中继服务器端口放行状态。"
                        ),
                    });
                } else if err_lower.contains("protocol version")
                    || err_lower.contains("identity mismatch")
                    || err_lower.contains("pubkey mismatch")
                {
                    on_event(ViewerProcessEvent::ConnectionFailed {
                        target_label: short_label.clone(),
                        zh_message: format!(
                            "设备 {short_label} 版本或身份校验不匹配，请将双方客户端升级至最新版。"
                        ),
                    });
                } else {
                    on_event(ViewerProcessEvent::ConnectionFailed {
                        target_label: short_label.clone(),
                        zh_message: format!("连接设备 {short_label} 失败：{summary}"),
                    });
                }
            }
            Err(err) => {
                let _ = std::fs::remove_file(&err_log_path);
                on_event(ViewerProcessEvent::ConnectionFailed {
                    target_label: short_label,
                    zh_message: format!("等待远控窗口进程失败：{err}"),
                });
            }
        }
    });
}

pub fn run_isolated_viewer_from_stdin() -> anyhow::Result<()> {
    let mut raw_stdin = Vec::new();
    std::io::stdin().read_to_end(&mut raw_stdin)?;
    let spec: ViewerLaunchSpec = serde_json::from_slice(&raw_stdin)?;

    // Always load the exact unified machine/user Ed25519 identity displayed in Launcher's
    // "复制公钥" so Host public-key whitelist (`TrustedPeerStore`) verifies passwordless connections.
    let identity = Arc::new(crate::unify_machine_identity_and_settings()?);
    run_isolated_viewer_inner(spec, identity)
}

pub fn run_isolated_viewer_from_stdin_with_identity(identity: Arc<DeviceIdentity>) -> anyhow::Result<()> {
    let mut raw_stdin = Vec::new();
    std::io::stdin().read_to_end(&mut raw_stdin)?;
    let spec: ViewerLaunchSpec = serde_json::from_slice(&raw_stdin)?;
    run_isolated_viewer_inner(spec, identity)
}

fn run_isolated_viewer_inner(spec: ViewerLaunchSpec, identity: Arc<DeviceIdentity>) -> anyhow::Result<()> {
    run_viewer_session(ViewerSessionConfig {
        target: spec.target,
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
    })
}
