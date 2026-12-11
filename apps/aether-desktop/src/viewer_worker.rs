use aether_codec::{CodecPreference, StreamResolution};
use aether_crypto::DeviceIdentity;
use aether_proto::summarize_target_label;
use aether_render::DisplayScaleMode;
use aether_viewer::{run_viewer_session, ViewerSessionConfig};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::Arc,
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

#[derive(Debug, Serialize, Deserialize)]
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

pub fn spawn_remote_viewer_process(
    spec: ViewerLaunchSpec,
    on_status: impl Fn(String) + Send + Sync + 'static,
) {
    std::thread::spawn(move || {
        let short_label = summarize_target_label(&spec.target);
        on_status(format!("Connecting to {short_label}..."));

        let exe_path = match std::env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                on_status(format!("Failed to locate executable: {err}"));
                return;
            }
        };

        // Redirect child stderr to a dedicated file instead of a parent-owned anonymous pipe so
        // self-updating & restarting the parent Launcher NEVER breaks an open remote control session!
        let err_log_dir = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("AetherDesk")
            .join("logs");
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
                on_status(format!("Failed to launch viewer process: {err}"));
                return;
            }
        };

        if let Some(mut stdin) = child.stdin.take() {
            if let Ok(json_bytes) = serde_json::to_vec(&spec) {
                let _ = stdin.write_all(&json_bytes);
            }
        }

        on_status(format!("Session active: {short_label}"));

        match child.wait() {
            Ok(status) if status.success() => {
                let _ = std::fs::remove_file(&err_log_path);
                on_status(format!("Session ended ({short_label})"));
            }
            Ok(status) => {
                let err_txt = std::fs::read_to_string(&err_log_path)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let _ = std::fs::remove_file(&err_log_path);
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
                            format!("viewer exited with code {code} (0x{:08X})", code as u32)
                        }
                        None => "viewer exited with error".to_string(),
                    });
                let summary: String = summary_line.trim().chars().take(220).collect();
                on_status(format!("Session error: {summary}"));
            }
            Err(err) => {
                let _ = std::fs::remove_file(&err_log_path);
                on_status(format!("Viewer wait error: {err}"));
            }
        }
    });
}

pub fn run_isolated_viewer_from_stdin() -> anyhow::Result<()> {
    let mut raw_stdin = Vec::new();
    std::io::stdin().read_to_end(&mut raw_stdin)?;
    let spec: ViewerLaunchSpec = serde_json::from_slice(&raw_stdin)?;

    let identity = Arc::new(DeviceIdentity::load_or_create(&identity_key_path())?);
    run_isolated_viewer_inner(spec, identity)
}

pub fn run_isolated_viewer_from_stdin_with_identity(identity: Arc<DeviceIdentity>) -> anyhow::Result<()> {
    let mut raw_stdin = Vec::new();
    std::io::stdin().read_to_end(&mut raw_stdin)?;
    let spec: ViewerLaunchSpec = serde_json::from_slice(&raw_stdin)?;
    run_isolated_viewer_inner(spec, identity)
}

fn identity_key_path() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    base.join("AetherDesk").join("device_identity.dpapi")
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
