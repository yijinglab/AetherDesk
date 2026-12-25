mod clipboard_hub;

use aether_audio::ViewerAudioHandle;
use aether_codec::{
    clamp_max_dims_for_tier, decide_weak_net_recovery, is_hardware_decoding_allowed,
    is_keyframe_packet, packet_video_codec, CodecError, CodecNegotiator, CodecPreference,
    CodecTier, ScreenDecoder, StreamPlan, StreamResolution, TierDegradeTransition,
    WeakNetRecoveryAction, MAX_STREAM_DIMS,
};
use aether_crypto::DeviceIdentity;
use aether_input::clipboard_staging_root;
use aether_media::FrameReassembler;
use aether_net::{
    udp_fastpath::UdpFastPathRoute, AetherNode, DualPathInputSender, IncomingDatagram,
    QuicConnection, ViewerSession,
};
use aether_proto::{
    normalize_short_code, summarize_target_label, ControlMessage, InputEvent,
    ReceiverFeedbackDatagram, TerminalStreamMsg, VideoShardHeader, CAP_AUDIO_CONTROL,
    CAP_AUDIO_STREAM, CAP_AV1_CODEC, CAP_CLIPBOARD_LAZY, CAP_CLIPBOARD_MEDIA, CAP_CLIPBOARD_SYNC,
    CAP_CODEC_NEGOTIATION, CAP_CURSOR_SHAPE_RESYNC, CAP_DEFAULT_INTERACTIVE, CAP_DRAG_DROP_FILES,
    CAP_FILE_RESUME, CAP_FILE_TRANSFER, CAP_INTRA_REFRESH, CAP_MEDIA_PATH_V2, CAP_P2P_UDP_PUNCH, CAP_PRIVACY_SCREEN,
    CAP_REMOTE_TERMINAL, CAP_VIDEO_PAUSE, CAP_VIDEO_PIPELINE_WATCHDOG_V2, CAP_VIEW_ONLY_CONTROL,
    CAP_VIEWER_HW_YUV444_DEC, CAP_YUV444_NEGOTIATION, FLAG_SYNTHETIC,
};
use aether_render::{
    build_viewport_loop, estimate_initial_viewport_size, run_viewport_blocking, DisplayScaleMode,
    DroppedFileBatch, FastMoveSlot, LatestFrameQueue, SessionTabInfo, TerminalLaunchSpec,
    TerminalOutbound, ViewportAction, ViewportEvent, ViewportProxy, ViewportSinks,
};
use bytes::Bytes;
use clipboard_hub::{ClipboardHub, ClipboardSessionEndpoint, RemoteModifierState};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::{
    mpsc::{UnboundedReceiver, UnboundedSender},
    Notify,
};

/// How long a transient file-transfer, audio, monitor, or hotkey notice stays in the HUD.
const TRANSFER_NOTE_TTL: Duration = Duration::from_secs(6);

type DiagnosticsExporterFn = Arc<dyn Fn(&str) -> Result<String, String> + Send + Sync>;
type ViewerTelemetryObserverFn =
    Arc<dyn Fn(&str, &aether_render::overlay::StatusDetailsSnapshot) + Send + Sync>;

static DIAGNOSTICS_EXPORTER: std::sync::OnceLock<DiagnosticsExporterFn> =
    std::sync::OnceLock::new();
static TELEMETRY_OBSERVER: std::sync::OnceLock<ViewerTelemetryObserverFn> =
    std::sync::OnceLock::new();

/// Registers the desktop app's one-click diagnostic `.zip` exporter invoked from the viewer
/// Control popover (`导出诊断日志`).
pub fn register_diagnostics_exporter<F>(f: F)
where
    F: Fn(&str) -> Result<String, String> + Send + Sync + 'static,
{
    let _ = DIAGNOSTICS_EXPORTER.set(Arc::new(f));
}

/// Registers a lightweight HUD telemetry observer so exported diagnostic bundles capture live
/// viewer RTT, FPS, bitrate, loss, codec, and network path details.
pub fn register_telemetry_observer<F>(f: F)
where
    F: Fn(&str, &aether_render::overlay::StatusDetailsSnapshot) + Send + Sync + 'static,
{
    let _ = TELEMETRY_OBSERVER.set(Arc::new(f));
}

/// Parameters needed to connect and run a Viewer remote-desktop session.
pub struct ViewerSessionConfig {
    pub target: String,
    /// Optional user-configured device remark/alias displayed alongside the short code (e.g. `HOME(000-111-111)`).
    pub peer_alias: String,
    pub passcode: String,
    pub signal_url: Option<String>,
    pub relay_url: Option<String>,
    pub identity: Arc<DeviceIdentity>,
    pub resolution: StreamResolution,
    pub scale: DisplayScaleMode,
    pub codec: CodecPreference,
    pub yuv444: bool,
    /// `0` = Auto (30..=120), or manual `30` / `60` / `90` / `120`.
    pub fps: u8,
    /// `0` = Auto (8..=1000), or manual `1..=1000` Mbps.
    pub bitrate_mbps: u32,
    pub audio_enabled: bool,
    pub initial_monitor: u8,
    /// `false` = OfficeSharp (default: preserve native resolution, degrade bitrate -> FPS);
    /// `true` = FluidMotion (preserve native resolution and FPS, degrade bitrate only).
    pub fluid_motion: bool,
}

/// Formats the top-left connection display label as `ALIAS(000-111-111)` when a remark exists,
/// falling back cleanly to `000-111-111` when unaliased.
pub fn format_peer_display_label(alias: &str, target: &str) -> String {
    let short_code = summarize_target_label(target);
    let clean_alias = alias.trim();
    if clean_alias.is_empty() || clean_alias.eq_ignore_ascii_case(&short_code) {
        short_code
    } else {
        format!("{clean_alias}({short_code})")
    }
}

/// Canonical deduplication key for a remote target (normalized 9-digit code, decoded `aether://`
/// ticket code, canonical `ip:<addr>`, or lowercase fallback).
pub fn normalize_target_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((ip, _)) = aether_proto::parse_direct_ip_target(trimmed) {
        return format!("ip:{ip}");
    }
    if trimmed.starts_with("aether://") {
        if let Ok(ticket) = aether_proto::decode_compact_ticket(trimmed) {
            return normalize_short_code(&ticket.short_code)
                .unwrap_or_else(|_| ticket.short_code.to_ascii_lowercase());
        }
    }
    if let Ok(code) = normalize_short_code(trimmed) {
        code
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Control commands delivered by the Launcher process into the shared single-window viewer host.
pub enum MultiViewerCommand {
    OpenOrFocus {
        session_id: u64,
        config: ViewerSessionConfig,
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

/// Per-session lifecycle events reported from the shared single-window viewer host back to Launcher.
#[derive(Debug, Clone)]
pub enum MultiViewerLifecycleEvent {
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

#[derive(Debug, Default, Clone)]
struct HostTelemetrySnapshot {
    encode_us: u32,
    encoded_fps: u16,
    drops: u32,
    pipeline_us: u32,
    encoder: String,
}

/// Live multi-monitor & on-demand virtual display topology reported by the Host.
struct SharedDisplayTopology {
    monitor_count: AtomicU8,
    vdd_enabled: AtomicBool,
    active_is_owned_vdd: AtomicBool,
    /// Effective desktop resolution ceiling for `StreamResolution::plan`:
    /// - When viewing a physical or borrowed third-party monitor (`active_is_owned_vdd = false`),
    ///   capped to that monitor's native `(active_width, active_height)`.
    /// - When viewing an AetherDesk-owned virtual display (`active_is_owned_vdd = true`),
    ///   unlocked to `MAX_STREAM_DIMS` (`3840x2160`) so `4K / 2K / 1080p / Auto` scale freely.
    effective_host_dims: Mutex<(u32, u32)>,
    notify: Notify,
}

impl SharedDisplayTopology {
    fn new(initial_monitor_count: u8, initial_dims: (u32, u32)) -> Self {
        Self {
            monitor_count: AtomicU8::new(initial_monitor_count.max(1)),
            vdd_enabled: AtomicBool::new(false),
            active_is_owned_vdd: AtomicBool::new(false),
            effective_host_dims: Mutex::new(initial_dims),
            notify: Notify::new(),
        }
    }
}

/// Live user-adjustable stream & virtual-display preferences controlled from the floating capsule toolbar.
struct RuntimeToolbarPrefs {
    fps: AtomicU8,
    yuv444: AtomicBool,
    yuv444_supported: AtomicBool,
    yuv444_unavailable_reason: Mutex<String>,
    fluid_motion: AtomicBool,
    vdd_dims: Mutex<(u32, u32)>,
    vdd_dpi: std::sync::atomic::AtomicU16,
    codec_tier: AtomicU8,
    codec_degrade_badge: Mutex<Option<String>>,
    swap_ctrl_cmd: AtomicBool,
    view_only: AtomicBool,
    privacy_screen: AtomicBool,
    block_local_input: AtomicBool,
}

/// Stateful per-session `Ctrl ⇄ Cmd/Win` PS/2 Set-1 scancode translator.
///
/// Tracks the exact remapped scancode emitted on each physical press so toggling `Ctrl ⇄ Cmd`
/// mid-chord never leaves a stuck remote modifier key on key-up.
#[derive(Debug, Default)]
struct CtrlCmdRemapState {
    active: Vec<(u16, bool, u16, bool)>,
}

impl CtrlCmdRemapState {
    fn reset(&mut self) {
        self.active.clear();
    }

    fn swap_pair(scan_code: u16, extended: bool) -> (u16, bool) {
        match (scan_code & 0xFF, extended) {
            // Left Ctrl (0x1D, false) <-> Left Meta/Cmd/Win (0x5B, true)
            (0x1D, false) => (0x5B, true),
            (0x5B, true) => (0x1D, false),
            // Right Ctrl (0x1D, true) <-> Right Meta/Cmd/Win (0x5C, true)
            (0x1D, true) => (0x5C, true),
            (0x5C, true) => (0x1D, true),
            _ => (scan_code, extended),
        }
    }

    fn translate(&mut self, scan_code: u16, extended: bool, pressed: bool, swap: bool) -> (u16, bool) {
        let is_ctrl_or_meta = matches!(
            (scan_code & 0xFF, extended),
            (0x1D, false) | (0x1D, true) | (0x5B, true) | (0x5C, true)
        );
        if !is_ctrl_or_meta {
            return (scan_code, extended);
        }
        if pressed {
            if let Some(&(_, _, out_sc, out_ext)) = self
                .active
                .iter()
                .find(|&&(psc, pext, _, _)| psc == scan_code && pext == extended)
            {
                return (out_sc, out_ext);
            }
            let (out_sc, out_ext) = if swap {
                Self::swap_pair(scan_code, extended)
            } else {
                (scan_code, extended)
            };
            self.active.push((scan_code, extended, out_sc, out_ext));
            (out_sc, out_ext)
        } else if let Some(pos) = self
            .active
            .iter()
            .position(|&(psc, pext, _, _)| psc == scan_code && pext == extended)
        {
            let (_, _, out_sc, out_ext) = self.active.swap_remove(pos);
            (out_sc, out_ext)
        } else if swap {
            Self::swap_pair(scan_code, extended)
        } else {
            (scan_code, extended)
        }
    }
}

impl RuntimeToolbarPrefs {
    fn new(
        fps: u8,
        yuv444: bool,
        fluid_motion: bool,
        init_vdd_dims: (u32, u32),
        init_tier: CodecTier,
        init_badge: Option<String>,
    ) -> Self {
        Self {
            fps: AtomicU8::new(fps),
            yuv444: AtomicBool::new(yuv444),
            yuv444_supported: AtomicBool::new(false),
            yuv444_unavailable_reason: Mutex::new(String::new()),
            fluid_motion: AtomicBool::new(fluid_motion),
            vdd_dims: Mutex::new(init_vdd_dims),
            vdd_dpi: std::sync::atomic::AtomicU16::new(200),
            codec_tier: AtomicU8::new(init_tier.to_u8()),
            codec_degrade_badge: Mutex::new(init_badge),
            swap_ctrl_cmd: AtomicBool::new(false),
            view_only: AtomicBool::new(false),
            privacy_screen: AtomicBool::new(false),
            block_local_input: AtomicBool::new(false),
        }
    }

    fn set_yuv444_support(&self, supported: bool, reason: String) {
        self.yuv444_supported.store(supported, Ordering::Relaxed);
        *self.yuv444_unavailable_reason.lock() = if supported { String::new() } else { reason };
    }

    fn can_use_hw_yuv444(&self) -> bool {
        self.yuv444_supported.load(Ordering::Relaxed)
            && self.active_tier() == CodecTier::HevcHardware
    }

    fn active_tier(&self) -> CodecTier {
        CodecTier::from_u8(self.codec_tier.load(Ordering::Relaxed))
    }

    fn degrade_mode(&self) -> u8 {
        if self.yuv444.load(Ordering::Relaxed) {
            2
        } else if self.fluid_motion.load(Ordering::Relaxed) {
            1
        } else {
            0
        }
    }
}

/// Computes a tier-clamped [`StreamPlan`]: when running on Tier-2 `OpenH264Software`, stream
/// output dimensions are automatically capped to `<= 1920x1080` (preserving aspect ratio without
/// shrinking the Host's physical or virtual desktop) for responsive 30-60 FPS CPU encoding.
fn plan_for_tier(
    res: StreamResolution,
    host: (u32, u32),
    window: Option<(u32, u32)>,
    fps: u8,
    tier: CodecTier,
) -> StreamPlan {
    let mut plan = res.plan(host, window, fps);
    if tier.clamps_to_1080p() {
        plan.max_output = clamp_max_dims_for_tier(plan.max_output.0, plan.max_output.1, tier);
        plan.output = clamp_max_dims_for_tier(plan.output.0, plan.output.1, tier);
    }
    plan
}

fn summarize_codec_short(enc_raw: &str, dec_raw: &str, yuv444: bool, hevc: bool) -> String {
    // `HostTelemetry.encoder_label` prefixes `"cap 40.0M q0ms"` before `" | <backend>"`.
    // Before the first frame is encoded, only `"cap ..."` is present; strip it so we never
    // mislabel a pre-frame connection as `"H.264 (软编)"`.
    let (enc_backend, has_cap_only) = if let Some((_, after)) = enc_raw.split_once('|') {
        (after.trim(), false)
    } else if enc_raw.trim_start().starts_with("cap ") {
        ("", true)
    } else {
        (enc_raw.trim(), false)
    };
    let enc_u = enc_backend.to_ascii_uppercase();
    let vendor = if enc_u.contains("NVENC") || enc_u.contains("NVIDIA") {
        "NVENC"
    } else if enc_u.contains("AMF") || enc_u.contains("AMD") {
        "AMF"
    } else if enc_u.contains("VIDEOTOOLBOX SW") {
        "VideoToolbox 软编"
    } else if enc_u.contains("VIDEOTOOLBOX") {
        "VideoToolbox"
    } else if enc_u.contains("VAAPI") || enc_u.contains("VAH26") {
        "VAAPI"
    } else if enc_u.contains("VPL") || enc_u.contains("QSV") || enc_u.contains("INTEL") {
        "oneVPL"
    } else if enc_u.contains("MF") || enc_u.contains("D3D11") {
        "D3D11"
    } else if enc_u.contains("OPENH264") {
        "OpenH264"
    } else if !enc_backend.is_empty() {
        "软编"
    } else {
        ""
    };
    let std_tag = if yuv444 {
        "YUV444"
    } else if enc_u.contains("AV1") {
        "AV1"
    } else if enc_u.contains("HEVC") || enc_u.contains("265") || (enc_backend.is_empty() && hevc) {
        "HEVC"
    } else {
        "H.264"
    };
    let dec_u = dec_raw.to_ascii_uppercase();
    let dec_tag = if dec_u.contains("VIDEOTOOLBOX SW") || dec_u.contains("OPENH264") {
        "软解"
    } else if dec_u.contains("D3D11")
        || dec_u.contains("DXVA")
        || dec_u.contains("HW")
        || dec_u.contains("NVDEC")
        || dec_u.contains("AMF")
        || dec_u.contains("VPL")
        || dec_u.contains("UVD")
        || dec_u.contains("VCN")
        || dec_u.contains("QSV")
        || dec_u.contains("VIDEOTOOLBOX")
        || dec_u.contains("VAAPI")
        || dec_u.contains("V4L2")
    {
        "硬解"
    } else if !dec_raw.is_empty() {
        "软解"
    } else {
        ""
    };
    match (vendor.is_empty(), dec_tag.is_empty()) {
        (false, false) => format!("{std_tag} ({vendor}/{dec_tag})"),
        (false, true) => format!("{std_tag} ({vendor})"),
        (true, false) => format!("{std_tag} ({dec_tag})"),
        (true, true) if has_cap_only => format!("{std_tag} (等待首帧)"),
        (true, true) => std_tag.to_string(),
    }
}

fn desired_vdd_initial_dims(res: StreamResolution, window: Option<(u32, u32)>) -> (u32, u32) {
    match res {
        StreamResolution::Fixed2160p | StreamResolution::Native => (3840, 2160),
        StreamResolution::Fixed1440p => (2560, 1440),
        StreamResolution::Fixed1080p => (1920, 1080),
        StreamResolution::Fixed720p => (1280, 720),
        StreamResolution::Auto => {
            let (w, h) = window.unwrap_or((2560, 1440));
            (w.clamp(640, 3840) & !1, h.clamp(480, 2160) & !1)
        }
    }
}

fn format_latency_stages(
    host_us: u32,
    rtt_us: u32,
    decode_us: u32,
    wait_us: u32,
    present_us: u32,
) -> String {
    let ms = |us: u32| f64::from(us) / 1000.0;
    let net_us = rtt_us / 2;
    let total = u64::from(host_us)
        + u64::from(net_us)
        + u64::from(decode_us)
        + u64::from(wait_us)
        + u64::from(present_us);
    format!(
        "lat~{:.1}ms [host {:.1} net {:.1} dec {:.1} ui {:.1} show {:.1}]",
        total as f64 / 1000.0,
        ms(host_us),
        ms(net_us),
        ms(decode_us),
        ms(wait_us),
        ms(present_us)
    )
}

/// `ConfigureCodec` + `StreamViewport` + `ConfigureStream` + `NegotiateStream` messages that
/// configure the Host stream.
pub fn stream_control_messages(
    plan: StreamPlan,
    fps: u8,
    bitrate_mbps: u32,
    yuv444: bool,
    hevc: bool,
) -> Vec<ControlMessage> {
    stream_control_messages_with_policy(plan, fps, bitrate_mbps, yuv444, hevc, false)
}

pub fn stream_control_messages_with_policy(
    plan: StreamPlan,
    fps: u8,
    bitrate_mbps: u32,
    yuv444: bool,
    hevc: bool,
    fluid_motion: bool,
) -> Vec<ControlMessage> {
    let auto_fps = fps == 0;
    let auto_bitrate = bitrate_mbps == 0;
    let init_fps = if auto_fps { 60 } else { fps };
    // Always encode at optimal VBR bitrate regardless of resolution preset (720p/1080p/2K/4K/Auto/Native);
    // only weak-network congestion detected by Host ABR lowers bitrate.
    let init_kbps = if auto_bitrate {
        aether_codec::OPTIMAL_STREAM_BITRATE_KBPS
    } else {
        bitrate_mbps.clamp(1, 1000).saturating_mul(1_000)
    };
    let auto_min_fps = if fluid_motion { 30 } else { 15 };
    let mut msgs = vec![
        ControlMessage::ConfigureCodec { hevc },
        ControlMessage::StreamViewport {
            max_width: plan.max_output.0,
            max_height: plan.max_output.1,
        },
        ControlMessage::ConfigureStream {
            max_fps: init_fps,
            target_bitrate_kbps: init_kbps,
            yuv444,
        },
        ControlMessage::NegotiateStream {
            auto_fps,
            auto_bitrate,
            min_fps: if auto_fps { auto_min_fps } else { fps },
            max_fps: if auto_fps { 60 } else { fps },
            min_bitrate_kbps: if auto_bitrate {
                if yuv444 { 8_000 } else { 2_000 }
            } else {
                init_kbps
            },
            max_bitrate_kbps: if auto_bitrate { 1_000_000 } else { init_kbps },
        },
    ];
    if fluid_motion {
        msgs.push(ControlMessage::SetDegradePolicy { fluid_motion: true });
    }
    msgs
}

/// Pure encoding-resolution control message emitted when switching `编码分辨率` presets or resizing
/// the Viewer window in `自动` mode. Updates ONLY `StreamViewport` (never modifying the Host's
/// actual physical or virtual desktop resolution, and preserving active ABR bitrate).
pub fn resolution_only_control_messages(
    plan: StreamPlan,
    _fps: u8,
    _emit_vdd_mode: bool,
) -> Vec<ControlMessage> {
    vec![ControlMessage::StreamViewport {
        max_width: plan.max_output.0,
        max_height: plan.max_output.1,
    }]
}

fn resolve_monitor_target(
    action: &ViewportAction,
    current: u8,
    monitor_count: u8,
) -> Result<u8, String> {
    let total = monitor_count.max(1);
    match action {
        ViewportAction::CycleMonitor => {
            if total <= 1 {
                Err("Single monitor (1/1)".to_string())
            } else {
                Ok((current + 1) % total)
            }
        }
        ViewportAction::SelectMonitor(idx) => {
            if *idx >= total {
                Err(format!("Monitor {} unavailable ({total} total)", *idx + 1))
            } else {
                Ok(*idx)
            }
        }
        _ => Err("Unsupported monitor action".to_string()),
    }
}

/// RAII guard activating Windows 1 ms multimedia timer resolution (`timeBeginPeriod(1)`) while a
/// remote viewer session is active so short sleeps never stall on Windows' 15.625 ms quantum.
struct WinTimerPeriodGuard {
    #[cfg(target_os = "windows")]
    end_fn: Option<unsafe extern "system" fn(u32) -> u32>,
    #[cfg(target_os = "windows")]
    hmod: isize,
}

impl WinTimerPeriodGuard {
    fn activate_1ms() -> Self {
        #[cfg(target_os = "windows")]
        unsafe {
            #[link(name = "kernel32")]
            extern "system" {
                fn LoadLibraryA(lp_lib_file_name: *const u8) -> isize;
                fn GetProcAddress(
                    h_module: isize,
                    lp_proc_name: *const u8,
                ) -> *const core::ffi::c_void;
                fn FreeLibrary(h_lib_module: isize) -> i32;
            }
            let hmod = LoadLibraryA(b"winmm.dll\0".as_ptr());
            if hmod == 0 {
                return Self {
                    end_fn: None,
                    hmod: 0,
                };
            }
            let begin_ptr = GetProcAddress(hmod, b"timeBeginPeriod\0".as_ptr());
            let end_ptr = GetProcAddress(hmod, b"timeEndPeriod\0".as_ptr());
            if begin_ptr.is_null() || end_ptr.is_null() {
                let _ = FreeLibrary(hmod);
                return Self {
                    end_fn: None,
                    hmod: 0,
                };
            }
            let begin_fn: unsafe extern "system" fn(u32) -> u32 = std::mem::transmute(begin_ptr);
            let end_fn: unsafe extern "system" fn(u32) -> u32 = std::mem::transmute(end_ptr);
            if begin_fn(1) == 0 {
                Self {
                    end_fn: Some(end_fn),
                    hmod,
                }
            } else {
                let _ = FreeLibrary(hmod);
                Self {
                    end_fn: None,
                    hmod: 0,
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self {}
        }
    }
}

impl Drop for WinTimerPeriodGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        unsafe {
            #[link(name = "kernel32")]
            extern "system" {
                fn FreeLibrary(h_lib_module: isize) -> i32;
            }
            if let Some(end_fn) = self.end_fn.take() {
                let _ = end_fn(1);
            }
            if self.hmod != 0 {
                let _ = FreeLibrary(self.hmod);
                self.hmod = 0;
            }
        }
    }
}

/// Connects to the target Host and blocks the current thread running the `winit` remote viewport.
pub fn run_viewer_session(config: ViewerSessionConfig) -> anyhow::Result<()> {
    let _timer_guard = WinTimerPeriodGuard::activate_1ms();
    let display_label = format_peer_display_label(&config.peer_alias, &config.target);
    let fps = match config.fps {
        30 | 60 | 90 | 120 => config.fps,
        _ => 0,
    };
    let bitrate_mbps = if config.bitrate_mbps == 0 {
        0
    } else {
        config.bitrate_mbps.clamp(1, 1000)
    };
    let plan_fps = if fps == 0 { 60 } else { fps };
    let fluid_motion = config.fluid_motion;
    let local_hw_yuv444 = ScreenDecoder::hevc_444_available();
    let effective_yuv444 = config.yuv444 && local_hw_yuv444;
    let (init_negotiator, codec_note) = CodecNegotiator::from_capabilities_with_av1(
        config.codec,
        ScreenDecoder::av1_available(),
        ScreenDecoder::hevc_available(),
        is_hardware_decoding_allowed(),
    );
    if let Some(ref note) = codec_note {
        tracing::warn!("{note}");
    }
    let startup_note = if config.yuv444 && !local_hw_yuv444 {
        let why = ScreenDecoder::hw_yuv444_unavailable_reason();
        tracing::warn!("Viewer lacks hardware HEVC 4:4:4 decode ({why}); staying on 4:2:0");
        Some(
            codec_note
                .unwrap_or_else(|| format!("告警: 无法开启 4:4:4 原画（{why}），已保持硬件加速")),
        )
    } else {
        codec_note
    };
    let shared_negotiator = Arc::new(Mutex::new(init_negotiator));

    let (event_loop, proxy) = build_viewport_loop()?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let relay_clean = config
        .relay_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let mut requested_caps = CAP_DEFAULT_INTERACTIVE
        | CAP_YUV444_NEGOTIATION
        | CAP_P2P_UDP_PUNCH
        | CAP_AUDIO_CONTROL
        | CAP_DRAG_DROP_FILES
        | CAP_REMOTE_TERMINAL
        | CAP_PRIVACY_SCREEN
        | CAP_VIEW_ONLY_CONTROL
        | CAP_FILE_RESUME
        | CAP_INTRA_REFRESH
        | CAP_AV1_CODEC
        | CAP_VIDEO_PAUSE
        | CAP_CLIPBOARD_LAZY
        | CAP_VIDEO_PIPELINE_WATCHDOG_V2;
    if local_hw_yuv444 {
        requested_caps |= CAP_VIEWER_HW_YUV444_DEC;
    }

    // Initial connection (fail-fast if target/passcode is wrong on first connect; transparent
    // one-shot fallback to legacy identity when connecting to an un-upgraded <= v0.2.119 Host).
    let (first_session, first_plan, first_monitor, first_used_legacy) = rt.block_on(async {
        dial_viewer_with_legacy_fallback(
            &config,
            relay_clean.as_deref(),
            requested_caps,
            fps,
            bitrate_mbps,
            plan_fps,
            effective_yuv444,
            fluid_motion,
            &shared_negotiator,
        )
        .await
    })?;

    let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
    let input_rx_shared = Arc::new(tokio::sync::Mutex::new(input_rx));
    let (file_tx, mut file_rx) = tokio::sync::mpsc::unbounded_channel::<DroppedFileBatch>();
    let (size_tx, mut size_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u32)>();
    let (action_tx, mut action_rx) = tokio::sync::mpsc::unbounded_channel::<ViewportAction>();
    let latest_frame = LatestFrameQueue::default();
    let fast_move: FastMoveSlot = Arc::new(std::sync::RwLock::new(None));
    let init_w = first_session.desktop_width;
    let init_h = first_session.desktop_height;
    let title = format!("AetherDesk v{} - {display_label}", env!("CARGO_PKG_VERSION"));
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_net = shutdown_flag.clone();
    let active_conn_for_exit: Arc<Mutex<Option<QuicConnection>>> = Arc::new(Mutex::new(None));
    let active_conn_net = active_conn_for_exit.clone();
    let fatal_host_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let fatal_host_error_net = fatal_host_error.clone();

    let initial_scale = config.scale;
    let peer_label_net = display_label.clone();
    let proxy_net = SessionEventTarget::Direct(proxy.clone());
    let latest_net = latest_frame.clone();
    let fast_net = fast_move.clone();
    let initial_note = startup_note;
    let neg_net = shared_negotiator.clone();
    let session_active_flag = Arc::new(AtomicBool::new(true));
    let clipboard_sync_flag = Arc::new(AtomicBool::new(true));
    let clipboard_hub = ClipboardHub::new(
        rt.handle().clone(),
        clipboard_sync_flag.clone(),
        proxy.clone(),
    );
    let clipboard_hub_net = clipboard_hub.clone();
    let net_handle = rt.spawn(async move {
        let mut cur_res = config.resolution;
        let mut cur_scale = config.scale;
        let mut cur_monitor = first_monitor;
        let mut cur_audio_muted = !config.audio_enabled;
        let mut use_legacy_viewer_identity = first_used_legacy;
        let mut first_bundle = Some((first_session, first_plan));
        let mut reconnect_kind = ReconnectReason::HostUpdating;
        let mut attempt: u32 = 0;

        while !shutdown_net.load(Ordering::Relaxed) {
            let (session, initial_plan, was_reconnected) = if let Some((s, p)) = first_bundle.take() {
                attempt = 0;
                (s, p, false)
            } else {
                attempt += 1;
                let max_attempts: u32 = match reconnect_kind {
                    ReconnectReason::HostUpdating => 18,
                    ReconnectReason::NetworkInterrupted => 12,
                    ReconnectReason::None => 0,
                };
                if attempt > max_attempts {
                    let msg = match reconnect_kind {
                        ReconnectReason::HostUpdating => {
                            "被控端更新重启重连超时，请关闭窗口后重新发起连接"
                        }
                        _ => "网络持续中断，自动重连超时，请重新发起连接",
                    };
                    let _ = proxy_net.send_event(ViewportEvent::SetOverlayStatus(Some(msg.into())));
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        _ = action_rx.recv() => {}
                    }
                    let _ = proxy_net.send_event(ViewportEvent::CloseSession);
                    break;
                }
                let backoff = if attempt == 1 {
                    // Phase 2.5 (02-§5): the very first reconnect attempt used to wait a fixed
                    // 1000 ms before trying again. The common case is a brief network blip that
                    // has already cleared by the time we notice, so most reconnects only need
                    // this first attempt to succeed -- waiting a full second before even trying
                    // wastes ~0.8-0.9 s on the critical path. 0-200 ms jitter (instead of, say, a
                    // fixed 100 ms) also avoids a fleet of Viewers all reconnecting to the same
                    // Host/relay in lockstep after a shared outage; subsequent attempts can stay
                    // on the fixed schedule below since this one jittered offset already
                    // desynchronizes their absolute timing.
                    use rand::Rng;
                    Duration::from_millis(rand::rngs::OsRng.gen_range(0..=200))
                } else if attempt <= 8 {
                    Duration::from_millis(1000)
                } else {
                    Duration::from_millis(1600)
                };
                let banner = match reconnect_kind {
                    ReconnectReason::HostUpdating => format!(
                        "被控端正在应用更新并重启，正在自动恢复连接 ({attempt}/{max_attempts})..."
                    ),
                    _ => format!(
                        "网络连接波动，正在自动恢复远控会话 ({attempt}/{max_attempts})..."
                    ),
                };
                let _ = proxy_net.send_event(ViewportEvent::SetOverlayStatus(Some(banner)));

                // Interruptible backoff: clicking Close/Disconnect cancels reconnect in 0 ms!
                let mut user_cancelled = false;
                let sleep_until = tokio::time::sleep(backoff);
                tokio::pin!(sleep_until);
                loop {
                    tokio::select! {
                        _ = &mut sleep_until => break,
                        maybe_act = action_rx.recv() => {
                            match maybe_act {
                                None | Some(ViewportAction::Disconnect) => {
                                    user_cancelled = true;
                                    break;
                                }
                                Some(ViewportAction::SetResolution(r)) => cur_res = r,
                                Some(ViewportAction::ScaleChanged(sc)) => cur_scale = sc,
                                Some(ViewportAction::ToggleAudioMute) => {
                                    cur_audio_muted = !cur_audio_muted;
                                }
                                Some(_) => {}
                            }
                        }
                    }
                }
                if user_cancelled || shutdown_net.load(Ordering::Relaxed) {
                    shutdown_net.store(true, Ordering::Relaxed);
                    let _ = proxy_net.send_event(ViewportEvent::CloseSession);
                    break;
                }

                // Interruptible dial bounded to 12s per attempt so custom-relay probe, signal
                // resolve, online(), QUIC connect, and SPAKE2+/Ed25519 handshake complete cleanly.
                let dial_res = cur_res;
                let dial_mon = cur_monitor;
                let dial_muted = cur_audio_muted;
                let dial_legacy = use_legacy_viewer_identity;
                let dial_fut = dial_reconnect_once(
                    &config,
                    relay_clean.as_deref(),
                    requested_caps,
                    dial_res,
                    dial_mon,
                    dial_muted,
                    dial_legacy,
                    fps,
                    bitrate_mbps,
                    plan_fps,
                    effective_yuv444,
                    fluid_motion,
                    &neg_net,
                );
                let dial_timed = tokio::time::timeout(Duration::from_millis(12_000), dial_fut);
                tokio::pin!(dial_timed);
                let dial_outcome = loop {
                    tokio::select! {
                        res = &mut dial_timed => break Some(res),
                        maybe_act = action_rx.recv() => {
                            match maybe_act {
                                None | Some(ViewportAction::Disconnect) => {
                                    user_cancelled = true;
                                    break None;
                                }
                                Some(ViewportAction::SetResolution(r)) => cur_res = r,
                                Some(ViewportAction::ScaleChanged(sc)) => cur_scale = sc,
                                Some(ViewportAction::ToggleAudioMute) => {
                                    cur_audio_muted = !cur_audio_muted;
                                }
                                Some(_) => {}
                            }
                        }
                    }
                };
                if user_cancelled || shutdown_net.load(Ordering::Relaxed) {
                    shutdown_net.store(true, Ordering::Relaxed);
                    let _ = proxy_net.send_event(ViewportEvent::CloseSession);
                    break;
                }
                match dial_outcome {
                    Some(Ok(Ok((s, p, eff_mon)))) => {
                        cur_monitor = eff_mon;
                        attempt = 0;
                        let _ = proxy_net.send_event(ViewportEvent::SetOverlayStatus(None));
                        (s, p, true)
                    }
                    Some(Ok(Err(err))) => {
                        let err_str = format!("{err:#}");
                        tracing::warn!(
                            "auto-reconnect attempt {attempt}/{max_attempts} failed: {err_str}"
                        );
                        if !use_legacy_viewer_identity && err_str.contains("TLS identity mismatch")
                        {
                            use_legacy_viewer_identity = true;
                            attempt = attempt.saturating_sub(1);
                            continue;
                        }
                        let fatal_auth =
                            err_str.contains(aether_proto::AUTH_REJECT_INVALID_PASSCODE)
                                || err_str.contains(aether_proto::AUTH_REJECT_INVALID_DUAL_PASSCODE)
                                || err_str.contains(aether_proto::AUTH_REJECT_MANUAL_DECLINED)
                                || err_str.contains(aether_proto::AUTH_REJECT_MANUAL_TIMEOUT);
                        if fatal_auth {
                            let _ = proxy_net.send_event(ViewportEvent::SetOverlayStatus(Some(
                                "重连失败：对方连接密码已变更或拒绝本次连接，请重新发起连接"
                                    .into(),
                            )));
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                                _ = action_rx.recv() => {}
                            }
                            let _ = proxy_net.send_event(ViewportEvent::CloseSession);
                            break;
                        }
                        continue;
                    }
                    Some(Err(_)) => {
                        tracing::warn!(
                            "auto-reconnect attempt {attempt}/{max_attempts} timed out after 12s"
                        );
                        continue;
                    }
                    None => break,
                }
            };

            *active_conn_net.lock() = Some(session.conn.clone());
            let exit_state = run_viewer_streams(
                session,
                proxy_net.clone(),
                input_rx_shared.clone(),
                &mut file_rx,
                &mut size_rx,
                &mut action_rx,
                ViewerStreamConfig {
                    resolution: cur_res,
                    initial_scale: cur_scale,
                    yuv444: effective_yuv444,
                    local_hw_yuv444,
                    negotiator: neg_net.clone(),
                    initial_audio_muted: cur_audio_muted,
                    start_monitor: cur_monitor,
                    initial_note: if !was_reconnected {
                        initial_note.clone()
                    } else if reconnect_kind == ReconnectReason::HostUpdating {
                        Some("被控端已完成更新，连接已自动恢复".into())
                    } else {
                        Some("网络波动已恢复，远控连接已自动重连".into())
                    },
                    fps,
                    bitrate_mbps,
                    fluid_motion,
                    initial_plan,
                    latest_frame: latest_net.clone(),
                    fast_move: fast_net.clone(),
                    session_active: session_active_flag.clone(),
                    clipboard_sync_enabled: clipboard_sync_flag.clone(),
                    session_id: 1,
                    clipboard_hub: clipboard_hub_net.clone(),
                    peer_label: peer_label_net.clone(),
                },
            )
            .await;
            *active_conn_net.lock() = None;

            cur_res = exit_state.resolution;
            cur_scale = exit_state.scale;
            cur_monitor = exit_state.monitor;
            cur_audio_muted = exit_state.audio_muted;
            reconnect_kind = exit_state.reconnect_reason;
            if let Some(err_msg) = exit_state.fatal_host_error {
                *fatal_host_error_net.lock() = Some(err_msg);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(2800)) => {}
                    _ = action_rx.recv() => {}
                }
            }
            if reconnect_kind == ReconnectReason::None || shutdown_net.load(Ordering::Relaxed) {
                let _ = proxy_net.send_event(ViewportEvent::CloseSession);
                break;
            }
        }
    });

    let res = run_viewport_blocking(
        event_loop,
        title,
        init_w,
        init_h,
        ViewportSinks {
            input: input_tx,
            dropped_files: Some(file_tx),
            surface_size: Some(size_tx),
            actions: Some(action_tx),
            initial_scale,
            latest_frame: Some(latest_frame),
            proxy: Some(proxy),
            fast_move,
        },
    );
    shutdown_flag.store(true, Ordering::Relaxed);
    if let Some(conn) = active_conn_for_exit.lock().take() {
        conn.close(1u32.into(), b"viewer closed");
    }
    net_handle.abort();
    if res.is_ok() {
        if let Some(host_err) = fatal_host_error.lock().take() {
            return Err(anyhow::anyhow!("{host_err}"));
        }
    }
    res
}

#[allow(clippy::too_many_arguments)]
async fn dial_viewer_with_legacy_fallback(
    config: &ViewerSessionConfig,
    relay_clean: Option<&str>,
    requested_caps: u32,
    fps: u8,
    bitrate_mbps: u32,
    plan_fps: u8,
    effective_yuv444: bool,
    fluid_motion: bool,
    shared_negotiator: &Arc<Mutex<CodecNegotiator>>,
) -> anyhow::Result<(ViewerSession, StreamPlan, u8, bool)> {
    let dial_once = |use_legacy: bool| {
        let identity = config.identity.clone();
        let signal_url = config.signal_url.clone();
        let relay_url = relay_clean.map(ToOwned::to_owned);
        let target = config.target.clone();
        let passcode = config.passcode.clone();
        let neg = shared_negotiator.clone();
        let resolution = config.resolution;
        let initial_monitor = config.initial_monitor;
        let audio_enabled = config.audio_enabled;
        async move {
            // Phase 3 T3: coarse handshake timing baseline, mirroring the Host-side instrument
            // in `presenter.rs`/`main.rs` (aggregate per phase rather than a full per-sub-stage
            // breakdown of `connect_resolved`'s internals -- see that comment for why).
            let dial_started_at = Instant::now();
            // Phase 3 L8 (07-phase3-design doc §2.2 V-A): resolving the dial target (signal
            // server round trip, or LAN broadcast / local cache fallback) has no dependency on
            // the freshly-bound endpoint, so run it concurrently with `bind_viewer` instead of
            // after it. `shared_signal_client` returns the same cached client `bind_viewer` will
            // also end up using internally (keyed by URL), so this does not open a second
            // connection pool to the signal server.
            let signal = match signal_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(url) => Some(aether_net::shared_signal_client(url)?),
                None => None,
            };
            let peer_store = aether_net::KnownPeerStore::default();
            let (node_res, target_res) = tokio::join!(
                async move {
                    if use_legacy {
                        AetherNode::bind_viewer_legacy_identity(identity, signal_url, relay_url)
                            .await
                    } else {
                        AetherNode::bind_viewer(identity, signal_url, relay_url).await
                    }
                },
                AetherNode::resolve_viewer_target(signal, &peer_store, &target),
            );
            let bind_resolve_ms = dial_started_at.elapsed().as_millis() as u64;
            let node = node_res?;
            let resolved_target = match target_res {
                Ok(t) => t,
                Err(err) => {
                    node.shutdown().await;
                    return Err(err);
                }
            };
            let connect_started_at = Instant::now();
            let mut s = match node
                .connect_resolved(resolved_target, &passcode, requested_caps)
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    node.shutdown().await;
                    return Err(err);
                }
            };
            tracing::info!(
                target: "aether_viewer::handshake_timing",
                bind_resolve_ms,
                connect_ms = connect_started_at.elapsed().as_millis() as u64,
                total_ms = dial_started_at.elapsed().as_millis() as u64,
                use_legacy,
                "handshake timing: authenticated session established"
            );
            let mut start_tier = neg.lock().active_tier();
            if start_tier.uses_av1() && (s.granted_caps & CAP_AV1_CODEC) == 0 {
                // Connecting to an older Host without AV1 capability -> smoothly step down to HEVC.
                let _ = neg.lock().on_host_reported_tier(
                    CodecTier::HevcHardware,
                    "host does not advertise CAP_AV1_CODEC",
                );
                start_tier = neg.lock().active_tier();
            }
            let est_window = estimate_initial_viewport_size(s.desktop_width, s.desktop_height);
            let plan = plan_for_tier(
                resolution,
                (s.desktop_width, s.desktop_height),
                est_window,
                plan_fps,
                start_tier,
            );
            let setup_res: anyhow::Result<u8> = async {
                if (s.granted_caps & CAP_AV1_CODEC) != 0 && start_tier.uses_av1() {
                    s.send_control(&ControlMessage::ConfigureAv1 { enabled: true })
                        .await?;
                }
                if (s.granted_caps & CAP_CODEC_NEGOTIATION) != 0
                    && start_tier > CodecTier::HevcHardware
                {
                    s.send_control(&ControlMessage::RequestCodecTier {
                        tier: start_tier.to_u8(),
                        reason: format!("viewer startup tier {}", start_tier.short_label()),
                    })
                    .await?;
                }
                for msg in stream_control_messages_with_policy(
                    plan,
                    fps,
                    bitrate_mbps,
                    effective_yuv444,
                    start_tier.uses_hevc() || start_tier.uses_av1(),
                    fluid_motion,
                ) {
                    if start_tier.clamps_to_1080p()
                        && matches!(msg, ControlMessage::SetVirtualDisplayMode { .. })
                    {
                        continue;
                    }
                    s.send_control(&msg).await?;
                }
                let mon_total = s.monitor_count.max(1);
                let start_mon = if mon_total > 1 {
                    initial_monitor % mon_total
                } else {
                    0
                };
                if start_mon > 0 {
                    s.send_control(&ControlMessage::SwitchMonitor {
                        monitor_index: start_mon,
                    })
                    .await?;
                }
                if !audio_enabled && (s.granted_caps & CAP_AUDIO_CONTROL) != 0 {
                    let _ = s
                        .send_control(&ControlMessage::SetAudioMuted { muted: true })
                        .await;
                }
                Ok(start_mon)
            }
            .await;
            match setup_res {
                Ok(start_mon) => Ok((s, plan, start_mon)),
                Err(err) => {
                    node.shutdown().await;
                    Err(err)
                }
            }
        }
    };
    let is_transient_handshake_timeout = |msg: &str| {
        let lower = msg.to_ascii_lowercase();
        lower.contains("dual pake timeout")
            || lower.contains("pake timeout")
            || lower.contains("hello timeout")
            || lower.contains("accept_bi timeout")
            || lower.contains("challenge timeout")
            || lower.contains("timed out waiting for host")
    };
    match dial_once(false).await {
        Ok((s, plan, mon)) => Ok((s, plan, mon, false)),
        Err(err) if format!("{err:#}").contains("TLS identity mismatch") => {
            tracing::info!(
                "peer rejected ephemeral viewer transport key (legacy <=v0.2.119 Host); retrying with persistent identity"
            );
            let (s, plan, mon) = dial_once(true).await?;
            Ok((s, plan, mon, true))
        }
        Err(err) if is_transient_handshake_timeout(&format!("{err:#}")) => {
            tracing::warn!(
                "transient handshake timeout ({err:#}); retrying connection once automatically"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
            let (s, plan, mon) = dial_once(false).await?;
            Ok((s, plan, mon, false))
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_reconnect_once(
    config: &ViewerSessionConfig,
    relay_clean: Option<&str>,
    requested_caps: u32,
    dial_res: StreamResolution,
    dial_mon: u8,
    dial_muted: bool,
    dial_legacy: bool,
    fps: u8,
    bitrate_mbps: u32,
    plan_fps: u8,
    effective_yuv444: bool,
    fluid_motion: bool,
    neg_net: &Arc<Mutex<CodecNegotiator>>,
) -> anyhow::Result<(ViewerSession, StreamPlan, u8)> {
    // Phase 3 T3: see the matching comment in `dial_viewer_with_legacy_fallback`.
    let dial_started_at = Instant::now();
    let relay_owned = relay_clean.map(ToOwned::to_owned);
    // Phase 3 L8: see the matching comment in `dial_viewer_with_legacy_fallback` -- run target
    // resolution concurrently with (re-)binding the endpoint instead of after it.
    let signal = match config
        .signal_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(url) => Some(aether_net::shared_signal_client(url)?),
        None => None,
    };
    let peer_store = aether_net::KnownPeerStore::default();
    let identity = config.identity.clone();
    let signal_url = config.signal_url.clone();
    let (node_res, target_res) = tokio::join!(
        async move {
            if dial_legacy {
                AetherNode::bind_viewer_legacy_identity(identity, signal_url, relay_owned).await
            } else {
                AetherNode::bind_viewer(identity, signal_url, relay_owned).await
            }
        },
        AetherNode::resolve_viewer_target(signal, &peer_store, &config.target),
    );
    let node = node_res?;
    let bind_resolve_ms = dial_started_at.elapsed().as_millis() as u64;
    let resolved_target = match target_res {
        Ok(t) => t,
        Err(err) => {
            node.shutdown().await;
            return Err(err);
        }
    };
    let connect_started_at = Instant::now();
    let mut s = match node
        .connect_resolved(resolved_target, &config.passcode, requested_caps)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            node.shutdown().await;
            return Err(err);
        }
    };
    tracing::info!(
        target: "aether_viewer::handshake_timing",
        bind_resolve_ms,
        connect_ms = connect_started_at.elapsed().as_millis() as u64,
        total_ms = dial_started_at.elapsed().as_millis() as u64,
        dial_legacy,
        "handshake timing: authenticated reconnect session established"
    );
    let mut cur_tier = neg_net.lock().active_tier();
    if cur_tier.uses_av1() && (s.granted_caps & CAP_AV1_CODEC) == 0 {
        let _ = neg_net.lock().on_host_reported_tier(
            CodecTier::HevcHardware,
            "host does not advertise CAP_AV1_CODEC",
        );
        cur_tier = neg_net.lock().active_tier();
    }
    let plan = plan_for_tier(
        dial_res,
        (s.desktop_width, s.desktop_height),
        None,
        plan_fps,
        cur_tier,
    );
    let setup_res: anyhow::Result<u8> = async {
        if (s.granted_caps & CAP_AV1_CODEC) != 0 && cur_tier.uses_av1() {
            s.send_control(&ControlMessage::ConfigureAv1 { enabled: true })
                .await?;
        }
        if (s.granted_caps & CAP_CODEC_NEGOTIATION) != 0 && cur_tier > CodecTier::HevcHardware {
            s.send_control(&ControlMessage::RequestCodecTier {
                tier: cur_tier.to_u8(),
                reason: format!("viewer reconnect tier {}", cur_tier.short_label()),
            })
            .await?;
        }
        for msg in stream_control_messages_with_policy(
            plan,
            fps,
            bitrate_mbps,
            effective_yuv444,
            cur_tier.uses_hevc() || cur_tier.uses_av1(),
            fluid_motion,
        ) {
            if cur_tier.clamps_to_1080p()
                && matches!(msg, ControlMessage::SetVirtualDisplayMode { .. })
            {
                continue;
            }
            s.send_control(&msg).await?;
        }
        let mon_total = s.monitor_count.max(1);
        let eff_mon = dial_mon % mon_total;
        if eff_mon > 0 {
            s.send_control(&ControlMessage::SwitchMonitor {
                monitor_index: eff_mon,
            })
            .await?;
        }
        if dial_muted && (s.granted_caps & CAP_AUDIO_CONTROL) != 0 {
            let _ = s
                .send_control(&ControlMessage::SetAudioMuted { muted: true })
                .await;
        }
        Ok(eff_mon)
    }
    .await;
    match setup_res {
        Ok(eff_mon) => Ok((s, plan, eff_mon)),
        Err(err) => {
            node.shutdown().await;
            Err(err)
        }
    }
}

#[derive(Clone)]
enum SessionEventTarget {
    Direct(ViewportProxy),
    Multiplexed {
        session_id: u64,
        hub: Arc<MultiSessionHub>,
    },
}

impl SessionEventTarget {
    fn send_event(&self, event: ViewportEvent) -> Result<(), ()> {
        match self {
            Self::Direct(proxy) => proxy.send_event(event).map_err(|_| ()),
            Self::Multiplexed { session_id, hub } => {
                hub.route_session_event(*session_id, event);
                Ok(())
            }
        }
    }
}

struct SessionUiCache {
    desktop_size: (u32, u32),
    toolbar: Option<ViewportEvent>,
    hud: Option<ViewportEvent>,
    overlay_status: Option<String>,
    dir_listing: Option<ViewportEvent>,
    file_status: Option<String>,
    cursor_visible: bool,
}

struct HostedSession {
    session_id: u64,
    target: String,
    target_key: String,
    short_code: String,
    alias: String,
    display_label: String,
    title_prefix: String,
    status_text: String,
    signal_level: u8,
    warn: bool,
    reconnecting: bool,
    input_tx: UnboundedSender<InputEvent>,
    file_tx: UnboundedSender<DroppedFileBatch>,
    size_tx: UnboundedSender<(u32, u32)>,
    action_tx: UnboundedSender<ViewportAction>,
    latest_frame: LatestFrameQueue,
    fast_move: FastMoveSlot,
    active_conn: Arc<Mutex<Option<QuicConnection>>>,
    shutdown_flag: Arc<AtomicBool>,
    session_active: Arc<AtomicBool>,
    task_handle: Option<tokio::task::JoinHandle<()>>,
    cache: SessionUiCache,
}

impl HostedSession {
    fn to_tab_info(&self, is_active: bool) -> SessionTabInfo {
        SessionTabInfo {
            session_id: self.session_id,
            display_label: self.display_label.clone(),
            short_code: self.short_code.clone(),
            alias: self.alias.clone(),
            status_text: self.status_text.clone(),
            signal_level: self.signal_level,
            warn: self.warn,
            is_active,
        }
    }
}

struct MultiSessionHub {
    proxy: ViewportProxy,
    ui_fast_move: FastMoveSlot,
    active_session_id: AtomicU64,
    active_input_tx: parking_lot::RwLock<Option<UnboundedSender<InputEvent>>>,
    window_focused: AtomicBool,
    clipboard_sync_enabled: Arc<AtomicBool>,
    clipboard_hub: Arc<ClipboardHub>,
    last_surface_size: Mutex<Option<(u32, u32)>>,
    shutting_down: AtomicBool,
    sessions: Mutex<Vec<HostedSession>>,
    on_lifecycle: Arc<dyn Fn(MultiViewerLifecycleEvent) + Send + Sync>,
}

impl MultiSessionHub {
    fn new(
        rt_handle: tokio::runtime::Handle,
        proxy: ViewportProxy,
        ui_fast_move: FastMoveSlot,
        on_lifecycle: Arc<dyn Fn(MultiViewerLifecycleEvent) + Send + Sync>,
    ) -> Self {
        let clipboard_sync_enabled = Arc::new(AtomicBool::new(true));
        let clipboard_hub =
            ClipboardHub::new(rt_handle, clipboard_sync_enabled.clone(), proxy.clone());
        Self {
            proxy,
            ui_fast_move,
            active_session_id: AtomicU64::new(0),
            active_input_tx: parking_lot::RwLock::new(None),
            window_focused: AtomicBool::new(true),
            clipboard_sync_enabled,
            clipboard_hub,
            last_surface_size: Mutex::new(None),
            shutting_down: AtomicBool::new(false),
            sessions: Mutex::new(Vec::new()),
            on_lifecycle,
        }
    }

    fn push_session_tabs(&self) {
        let active_id = self.active_session_id.load(Ordering::Acquire);
        let (tabs, active_peer_label, active_title_prefix) = {
            let guard = self.sessions.lock();
            let tabs: Vec<SessionTabInfo> = guard
                .iter()
                .map(|s| s.to_tab_info(s.session_id == active_id))
                .collect();
            let active_slot = guard
                .iter()
                .find(|s| s.session_id == active_id)
                .or_else(|| guard.first());
            let (peer_lbl, title_pref) = active_slot
                .map(|s| (s.display_label.clone(), s.title_prefix.clone()))
                .unwrap_or_default();
            (tabs, peer_lbl, title_pref)
        };
        let _ = self.proxy.send_event(ViewportEvent::UpdateSessionTabs {
            sessions: tabs,
            active_peer_label,
            active_title_prefix,
        });
    }

    fn route_session_event(&self, session_id: u64, mut event: ViewportEvent) {
        if matches!(event, ViewportEvent::CloseSession) {
            // Individual session teardown is coordinated by `on_session_finished` so closing one
            // device never closes the shared window while other devices remain connected.
            return;
        }
        if matches!(event, ViewportEvent::FrameAvailable) {
            if self.active_session_id.load(Ordering::Acquire) == session_id {
                let _ = self.proxy.send_event(ViewportEvent::FrameAvailable);
            }
            return;
        }
        if let ViewportEvent::OpenTerminalWindow(ref mut spec) = event {
            // Stamp the exact owning Host session ID so terminals stay strictly isolated per Host.
            spec.session_id = session_id;
        }
        if let ViewportEvent::UpdateHostTerminalShells {
            session_id: ref mut sid,
            ..
        } = event
        {
            *sid = session_id;
        }
        if matches!(
            event,
            ViewportEvent::OpenTerminalWindow(_)
                | ViewportEvent::TerminalOutput { .. }
                | ViewportEvent::UpdateHostTerminalShells { .. }
                | ViewportEvent::TerminalExited { .. }
                | ViewportEvent::TerminalError { .. }
                | ViewportEvent::CloseSessionTerminals { .. }
                | ViewportEvent::SetRemoteClipboardHint(_)
        ) {
            // Embedded terminal buffers & per-Host shell catalogs stay isolated per Host session.
            let _ = self.proxy.send_event(event);
            return;
        }

        let mut tabs_changed = false;
        let mut is_active_now = false;
        {
            let mut guard = self.sessions.lock();
            if let Some(slot) = guard.iter_mut().find(|s| s.session_id == session_id) {
                match &event {
                    ViewportEvent::UpdateToolbarState { .. } => {
                        slot.cache.toolbar = Some(event.clone());
                    }
                    ViewportEvent::UpdateHudTelemetry {
                        pill_text,
                        warn,
                        details,
                        ..
                    } => {
                        slot.cache.hud = Some(event.clone());
                        if slot.status_text != *pill_text
                            || slot.signal_level != details.signal_level
                            || slot.warn != *warn
                            || slot.reconnecting
                        {
                            slot.status_text = pill_text.clone();
                            slot.signal_level = details.signal_level;
                            slot.warn = *warn;
                            slot.reconnecting = false;
                            tabs_changed = guard.len() > 1;
                        }
                    }
                    ViewportEvent::SetOverlayStatus(banner) => {
                        slot.cache.overlay_status = banner.clone();
                        if banner.is_some() {
                            slot.reconnecting = true;
                            slot.status_text = "重连中...".into();
                            slot.signal_level = 0;
                            slot.warn = true;
                            tabs_changed = true;
                        }
                    }
                    ViewportEvent::UpdateRemoteDesktopSize { width, height } => {
                        slot.cache.desktop_size = ((*width).max(2), (*height).max(2));
                    }
                    ViewportEvent::UpdateCursorPos { visible, .. } => {
                        slot.cache.cursor_visible = *visible;
                    }
                    ViewportEvent::RemoteDirListing { .. } => {
                        slot.cache.dir_listing = Some(event.clone());
                    }
                    ViewportEvent::FileTransferStatus(msg) => {
                        slot.cache.file_status = Some(msg.clone());
                    }
                    _ => {}
                }
                is_active_now = self.active_session_id.load(Ordering::Acquire) == session_id;
            }
        }
        if is_active_now {
            let _ = self.proxy.send_event(event);
        }
        if tabs_changed {
            self.push_session_tabs();
        }
    }

    fn activate_session(&self, target_id: u64, bring_to_front: bool) {
        let prev_id = self.active_session_id.load(Ordering::Acquire);
        let mut prev_action_tx: Option<UnboundedSender<ViewportAction>> = None;
        let mut next_action_tx: Option<UnboundedSender<ViewportAction>> = None;
        let mut next_size_tx: Option<UnboundedSender<(u32, u32)>> = None;
        let mut next_input_tx: Option<UnboundedSender<InputEvent>> = None;
        let mut next_fast_move: Option<FastMoveSlot> = None;
        let mut activate_ev: Option<ViewportEvent> = None;

        {
            let guard = self.sessions.lock();
            if !guard.iter().any(|s| s.session_id == target_id) {
                return;
            }
            if prev_id != target_id {
                if let Some(prev) = guard.iter().find(|s| s.session_id == prev_id) {
                    prev.session_active.store(false, Ordering::Release);
                    prev_action_tx = Some(prev.action_tx.clone());
                }
            }
            if let Some(next) = guard.iter().find(|s| s.session_id == target_id) {
                next.session_active.store(true, Ordering::Release);
                next_action_tx = Some(next.action_tx.clone());
                next_size_tx = Some(next.size_tx.clone());
                next_input_tx = Some(next.input_tx.clone());
                next_fast_move = Some(next.fast_move.clone());
                if prev_id != 0 && prev_id != target_id {
                    let mut cached_toolbar = next.cache.toolbar.clone();
                    if let Some(ViewportEvent::UpdateToolbarState {
                        ref mut clipboard_sync_enabled,
                        ..
                    }) = cached_toolbar
                    {
                        *clipboard_sync_enabled =
                            self.clipboard_sync_enabled.load(Ordering::Acquire);
                    }
                    activate_ev = Some(ViewportEvent::ActivateSession {
                        session_id: target_id,
                        peer_label: next.display_label.clone(),
                        title_prefix: next.title_prefix.clone(),
                        desktop_size: next.cache.desktop_size,
                        latest_frame: next.latest_frame.clone(),
                        toolbar: cached_toolbar.map(Box::new),
                        hud: next.cache.hud.clone().map(Box::new),
                        overlay_status: next.cache.overlay_status.clone(),
                        dir_listing: next.cache.dir_listing.clone().map(Box::new),
                        file_status: next.cache.file_status.clone(),
                        cursor_visible: next.cache.cursor_visible,
                    });
                }
            }
            self.active_session_id.store(target_id, Ordering::Release);
        }

        self.clipboard_hub.on_active_session_changed(target_id);

        if let Some(in_tx) = next_input_tx {
            *self.active_input_tx.write() = Some(in_tx);
        }
        if let Some(target_fm) = next_fast_move {
            *self
                .ui_fast_move
                .write()
                .unwrap_or_else(|p| p.into_inner()) = Some(Box::new(move |x, y| {
                if let Some(f) = target_fm
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                {
                    f(x, y);
                }
            }));
        }
        if let Some(prev_tx) = prev_action_tx {
            let _ = prev_tx.send(ViewportAction::SetSessionActive(false));
        }
        if let Some(ev) = activate_ev {
            let _ = self.proxy.send_event(ev);
        }
        if let Some(next_tx) = next_action_tx {
            if prev_id != 0 && prev_id != target_id {
                let _ = next_tx.send(ViewportAction::SetSessionActive(true));
                if self.window_focused.load(Ordering::Relaxed) {
                    let _ = next_tx.send(ViewportAction::WindowFocused);
                }
            }
        }
        if prev_id != 0 && prev_id != target_id {
            if let (Some(sz_tx), Some(sz)) = (next_size_tx, *self.last_surface_size.lock()) {
                let _ = sz_tx.send(sz);
            }
        }
        self.push_session_tabs();
        if bring_to_front && prev_id != 0 {
            let _ = self.proxy.send_event(ViewportEvent::BringToFront);
        }
    }

    fn cycle_next_session(&self) {
        let active_id = self.active_session_id.load(Ordering::Acquire);
        let next_id = {
            let guard = self.sessions.lock();
            if guard.len() <= 1 {
                return;
            }
            let pos = guard
                .iter()
                .position(|s| s.session_id == active_id)
                .unwrap_or(0);
            guard[(pos + 1) % guard.len()].session_id
        };
        self.activate_session(next_id, false);
    }

    fn update_alias(&self, target_key: &str, alias: &str) {
        let mut changed = false;
        {
            let mut guard = self.sessions.lock();
            for slot in guard.iter_mut() {
                if slot.target_key == target_key {
                    let clean_alias = alias.trim().to_string();
                    let next_label = format_peer_display_label(&clean_alias, &slot.target);
                    let next_title =
                        format!("AetherDesk v{} - {next_label}", env!("CARGO_PKG_VERSION"));
                    if slot.alias != clean_alias || slot.display_label != next_label {
                        slot.alias = clean_alias;
                        slot.display_label = next_label;
                        slot.title_prefix = next_title;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.push_session_tabs();
        }
    }

    fn disconnect_session(&self, session_id: u64) {
        let mut action_tx: Option<UnboundedSender<ViewportAction>> = None;
        let mut shutdown_flag: Option<Arc<AtomicBool>> = None;
        let mut next_to_activate: Option<u64> = None;
        {
            let guard = self.sessions.lock();
            if let Some(slot) = guard.iter().find(|s| s.session_id == session_id) {
                action_tx = Some(slot.action_tx.clone());
                shutdown_flag = Some(slot.shutdown_flag.clone());
            }
            if self.active_session_id.load(Ordering::Acquire) == session_id {
                next_to_activate = guard
                    .iter()
                    .find(|s| s.session_id != session_id)
                    .map(|s| s.session_id);
            }
        }
        if let Some(flag) = shutdown_flag {
            flag.store(true, Ordering::Release);
        }
        if let Some(tx) = action_tx {
            let _ = tx.send(ViewportAction::Disconnect);
        }
        if let Some(next_id) = next_to_activate {
            self.activate_session(next_id, false);
        }
    }

    fn disconnect_active_session(&self) {
        let active_id = self.active_session_id.load(Ordering::Acquire);
        if active_id != 0 {
            self.disconnect_session(active_id);
        }
    }

    fn disconnect_all_and_close(&self) {
        self.shutting_down.store(true, Ordering::Release);
        let actions: Vec<(Arc<AtomicBool>, UnboundedSender<ViewportAction>, Arc<Mutex<Option<QuicConnection>>>)> = {
            let guard = self.sessions.lock();
            guard
                .iter()
                .map(|s| {
                    (
                        s.shutdown_flag.clone(),
                        s.action_tx.clone(),
                        s.active_conn.clone(),
                    )
                })
                .collect()
        };
        for (flag, tx, _) in &actions {
            flag.store(true, Ordering::Release);
            let _ = tx.send(ViewportAction::Disconnect);
        }
        let proxy = self.proxy.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            for (_, _, conn_slot) in actions {
                if let Some(conn) = conn_slot.lock().take() {
                    conn.close(1u32.into(), b"viewer closed");
                }
            }
            let _ = proxy.send_event(ViewportEvent::CloseSession);
        });
    }

    fn on_session_finished(&self, session_id: u64, fatal_error: Option<String>) {
        let (removed_target, next_to_activate, is_empty) = {
            let mut guard = self.sessions.lock();
            let removed = guard
                .iter()
                .position(|s| s.session_id == session_id)
                .map(|idx| guard.remove(idx));
            let Some(slot) = removed else {
                return;
            };
            let was_active = self.active_session_id.load(Ordering::Acquire) == session_id;
            let next_id = if was_active {
                guard.first().map(|s| s.session_id)
            } else {
                None
            };
            if guard.is_empty() {
                self.active_session_id.store(0, Ordering::Release);
            }
            (slot.target, next_id, guard.is_empty())
        };

        if let Some(err) = fatal_error {
            (self.on_lifecycle)(MultiViewerLifecycleEvent::SessionFailed {
                session_id,
                target: removed_target,
                error: err,
            });
        } else {
            (self.on_lifecycle)(MultiViewerLifecycleEvent::SessionEnded {
                session_id,
                target: removed_target,
            });
        }

        let _ = self
            .proxy
            .send_event(ViewportEvent::CloseSessionTerminals { session_id });

        if is_empty {
            *self.active_input_tx.write() = None;
            *self
                .ui_fast_move
                .write()
                .unwrap_or_else(|p| p.into_inner()) = None;
            let _ = self.proxy.send_event(ViewportEvent::CloseSession);
        } else if let Some(next_id) = next_to_activate {
            self.activate_session(next_id, false);
        } else {
            self.push_session_tabs();
        }
    }

    fn broadcast_minimized(&self, is_min: bool) {
        let targets: Vec<(LatestFrameQueue, UnboundedSender<ViewportAction>)> = {
            let guard = self.sessions.lock();
            guard
                .iter()
                .map(|s| (s.latest_frame.clone(), s.action_tx.clone()))
                .collect()
        };
        for (q, tx) in targets {
            q.set_minimized(is_min);
            if is_min {
                q.clear_cached_buffers();
            }
            let _ = tx.send(ViewportAction::WindowMinimized(is_min));
        }
    }

    fn active_action_tx(&self) -> Option<UnboundedSender<ViewportAction>> {
        let active_id = self.active_session_id.load(Ordering::Acquire);
        self.sessions
            .lock()
            .iter()
            .find(|s| s.session_id == active_id)
            .map(|s| s.action_tx.clone())
    }

    fn active_file_tx(&self) -> Option<UnboundedSender<DroppedFileBatch>> {
        let active_id = self.active_session_id.load(Ordering::Acquire);
        self.sessions
            .lock()
            .iter()
            .find(|s| s.session_id == active_id)
            .map(|s| s.file_tx.clone())
    }

    fn active_size_tx(&self) -> Option<UnboundedSender<(u32, u32)>> {
        let active_id = self.active_session_id.load(Ordering::Acquire);
        self.sessions
            .lock()
            .iter()
            .find(|s| s.session_id == active_id)
            .map(|s| s.size_tx.clone())
    }

    fn close_all_for_exit(&self) {
        self.shutting_down.store(true, Ordering::Release);
        let mut guard = self.sessions.lock();
        for slot in guard.drain(..) {
            slot.shutdown_flag.store(true, Ordering::Release);
            if let Some(conn) = slot.active_conn.lock().take() {
                conn.close(1u32.into(), b"viewer closed");
            }
            if let Some(h) = slot.task_handle {
                h.abort();
            }
        }
    }
}

struct PreparedSessionDial {
    config: ViewerSessionConfig,
    relay_clean: Option<String>,
    requested_caps: u32,
    fps: u8,
    bitrate_mbps: u32,
    plan_fps: u8,
    local_hw_yuv444: bool,
    effective_yuv444: bool,
    fluid_motion: bool,
    startup_note: Option<String>,
    shared_negotiator: Arc<Mutex<CodecNegotiator>>,
}

impl PreparedSessionDial {
    fn from_config(config: ViewerSessionConfig) -> Self {
        let fps = match config.fps {
            30 | 60 | 90 | 120 => config.fps,
            _ => 0,
        };
        let bitrate_mbps = if config.bitrate_mbps == 0 {
            0
        } else {
            config.bitrate_mbps.clamp(1, 1000)
        };
        let plan_fps = if fps == 0 { 60 } else { fps };
        let fluid_motion = config.fluid_motion;
        let local_hw_yuv444 = ScreenDecoder::hevc_444_available();
        let effective_yuv444 = config.yuv444 && local_hw_yuv444;
        let (init_negotiator, codec_note) = CodecNegotiator::from_capabilities_with_av1(
            config.codec,
            ScreenDecoder::av1_available(),
            ScreenDecoder::hevc_available(),
            is_hardware_decoding_allowed(),
        );
        if let Some(ref note) = codec_note {
            tracing::warn!("{note}");
        }
        let startup_note = if config.yuv444 && !local_hw_yuv444 {
            let why = ScreenDecoder::hw_yuv444_unavailable_reason();
            tracing::warn!("Viewer lacks hardware HEVC 4:4:4 decode ({why}); staying on 4:2:0");
            Some(
                codec_note
                    .unwrap_or_else(|| format!("告警: 无法开启 4:4:4 原画（{why}），已保持硬件加速")),
            )
        } else {
            codec_note
        };
        let relay_clean = config
            .relay_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mut requested_caps = CAP_DEFAULT_INTERACTIVE
            | CAP_YUV444_NEGOTIATION
            | CAP_P2P_UDP_PUNCH
            | CAP_AUDIO_CONTROL
            | CAP_DRAG_DROP_FILES
            | CAP_REMOTE_TERMINAL
            | CAP_PRIVACY_SCREEN
            | CAP_VIEW_ONLY_CONTROL
            | CAP_FILE_RESUME
            | CAP_INTRA_REFRESH
            | CAP_AV1_CODEC
            | CAP_VIDEO_PAUSE
            | CAP_CLIPBOARD_LAZY
            | CAP_VIDEO_PIPELINE_WATCHDOG_V2;
        if local_hw_yuv444 {
            requested_caps |= CAP_VIEWER_HW_YUV444_DEC;
        }
        Self {
            config,
            relay_clean,
            requested_caps,
            fps,
            bitrate_mbps,
            plan_fps,
            local_hw_yuv444,
            effective_yuv444,
            fluid_motion,
            startup_note,
            shared_negotiator: Arc::new(Mutex::new(init_negotiator)),
        }
    }

    async fn dial(&self) -> anyhow::Result<(ViewerSession, StreamPlan, u8, bool)> {
        dial_viewer_with_legacy_fallback(
            &self.config,
            self.relay_clean.as_deref(),
            self.requested_caps,
            self.fps,
            self.bitrate_mbps,
            self.plan_fps,
            self.effective_yuv444,
            self.fluid_motion,
            &self.shared_negotiator,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_hosted_session_in_hub(
    hub: &Arc<MultiSessionHub>,
    rt: &tokio::runtime::Handle,
    session_id: u64,
    prep: PreparedSessionDial,
    first_session: ViewerSession,
    first_plan: StreamPlan,
    first_monitor: u8,
    first_used_legacy: bool,
    activate_now: bool,
) -> (LatestFrameQueue, String, (u32, u32)) {
    let target = prep.config.target.clone();
    let target_key = normalize_target_key(&target);
    let short_code = summarize_target_label(&target);
    let alias = prep.config.peer_alias.trim().to_string();
    let display_label = format_peer_display_label(&alias, &target);
    let title_prefix = format!("AetherDesk v{} - {display_label}", env!("CARGO_PKG_VERSION"));
    let init_dims = (
        first_session.desktop_width.max(2),
        first_session.desktop_height.max(2),
    );

    let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
    let input_rx_shared = Arc::new(tokio::sync::Mutex::new(input_rx));
    let (file_tx, mut file_rx) = tokio::sync::mpsc::unbounded_channel::<DroppedFileBatch>();
    let (size_tx, mut size_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u32)>();
    let (action_tx, mut action_rx) = tokio::sync::mpsc::unbounded_channel::<ViewportAction>();
    let latest_frame = LatestFrameQueue::default();
    let fast_move: FastMoveSlot = Arc::new(std::sync::RwLock::new(None));
    let active_conn: Arc<Mutex<Option<QuicConnection>>> = Arc::new(Mutex::new(None));
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let session_active = Arc::new(AtomicBool::new(activate_now));

    // Close any stale session targeting the exact same peer before registering the replacement.
    let stale_ids: Vec<u64> = {
        hub.sessions
            .lock()
            .iter()
            .filter(|s| s.target_key == target_key && s.session_id != session_id)
            .map(|s| s.session_id)
            .collect()
    };
    for stale_id in stale_ids {
        hub.disconnect_session(stale_id);
    }

    let hub_task = hub.clone();
    let sink_task = SessionEventTarget::Multiplexed {
        session_id,
        hub: hub.clone(),
    };
    let latest_task = latest_frame.clone();
    let fast_task = fast_move.clone();
    let conn_task = active_conn.clone();
    let shutdown_task = shutdown_flag.clone();
    let active_task = session_active.clone();
    let peer_label_task = display_label.clone();

    let task_handle = rt.spawn(async move {
        let mut cur_res = prep.config.resolution;
        let mut cur_scale = prep.config.scale;
        let mut cur_monitor = first_monitor;
        let mut cur_audio_muted = !prep.config.audio_enabled;
        let mut use_legacy_viewer_identity = first_used_legacy;
        let mut first_bundle = Some((first_session, first_plan));
        let mut reconnect_kind = ReconnectReason::HostUpdating;
        let mut attempt: u32 = 0;
        let mut final_fatal_err: Option<String> = None;

        while !shutdown_task.load(Ordering::Relaxed) && !hub_task.shutting_down.load(Ordering::Relaxed)
        {
            let (session, initial_plan, was_reconnected) = if let Some((s, p)) = first_bundle.take() {
                attempt = 0;
                (s, p, false)
            } else {
                attempt += 1;
                let max_attempts: u32 = match reconnect_kind {
                    ReconnectReason::HostUpdating => 18,
                    ReconnectReason::NetworkInterrupted => 12,
                    ReconnectReason::None => 0,
                };
                if attempt > max_attempts {
                    let msg = match reconnect_kind {
                        ReconnectReason::HostUpdating => {
                            "被控端更新重启重连超时，请关闭窗口后重新发起连接"
                        }
                        _ => "网络持续中断，自动重连超时，请重新发起连接",
                    };
                    let _ = sink_task.send_event(ViewportEvent::SetOverlayStatus(Some(msg.into())));
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        _ = action_rx.recv() => {}
                    }
                    break;
                }
                let backoff = if attempt == 1 {
                    // Phase 2.5 (02-§5): the very first reconnect attempt used to wait a fixed
                    // 1000 ms before trying again. The common case is a brief network blip that
                    // has already cleared by the time we notice, so most reconnects only need
                    // this first attempt to succeed -- waiting a full second before even trying
                    // wastes ~0.8-0.9 s on the critical path. 0-200 ms jitter (instead of, say, a
                    // fixed 100 ms) also avoids a fleet of Viewers all reconnecting to the same
                    // Host/relay in lockstep after a shared outage; subsequent attempts can stay
                    // on the fixed schedule below since this one jittered offset already
                    // desynchronizes their absolute timing.
                    use rand::Rng;
                    Duration::from_millis(rand::rngs::OsRng.gen_range(0..=200))
                } else if attempt <= 8 {
                    Duration::from_millis(1000)
                } else {
                    Duration::from_millis(1600)
                };
                let banner = match reconnect_kind {
                    ReconnectReason::HostUpdating => format!(
                        "被控端正在应用更新并重启，正在自动恢复连接 ({attempt}/{max_attempts})..."
                    ),
                    _ => format!(
                        "网络连接波动，正在自动恢复远控会话 ({attempt}/{max_attempts})..."
                    ),
                };
                let _ = sink_task.send_event(ViewportEvent::SetOverlayStatus(Some(banner)));

                let mut user_cancelled = false;
                let sleep_until = tokio::time::sleep(backoff);
                tokio::pin!(sleep_until);
                loop {
                    tokio::select! {
                        _ = &mut sleep_until => break,
                        maybe_act = action_rx.recv() => {
                            match maybe_act {
                                None | Some(ViewportAction::Disconnect) => {
                                    user_cancelled = true;
                                    break;
                                }
                                Some(ViewportAction::SetResolution(r)) => cur_res = r,
                                Some(ViewportAction::ScaleChanged(sc)) => cur_scale = sc,
                                Some(ViewportAction::ToggleAudioMute) => {
                                    cur_audio_muted = !cur_audio_muted;
                                }
                                Some(ViewportAction::SetSessionActive(a)) => {
                                    active_task.store(a, Ordering::Relaxed);
                                }
                                Some(_) => {}
                            }
                        }
                    }
                }
                if user_cancelled
                    || shutdown_task.load(Ordering::Relaxed)
                    || hub_task.shutting_down.load(Ordering::Relaxed)
                {
                    break;
                }

                let eff_muted = cur_audio_muted || !active_task.load(Ordering::Relaxed);
                let dial_fut = dial_reconnect_once(
                    &prep.config,
                    prep.relay_clean.as_deref(),
                    prep.requested_caps,
                    cur_res,
                    cur_monitor,
                    eff_muted,
                    use_legacy_viewer_identity,
                    prep.fps,
                    prep.bitrate_mbps,
                    prep.plan_fps,
                    prep.effective_yuv444,
                    prep.fluid_motion,
                    &prep.shared_negotiator,
                );
                let dial_timed = tokio::time::timeout(Duration::from_millis(12_000), dial_fut);
                tokio::pin!(dial_timed);
                let dial_outcome = loop {
                    tokio::select! {
                        res = &mut dial_timed => break Some(res),
                        maybe_act = action_rx.recv() => {
                            match maybe_act {
                                None | Some(ViewportAction::Disconnect) => {
                                    user_cancelled = true;
                                    break None;
                                }
                                Some(ViewportAction::SetResolution(r)) => cur_res = r,
                                Some(ViewportAction::ScaleChanged(sc)) => cur_scale = sc,
                                Some(ViewportAction::ToggleAudioMute) => {
                                    cur_audio_muted = !cur_audio_muted;
                                }
                                Some(ViewportAction::SetSessionActive(a)) => {
                                    active_task.store(a, Ordering::Relaxed);
                                }
                                Some(_) => {}
                            }
                        }
                    }
                };
                if user_cancelled
                    || shutdown_task.load(Ordering::Relaxed)
                    || hub_task.shutting_down.load(Ordering::Relaxed)
                {
                    break;
                }
                match dial_outcome {
                    Some(Ok(Ok((s, p, eff_mon)))) => {
                        cur_monitor = eff_mon;
                        attempt = 0;
                        let _ = sink_task.send_event(ViewportEvent::SetOverlayStatus(None));
                        (s, p, true)
                    }
                    Some(Ok(Err(err))) => {
                        let err_str = format!("{err:#}");
                        tracing::warn!(
                            "session {session_id} auto-reconnect attempt {attempt}/{max_attempts} failed: {err_str}"
                        );
                        if !use_legacy_viewer_identity && err_str.contains("TLS identity mismatch")
                        {
                            use_legacy_viewer_identity = true;
                            attempt = attempt.saturating_sub(1);
                            continue;
                        }
                        let fatal_auth =
                            err_str.contains(aether_proto::AUTH_REJECT_INVALID_PASSCODE)
                                || err_str.contains(aether_proto::AUTH_REJECT_INVALID_DUAL_PASSCODE)
                                || err_str.contains(aether_proto::AUTH_REJECT_MANUAL_DECLINED)
                                || err_str.contains(aether_proto::AUTH_REJECT_MANUAL_TIMEOUT);
                        if fatal_auth {
                            final_fatal_err = Some(err_str);
                            let _ = sink_task.send_event(ViewportEvent::SetOverlayStatus(Some(
                                "重连失败：对方连接密码已变更或拒绝本次连接，请重新发起连接"
                                    .into(),
                            )));
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                                _ = action_rx.recv() => {}
                            }
                            break;
                        }
                        continue;
                    }
                    Some(Err(_)) => {
                        tracing::warn!(
                            "session {session_id} auto-reconnect attempt {attempt}/{max_attempts} timed out after 12s"
                        );
                        continue;
                    }
                    None => break,
                }
            };

            *conn_task.lock() = Some(session.conn.clone());
            let exit_state = run_viewer_streams(
                session,
                sink_task.clone(),
                input_rx_shared.clone(),
                &mut file_rx,
                &mut size_rx,
                &mut action_rx,
                ViewerStreamConfig {
                    resolution: cur_res,
                    initial_scale: cur_scale,
                    yuv444: prep.effective_yuv444,
                    local_hw_yuv444: prep.local_hw_yuv444,
                    negotiator: prep.shared_negotiator.clone(),
                    initial_audio_muted: cur_audio_muted,
                    start_monitor: cur_monitor,
                    initial_note: if !was_reconnected {
                        prep.startup_note.clone()
                    } else if reconnect_kind == ReconnectReason::HostUpdating {
                        Some("被控端已完成更新，连接已自动恢复".into())
                    } else {
                        Some("网络波动已恢复，远控连接已自动重连".into())
                    },
                    fps: prep.fps,
                    bitrate_mbps: prep.bitrate_mbps,
                    fluid_motion: prep.fluid_motion,
                    initial_plan,
                    latest_frame: latest_task.clone(),
                    fast_move: fast_task.clone(),
                    session_active: active_task.clone(),
                    clipboard_sync_enabled: hub_task.clipboard_sync_enabled.clone(),
                    session_id,
                    clipboard_hub: hub_task.clipboard_hub.clone(),
                    peer_label: peer_label_task.clone(),
                },
            )
            .await;
            *conn_task.lock() = None;

            cur_res = exit_state.resolution;
            cur_scale = exit_state.scale;
            cur_monitor = exit_state.monitor;
            cur_audio_muted = exit_state.audio_muted;
            reconnect_kind = exit_state.reconnect_reason;
            if let Some(err_msg) = exit_state.fatal_host_error {
                final_fatal_err = Some(err_msg);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(2800)) => {}
                    _ = action_rx.recv() => {}
                }
            }
            if reconnect_kind == ReconnectReason::None
                || shutdown_task.load(Ordering::Relaxed)
                || hub_task.shutting_down.load(Ordering::Relaxed)
            {
                break;
            }
        }

        hub_task.on_session_finished(session_id, final_fatal_err);
    });

    {
        let mut guard = hub.sessions.lock();
        guard.push(HostedSession {
            session_id,
            target,
            target_key,
            short_code,
            alias,
            display_label,
            title_prefix: title_prefix.clone(),
            status_text: "已连接".into(),
            signal_level: 4,
            warn: false,
            reconnecting: false,
            input_tx,
            file_tx,
            size_tx,
            action_tx,
            latest_frame: latest_frame.clone(),
            fast_move,
            active_conn,
            shutdown_flag,
            session_active,
            task_handle: Some(task_handle),
            cache: SessionUiCache {
                desktop_size: init_dims,
                toolbar: None,
                hud: None,
                overlay_status: None,
                dir_listing: None,
                file_status: None,
                cursor_visible: true,
            },
        });
    }

    if activate_now {
        hub.activate_session(session_id, true);
    } else {
        hub.push_session_tabs();
    }
    (latest_frame, title_prefix, init_dims)
}

/// Runs a single shared `winit` + `wgpu` remote viewport window capable of hosting multiple
/// concurrent remote desktop sessions with instant in-window switching.
pub fn run_multi_viewer_host(
    mut cmd_rx: UnboundedReceiver<MultiViewerCommand>,
    on_lifecycle: Arc<dyn Fn(MultiViewerLifecycleEvent) + Send + Sync>,
) -> anyhow::Result<()> {
    let _timer_guard = WinTimerPeriodGuard::activate_1ms();
    let (event_loop, proxy) = build_viewport_loop()?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let mut deferred_cmds: VecDeque<MultiViewerCommand> = VecDeque::new();
    let first_connected = rt.block_on(async {
        loop {
            let next_cmd = if let Some(cmd) = deferred_cmds.pop_front() {
                Some(cmd)
            } else {
                cmd_rx.recv().await
            };
            let Some(cmd) = next_cmd else {
                return None;
            };
            match cmd {
                MultiViewerCommand::ForceQuitAll => return None,
                MultiViewerCommand::CloseSession { .. }
                | MultiViewerCommand::FocusSession { .. } => continue,
                MultiViewerCommand::UpdateAlias { .. } => {
                    deferred_cmds.push_back(cmd);
                    continue;
                }
                MultiViewerCommand::OpenOrFocus { session_id, config } => {
                    let target = config.target.clone();
                    let target_key = normalize_target_key(&target);
                    let mut prep = PreparedSessionDial::from_config(config);
                    let mut updated_alias: Option<String> = None;
                    let mut cmd_rx_closed = false;
                    let outcome = {
                        let dial_fut = prep.dial();
                        tokio::pin!(dial_fut);
                        loop {
                            tokio::select! {
                                res = &mut dial_fut => break Some(res),
                                maybe_next = cmd_rx.recv(), if !cmd_rx_closed => {
                                    match maybe_next {
                                        Some(MultiViewerCommand::ForceQuitAll) => break None,
                                        Some(MultiViewerCommand::UpdateAlias { target_key: tk, alias }) => {
                                            if tk == target_key {
                                                updated_alias = Some(alias);
                                            } else {
                                                deferred_cmds.push_back(MultiViewerCommand::UpdateAlias {
                                                    target_key: tk,
                                                    alias,
                                                });
                                            }
                                        }
                                        Some(other) => deferred_cmds.push_back(other),
                                        None => {
                                            cmd_rx_closed = true;
                                        }
                                    }
                                }
                            }
                        }
                    };
                    if let Some(a) = updated_alias {
                        prep.config.peer_alias = a;
                    }
                    match outcome {
                        None => return None,
                        Some(Ok((session, plan, mon, used_legacy))) => {
                            (on_lifecycle)(MultiViewerLifecycleEvent::Connected {
                                session_id,
                                target,
                            });
                            return Some((session_id, prep, session, plan, mon, used_legacy));
                        }
                        Some(Err(err)) => {
                            (on_lifecycle)(MultiViewerLifecycleEvent::SessionFailed {
                                session_id,
                                target,
                                error: format!("{err:#}"),
                            });
                            // Drain any already-queued command before deciding to exit cleanly.
                            while let Ok(queued) = cmd_rx.try_recv() {
                                deferred_cmds.push_back(queued);
                            }
                            if !deferred_cmds
                                .iter()
                                .any(|c| matches!(c, MultiViewerCommand::OpenOrFocus { .. }))
                            {
                                return None;
                            }
                        }
                    }
                }
            }
        }
    });

    let Some((first_sid, first_prep, first_session, first_plan, first_mon, first_legacy)) =
        first_connected
    else {
        return Ok(());
    };

    let initial_scale = first_prep.config.scale;
    let (ui_input_tx, mut ui_input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
    let (ui_file_tx, mut ui_file_rx) = tokio::sync::mpsc::unbounded_channel::<DroppedFileBatch>();
    let (ui_size_tx, mut ui_size_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u32)>();
    let (ui_action_tx, mut ui_action_rx) =
        tokio::sync::mpsc::unbounded_channel::<ViewportAction>();
    let ui_fast_move: FastMoveSlot = Arc::new(std::sync::RwLock::new(None));

    let hub = Arc::new(MultiSessionHub::new(
        rt.handle().clone(),
        proxy.clone(),
        ui_fast_move.clone(),
        on_lifecycle.clone(),
    ));

    let (first_latest, first_title, (init_w, init_h)) = spawn_hosted_session_in_hub(
        &hub,
        rt.handle(),
        first_sid,
        first_prep,
        first_session,
        first_plan,
        first_mon,
        first_legacy,
        true,
    );

    // Input router: ~15ns RwLock hop from shared viewport + WH_KEYBOARD_LL -> active session.
    let hub_in = hub.clone();
    let input_router = rt.spawn(async move {
        while let Some(ev) = ui_input_rx.recv().await {
            if let Some(tx) = hub_in.active_input_tx.read().as_ref() {
                let _ = tx.send(ev);
            }
        }
    });

    let hub_file = hub.clone();
    let file_router = rt.spawn(async move {
        while let Some(batch) = ui_file_rx.recv().await {
            if let Some(tx) = hub_file.active_file_tx() {
                let _ = tx.send(batch);
            }
        }
    });

    let hub_size = hub.clone();
    let size_router = rt.spawn(async move {
        while let Some(sz) = ui_size_rx.recv().await {
            *hub_size.last_surface_size.lock() = Some(sz);
            if let Some(tx) = hub_size.active_size_tx() {
                let _ = tx.send(sz);
            }
        }
    });

    let hub_act = hub.clone();
    let action_router = rt.spawn(async move {
        while let Some(act) = ui_action_rx.recv().await {
            match act {
                ViewportAction::SwitchSession(sid) => {
                    hub_act.activate_session(sid, false);
                }
                ViewportAction::CycleNextSession => {
                    hub_act.cycle_next_session();
                }
                ViewportAction::DisconnectSession(sid) => {
                    hub_act.disconnect_session(sid);
                }
                ViewportAction::DisconnectCurrentSession => {
                    hub_act.disconnect_active_session();
                }
                ViewportAction::Disconnect => {
                    hub_act.disconnect_all_and_close();
                    break;
                }
                ViewportAction::WindowMinimized(is_min) => {
                    hub_act.broadcast_minimized(is_min);
                }
                ViewportAction::WindowFocused => {
                    hub_act.window_focused.store(true, Ordering::Release);
                    hub_act.clipboard_hub.on_window_focused();
                    if let Some(tx) = hub_act.active_action_tx() {
                        let _ = tx.send(ViewportAction::WindowFocused);
                    }
                }
                ViewportAction::WindowBlurred => {
                    hub_act.window_focused.store(false, Ordering::Release);
                    hub_act.clipboard_hub.on_window_blurred();
                    if let Some(tx) = hub_act.active_action_tx() {
                        let _ = tx.send(ViewportAction::WindowBlurred);
                    }
                }
                other => {
                    if let Some(tx) = hub_act.active_action_tx() {
                        let _ = tx.send(other);
                    }
                }
            }
        }
    });

    // Dynamic session command router: adds 2nd/3rd/... remote devices into THIS same window!
    let hub_cmd = hub.clone();
    let rt_handle_cmd = rt.handle().clone();
    let cmd_router = rt.spawn(async move {
        loop {
            let next_cmd = if let Some(c) = deferred_cmds.pop_front() {
                Some(c)
            } else {
                cmd_rx.recv().await
            };
            let Some(cmd) = next_cmd else {
                // Parent Launcher closed stdin; keep already-open remote sessions alive!
                break;
            };
            if hub_cmd.shutting_down.load(Ordering::Acquire) {
                break;
            }
            match cmd {
                MultiViewerCommand::ForceQuitAll => {
                    hub_cmd.disconnect_all_and_close();
                    break;
                }
                MultiViewerCommand::FocusSession { session_id } => {
                    hub_cmd.activate_session(session_id, true);
                }
                MultiViewerCommand::UpdateAlias { target_key, alias } => {
                    hub_cmd.update_alias(&target_key, &alias);
                }
                MultiViewerCommand::CloseSession { session_id } => {
                    hub_cmd.disconnect_session(session_id);
                }
                MultiViewerCommand::OpenOrFocus { session_id, config } => {
                    let target = config.target.clone();
                    let hub_dial = hub_cmd.clone();
                    let rt_dial = rt_handle_cmd.clone();
                    tokio::spawn(async move {
                        let prep = PreparedSessionDial::from_config(config);
                        match prep.dial().await {
                            Ok((session, plan, mon, used_legacy)) => {
                                if hub_dial.shutting_down.load(Ordering::Acquire) {
                                    session.conn.close(1u32.into(), b"viewer closed");
                                    return;
                                }
                                (hub_dial.on_lifecycle)(MultiViewerLifecycleEvent::Connected {
                                    session_id,
                                    target,
                                });
                                let _ = spawn_hosted_session_in_hub(
                                    &hub_dial,
                                    &rt_dial,
                                    session_id,
                                    prep,
                                    session,
                                    plan,
                                    mon,
                                    used_legacy,
                                    true,
                                );
                            }
                            Err(err) => {
                                (hub_dial.on_lifecycle)(MultiViewerLifecycleEvent::SessionFailed {
                                    session_id,
                                    target,
                                    error: format!("{err:#}"),
                                });
                            }
                        }
                    });
                }
            }
        }
    });

    let res = run_viewport_blocking(
        event_loop,
        first_title,
        init_w,
        init_h,
        ViewportSinks {
            input: ui_input_tx,
            dropped_files: Some(ui_file_tx),
            surface_size: Some(ui_size_tx),
            actions: Some(ui_action_tx),
            initial_scale,
            latest_frame: Some(first_latest),
            proxy: Some(proxy),
            fast_move: ui_fast_move,
        },
    );

    hub.close_all_for_exit();
    cmd_router.abort();
    action_router.abort();
    size_router.abort();
    file_router.abort();
    input_router.abort();
    res
}
struct DecodeQueueState {
    items: VecDeque<(u32, Bytes)>,
    closed: bool,
    overflowed: bool,
}

#[derive(Clone)]
struct BoundedDecodeQueue(Arc<(Mutex<DecodeQueueState>, Condvar)>);

impl BoundedDecodeQueue {
    fn new() -> Self {
        Self(Arc::new((
            Mutex::new(DecodeQueueState {
                items: VecDeque::with_capacity(4),
                closed: false,
                overflowed: false,
            }),
            Condvar::new(),
        )))
    }

    fn push(&self, seq: u32, payload: Bytes) {
        let mut g = self.0 .0.lock();
        if g.closed {
            return;
        }
        if g.items.len() >= 4 {
            g.items.retain(|(_, p)| is_keyframe_packet(p));
            while g.items.len() >= 4 {
                g.items.pop_front();
            }
            g.overflowed = true;
        }
        g.items.push_back((seq, payload));
        self.0 .1.notify_one();
    }

    /// Drops stale queued P-frames when restoring a minimized viewport window so playback snaps
    /// back to live latency immediately; returns `true` if stale P-frames were discarded.
    fn flush_for_restore(&self) -> bool {
        let mut g = self.0 .0.lock();
        let had_overflow = std::mem::replace(&mut g.overflowed, false);
        if g.items.len() <= 1 {
            return had_overflow;
        }
        let before = g.items.len();
        g.items.retain(|(_, p)| is_keyframe_packet(p));
        while g.items.len() > 1 {
            g.items.pop_front();
        }
        had_overflow || g.items.len() < before
    }

    /// Drops all queued compressed video packets when pausing decoding (minimized, background tab,
    /// or covered by terminal) and wakes the decode worker so it can enter paused sleep immediately.
    fn clear_for_pause(&self) {
        let mut g = self.0 .0.lock();
        g.items.clear();
        g.overflowed = false;
        self.0 .1.notify_one();
    }

    fn take_overflow(&self) -> bool {
        let mut g = self.0 .0.lock();
        std::mem::replace(&mut g.overflowed, false)
    }

    fn pop_wait(&self, timeout: Duration) -> (Option<(u32, Bytes)>, bool) {
        let mut g = self.0 .0.lock();
        if g.items.is_empty() && !g.closed {
            self.0 .1.wait_for(&mut g, timeout);
        }
        let item = g.items.pop_front();
        (item, g.closed && g.items.is_empty())
    }

    fn close(&self) {
        let mut g = self.0 .0.lock();
        g.closed = true;
        self.0 .1.notify_all();
    }
}

struct DecodeQueueGuard(BoundedDecodeQueue);

impl Drop for DecodeQueueGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct ViewerStreamConfig {
    resolution: StreamResolution,
    initial_scale: DisplayScaleMode,
    yuv444: bool,
    local_hw_yuv444: bool,
    negotiator: Arc<Mutex<CodecNegotiator>>,
    initial_audio_muted: bool,
    start_monitor: u8,
    initial_note: Option<String>,
    fps: u8,
    bitrate_mbps: u32,
    fluid_motion: bool,
    initial_plan: StreamPlan,
    latest_frame: LatestFrameQueue,
    /// Slot the input task fills with the UI-thread mouse fast path once the session is up.
    fast_move: FastMoveSlot,
    /// True while this session is the active foreground tab in the shared viewer window.
    session_active: Arc<AtomicBool>,
    /// True while bidirectional Viewer <-> Host clipboard sync (`"共享剪贴板"`) is enabled.
    clipboard_sync_enabled: Arc<AtomicBool>,
    /// Stable session identifier inside `ClipboardHub` (1 for single-session, unique in multi-session).
    session_id: u64,
    /// Shared multi-device lazy clipboard broker owned by the viewer process.
    clipboard_hub: Arc<ClipboardHub>,
    /// Friendly peer display label (e.g. `HOME(000-111-111)`) for independent tool windows.
    peer_label: String,
}

static NEXT_REMOTE_TERMINAL_ID: AtomicU64 = AtomicU64::new(1);

fn spawn_fetch_host_terminal_shells(conn: QuicConnection, proxy: SessionEventTarget) {
    tokio::spawn(async move {
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            aether_net::list_remote_terminal_shells(&conn),
        )
        .await;
        match res {
            Ok(Ok((available_shells, os_name))) => {
                let _ = proxy.send_event(ViewportEvent::UpdateHostTerminalShells {
                    session_id: 0,
                    available_shells,
                    os_name,
                    error: None,
                });
            }
            Ok(Err(err)) => {
                let msg = format!("{err:#}");
                let explicit_err = if msg.contains("未授权") || msg.contains("拒绝") {
                    Some(msg)
                } else {
                    None
                };
                let _ = proxy.send_event(ViewportEvent::UpdateHostTerminalShells {
                    session_id: 0,
                    available_shells: Vec::new(),
                    os_name: String::new(),
                    error: explicit_err,
                });
            }
            Err(_) => {
                let _ = proxy.send_event(ViewportEvent::UpdateHostTerminalShells {
                    session_id: 0,
                    available_shells: Vec::new(),
                    os_name: String::new(),
                    error: None,
                });
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_remote_terminal_session(
    conn: QuicConnection,
    proxy: SessionEventTarget,
    peer_label: String,
    initial_shell: Option<String>,
    initial_cols: u16,
    initial_rows: u16,
    hud_note: Arc<Mutex<Option<(String, Instant)>>>,
    hud_notify: Arc<Notify>,
) {
    tokio::spawn(async move {
        let opened = match aether_net::open_remote_terminal(
            &conn,
            initial_shell,
            initial_cols,
            initial_rows,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                *hud_note.lock() = Some((format!("告警: 无法打开远程终端（{err:#}）"), Instant::now()));
                hud_notify.notify_one();
                return;
            }
        };
        let (mut tx, mut rx, info) = opened;
        let terminal_id = NEXT_REMOTE_TERMINAL_ID.fetch_add(1, Ordering::Relaxed);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<TerminalOutbound>();

        let _ = proxy.send_event(ViewportEvent::OpenTerminalWindow(TerminalLaunchSpec {
            terminal_id,
            session_id: 0,
            peer_label: peer_label.clone(),
            active_shell: info.active_shell,
            available_shells: info.available_shells,
            os_name: info.os_name,
            elevated_tag: info.elevated_tag,
            initial_cols,
            initial_rows,
            tx_to_net: out_tx,
        }));

        loop {
            tokio::select! {
                read_res = aether_net::read_terminal_msg(&mut rx) => {
                    match read_res {
                        Ok(Some(TerminalStreamMsg::Data(bytes))) => {
                            let _ = proxy.send_event(ViewportEvent::TerminalOutput {
                                terminal_id,
                                bytes,
                            });
                        }
                        Ok(Some(TerminalStreamMsg::Exited { code })) => {
                            let _ = proxy.send_event(ViewportEvent::TerminalExited {
                                terminal_id,
                                code,
                            });
                            loop {
                                match out_rx.recv().await {
                                    None | Some(TerminalOutbound::Close) => return,
                                    Some(TerminalOutbound::OpenNewWindow { shell, cols, rows }) => {
                                        spawn_remote_terminal_session(
                                            conn.clone(),
                                            proxy.clone(),
                                            peer_label.clone(),
                                            shell,
                                            cols.max(20),
                                            rows.max(5),
                                            hud_note.clone(),
                                            hud_notify.clone(),
                                        );
                                    }
                                    Some(_) => {}
                                }
                            }
                        }
                        Ok(Some(TerminalStreamMsg::Resize { .. })) => {}
                        Ok(None) => {
                            let _ = proxy.send_event(ViewportEvent::TerminalExited {
                                terminal_id,
                                code: 0,
                            });
                            loop {
                                match out_rx.recv().await {
                                    None | Some(TerminalOutbound::Close) => return,
                                    Some(TerminalOutbound::OpenNewWindow { shell, cols, rows }) => {
                                        spawn_remote_terminal_session(
                                            conn.clone(),
                                            proxy.clone(),
                                            peer_label.clone(),
                                            shell,
                                            cols.max(20),
                                            rows.max(5),
                                            hud_note.clone(),
                                            hud_notify.clone(),
                                        );
                                    }
                                    Some(_) => {}
                                }
                            }
                        }
                        Err(err) => {
                            let _ = proxy.send_event(ViewportEvent::TerminalError {
                                terminal_id,
                                error: format!("{err:#}"),
                            });
                            break;
                        }
                    }
                }
                maybe_cmd = out_rx.recv() => {
                    match maybe_cmd {
                        None | Some(TerminalOutbound::Close) => {
                            let _ = tx.finish();
                            break;
                        }
                        Some(TerminalOutbound::Data(bytes)) => {
                            if aether_net::write_terminal_msg(
                                &mut tx,
                                &TerminalStreamMsg::Data(bytes),
                            )
                            .await
                            .is_err()
                            {
                                let _ = proxy.send_event(ViewportEvent::TerminalError {
                                    terminal_id,
                                    error: "远端连接已中断".into(),
                                });
                                break;
                            }
                        }
                        Some(TerminalOutbound::Resize { cols, rows }) => {
                            let _ = aether_net::write_terminal_msg(
                                &mut tx,
                                &TerminalStreamMsg::Resize { cols, rows },
                            )
                            .await;
                        }
                        Some(TerminalOutbound::OpenNewWindow { shell, cols, rows }) => {
                            spawn_remote_terminal_session(
                                conn.clone(),
                                proxy.clone(),
                                peer_label.clone(),
                                shell,
                                cols.max(20),
                                rows.max(5),
                                hud_note.clone(),
                                hud_notify.clone(),
                            );
                        }
                    }
                }
            }
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconnectReason {
    None,
    HostUpdating,
    NetworkInterrupted,
}

struct SessionExitState {
    resolution: StreamResolution,
    scale: DisplayScaleMode,
    monitor: u8,
    audio_muted: bool,
    reconnect_reason: ReconnectReason,
    fatal_host_error: Option<String>,
}

fn handle_file_overlay_action(
    action: ViewportAction,
    conn_files: &QuicConnection,
    proxy: &SessionEventTarget,
) {
    match action {
        ViewportAction::ListRemoteDir(path) => {
            let conn = conn_files.clone();
            let px = proxy.clone();
            tokio::spawn(async move {
                match aether_net::list_remote_dir(&conn, path).await {
                    Ok(aether_proto::FileTransferFrame::ListDirResponse {
                        ok,
                        resolved_path,
                        parent_path,
                        entries,
                        error,
                    }) => {
                        let _ = px.send_event(ViewportEvent::RemoteDirListing {
                            ok,
                            resolved_path,
                            parent_path,
                            entries,
                            error,
                        });
                    }
                    Ok(_) => {}
                    Err(err) => {
                        let _ = px.send_event(ViewportEvent::RemoteDirListing {
                            ok: false,
                            resolved_path: String::new(),
                            parent_path: None,
                            entries: Vec::new(),
                            error: Some(format!("{err}")),
                        });
                    }
                }
            });
        }
        ViewportAction::PullRemoteFile(remote_path) => {
            let conn = conn_files.clone();
            let px = proxy.clone();
            let dl_dir = std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("Downloads")
                .join("AetherDesk");
            let file_label = std::path::Path::new(&remote_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| remote_path.clone());
            let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                "正在下载 {file_label}..."
            )));
            tokio::spawn(async move {
                let mut last_pct = u64::MAX;
                let prog_label = file_label.clone();
                let res = match aether_net::file_transfer_v2::pull_remote_file_resumable(
                    &conn,
                    &remote_path,
                    &dl_dir,
                    |done, total, resumed| {
                        let pct = if total == 0 { 100 } else { done * 100 / total };
                        if pct != last_pct && (pct % 5 == 0 || pct == 100) {
                            last_pct = pct;
                            let verb = if resumed { "断点续传" } else { "正在下载" };
                            let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                                "{verb} {prog_label} ({pct}%)..."
                            )));
                        }
                    },
                )
                .await
                {
                    Ok(rf) => Ok(rf),
                    Err(_) => {
                        let mut fallback_pct = u64::MAX;
                        aether_net::pull_remote_file(&conn, &remote_path, &dl_dir, |done, total| {
                            let pct = if total == 0 { 100 } else { done * 100 / total };
                            if pct != fallback_pct && (pct % 10 == 0 || pct == 100) {
                                fallback_pct = pct;
                                let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                                    "正在下载 {prog_label} ({pct}%)..."
                                )));
                            }
                        })
                        .await
                    }
                };
                match res {
                    Ok(rf) => {
                        let name = rf
                            .saved_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(file_label);
                        let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                            "已下载 {name} 至 Downloads/AetherDesk"
                        )));
                    }
                    Err(err) => {
                        let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                            "下载失败 ({file_label}): {err}"
                        )));
                    }
                }
            });
        }
        ViewportAction::PullRemoteDir(remote_dir) => {
            let conn = conn_files.clone();
            let px = proxy.clone();
            let dl_dir = std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("Downloads")
                .join("AetherDesk");
            let dir_label = std::path::Path::new(&remote_dir)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| remote_dir.clone());
            let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                "正在扫描并下载目录 {dir_label}..."
            )));
            tokio::spawn(async move {
                let mut last_pct = u64::MAX;
                let prog_label = dir_label.clone();
                match aether_net::file_transfer_v2::pull_remote_dir(
                    &conn,
                    &remote_dir,
                    &dl_dir,
                    |done_files, total_files, done_bytes, total_bytes| {
                        let pct = if total_bytes == 0 {
                            100
                        } else {
                            done_bytes * 100 / total_bytes
                        };
                        if pct != last_pct && (pct % 5 == 0 || pct == 100) {
                            last_pct = pct;
                            let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                                "下载目录 {prog_label}: {done_files}/{total_files} ({pct}%)..."
                            )));
                        }
                    },
                )
                .await
                {
                    Ok((saved_root, file_cnt, _bytes)) => {
                        let name = saved_root
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or(dir_label);
                        let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                            "目录已下载: {name}（共 {file_cnt} 个文件，位于 Downloads/AetherDesk）"
                        )));
                    }
                    Err(err) => {
                        let _ = px.send_event(ViewportEvent::FileTransferStatus(format!(
                            "目录下载失败 ({dir_label}): {err}"
                        )));
                    }
                }
            });
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_full_toolbar_state(
    proxy: &SessionEventTarget,
    resolution: StreamResolution,
    scale: DisplayScaleMode,
    topology: &SharedDisplayTopology,
    active_mon: u8,
    prefs: &RuntimeToolbarPrefs,
    audio_muted: bool,
    clipboard_sync_enabled: bool,
) {
    let mon_total = topology.monitor_count.load(Ordering::Relaxed).max(1);
    let vdd_on = topology.vdd_enabled.load(Ordering::Relaxed);
    let is_vdd = topology.active_is_owned_vdd.load(Ordering::Relaxed);
    let mon_lbl = if is_vdd {
        let (vw, vh) = *prefs.vdd_dims.lock();
        match (vw, vh) {
            (3840, 2160) => "虚拟屏 4K".to_string(),
            (2560, 1440) => "虚拟屏 2K".to_string(),
            (1920, 1080) => "虚拟屏 1080P".to_string(),
            _ => format!("虚拟屏 {vw}x{vh}"),
        }
    } else if mon_total > 1 {
        format!("屏幕 {}/{mon_total}", active_mon + 1)
    } else {
        "主屏幕 1".to_string()
    };
    let _ = proxy.send_event(ViewportEvent::UpdateToolbarState {
        resolution,
        resolution_label: resolution.label().to_string(),
        scale_mode: scale,
        scale_label: scale.zh_label().to_string(),
        monitor_count: mon_total,
        active_monitor: active_mon,
        monitor_label: mon_lbl,
        vdd_enabled: vdd_on,
        active_is_vdd: is_vdd,
        vdd_dims: *prefs.vdd_dims.lock(),
        vdd_dpi: prefs.vdd_dpi.load(Ordering::Relaxed),
        degrade_mode: prefs.degrade_mode(),
        yuv444_supported: prefs.can_use_hw_yuv444(),
        fps_cap: prefs.fps.load(Ordering::Relaxed),
        audio_muted,
        swap_ctrl_cmd: prefs.swap_ctrl_cmd.load(Ordering::Acquire),
        clipboard_sync_enabled,
        view_only: prefs.view_only.load(Ordering::Acquire),
        privacy_screen: prefs.privacy_screen.load(Ordering::Acquire),
        block_local_input: prefs.block_local_input.load(Ordering::Acquire),
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_viewport_action(
    action: ViewportAction,
    granted_caps: u32,
    out: &UnboundedSender<ControlMessage>,
    input_tx_ctrl: &UnboundedSender<InputEvent>,
    conn_files: &QuicConnection,
    proxy: &SessionEventTarget,
    resolution: &Arc<Mutex<StreamResolution>>,
    scale_mode: &Arc<Mutex<DisplayScaleMode>>,
    topology: &Arc<SharedDisplayTopology>,
    prefs: &Arc<RuntimeToolbarPrefs>,
    bitrate_mbps: u32,
    last: &mut StreamPlan,
    last_window: Option<(u32, u32)>,
    pending_resize: &mut Option<tokio::time::Instant>,
    active_monitor: &Arc<AtomicU8>,
    audio_handle: &Option<Arc<ViewerAudioHandle>>,
    audio_muted: &Arc<AtomicBool>,
    clipboard_sync_enabled: &Arc<AtomicBool>,
    clipboard_hub: &Arc<ClipboardHub>,
    peer_label: &str,
    scale_label: &Arc<Mutex<String>>,
    hud_note: &Arc<Mutex<Option<(String, Instant)>>>,
    hud_notify: &Arc<Notify>,
) -> bool {
    let fps = prefs.fps.load(Ordering::Relaxed);
    let yuv444 = prefs.yuv444.load(Ordering::Relaxed);
    let fluid_motion = prefs.fluid_motion.load(Ordering::Relaxed);
    let cur_tier = prefs.active_tier();
    let hevc = cur_tier.uses_hevc();
    let plan_fps = if fps == 0 { 60 } else { fps };
    let sync_toolbar = |res: StreamResolution, scale: DisplayScaleMode, mon: u8, muted: bool| {
        emit_full_toolbar_state(
            proxy,
            res,
            scale,
            topology,
            mon,
            prefs,
            muted,
            clipboard_sync_enabled.load(Ordering::Acquire),
        );
    };

    let apply_resolution = |next_res: StreamResolution,
                            last: &mut StreamPlan,
                            pending_resize: &mut Option<tokio::time::Instant>|
     -> bool {
        *resolution.lock() = next_res;
        *pending_resize = None;
        let host = *topology.effective_host_dims.lock();
        let cur_fps = prefs.fps.load(Ordering::Relaxed);
        let cur_plan_fps = if cur_fps == 0 { 60 } else { cur_fps };
        let tier_now = prefs.active_tier();
        let plan = plan_for_tier(next_res, host, last_window, cur_plan_fps, tier_now);
        *last = plan;
        // Changing `编码分辨率` adjusts ONLY the encoded/transmitted video stream dimensions
        // (`StreamViewport`) and NEVER modifies the controlled Host's actual screen resolution!
        for msg in resolution_only_control_messages(plan, cur_fps, false) {
            if out.send(msg).is_err() {
                return false;
            }
        }
        let req_max = next_res.max_output(last_window.unwrap_or(host));
        let note = if (req_max.0 > host.0 || req_max.1 > host.1)
            && next_res != StreamResolution::Native
        {
            format!(
                "编码分辨率 {} (按当前屏幕原生 {}x{} 传输 · 被控屏幕分辨率保持不变)",
                next_res.label(),
                plan.output.0,
                plan.output.1
            )
        } else {
            format!(
                "编码分辨率 {} ({}x{} · 被控屏幕分辨率保持不变)",
                next_res.label(),
                plan.output.0,
                plan.output.1
            )
        };
        *hud_note.lock() = Some((note, Instant::now()));
        sync_toolbar(
            next_res,
            *scale_mode.lock(),
            active_monitor.load(Ordering::Relaxed),
            audio_muted.load(Ordering::Relaxed),
        );
        hud_notify.notify_one();
        true
    };

    match action {
        ViewportAction::CycleResolution => {
            let next_res = resolution.lock().next();
            if !apply_resolution(next_res, last, pending_resize) {
                return false;
            }
        }
        ViewportAction::SetResolution(next_res) => {
            if !apply_resolution(next_res, last, pending_resize) {
                return false;
            }
        }
        ViewportAction::ScaleChanged(mode) => {
            *scale_mode.lock() = mode;
            *scale_label.lock() = mode.zh_label().to_string();
            *hud_note.lock() = Some((format!("画面缩放: {}", mode.zh_label()), Instant::now()));
            sync_toolbar(
                *resolution.lock(),
                mode,
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::SetFpsCap(new_fps) => {
            prefs.fps.store(new_fps, Ordering::Relaxed);
            let cur_res = *resolution.lock();
            let host = *topology.effective_host_dims.lock();
            let is_owned_vdd = topology.active_is_owned_vdd.load(Ordering::Relaxed);
            let next_plan_fps = if new_fps == 0 { 60 } else { new_fps };
            let plan = plan_for_tier(cur_res, host, last_window, next_plan_fps, cur_tier);
            *last = plan;
            for msg in stream_control_messages_with_policy(
                plan,
                new_fps,
                bitrate_mbps,
                yuv444,
                hevc,
                fluid_motion,
            ) {
                if (!is_owned_vdd || cur_tier.clamps_to_1080p())
                    && matches!(msg, ControlMessage::SetVirtualDisplayMode { .. })
                {
                    continue;
                }
                if out.send(msg).is_err() {
                    return false;
                }
            }
            let lbl = if new_fps == 0 {
                "Auto".to_string()
            } else {
                format!("{new_fps} FPS")
            };
            *hud_note.lock() = Some((format!("帧率上限: {lbl}"), Instant::now()));
            sync_toolbar(
                cur_res,
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::SetDegradeMode(mode) => {
            if mode == 2 && !prefs.can_use_hw_yuv444() {
                let why = if cur_tier != CodecTier::HevcHardware {
                    "当前会话已降级至 H.264/软编，不支持硬件 4:4:4".to_string()
                } else {
                    let stored = prefs.yuv444_unavailable_reason.lock().clone();
                    if stored.is_empty() {
                        "当前双端显卡不支持硬件 HEVC 4:4:4 编解码".to_string()
                    } else {
                        stored
                    }
                };
                *hud_note.lock() = Some((
                    format!("告警: 无法开启 4:4:4 原画（{why}），已保持硬件加速"),
                    Instant::now(),
                ));
                sync_toolbar(
                    *resolution.lock(),
                    *scale_mode.lock(),
                    active_monitor.load(Ordering::Relaxed),
                    audio_muted.load(Ordering::Relaxed),
                );
                hud_notify.notify_one();
                return true;
            }
            let (new_yuv, new_fluid, desc) = match mode {
                1 => (false, true, "极致跟手流畅"),
                2 => (true, false, "YUV 4:4:4 原画"),
                _ => (false, false, "文字办公锐利"),
            };
            prefs.yuv444.store(new_yuv, Ordering::Relaxed);
            prefs.fluid_motion.store(new_fluid, Ordering::Relaxed);
            let cur_res = *resolution.lock();
            let host = *topology.effective_host_dims.lock();
            let is_owned_vdd = topology.active_is_owned_vdd.load(Ordering::Relaxed);
            let plan = if new_yuv {
                cur_res.plan(host, last_window, plan_fps)
            } else {
                plan_for_tier(cur_res, host, last_window, plan_fps, cur_tier)
            };
            *last = plan;
            for msg in stream_control_messages_with_policy(
                plan,
                fps,
                bitrate_mbps,
                new_yuv,
                hevc,
                new_fluid,
            ) {
                if (!is_owned_vdd || cur_tier.clamps_to_1080p())
                    && matches!(msg, ControlMessage::SetVirtualDisplayMode { .. })
                {
                    continue;
                }
                if out.send(msg).is_err() {
                    return false;
                }
            }
            if !new_fluid && out.send(ControlMessage::SetDegradePolicy { fluid_motion: false }).is_err() {
                return false;
            }
            *hud_note.lock() = Some((format!("画质模式: {desc}"), Instant::now()));
            sync_toolbar(
                cur_res,
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::CycleMonitor | ViewportAction::SelectMonitor(_) => {
            let cur = active_monitor.load(Ordering::Relaxed);
            let monitor_count = topology.monitor_count.load(Ordering::Relaxed).max(1);
            match resolve_monitor_target(&action, cur, monitor_count) {
                Ok(next) => {
                    active_monitor.store(next, Ordering::Relaxed);
                    if out
                        .send(ControlMessage::SwitchMonitor {
                            monitor_index: next,
                        })
                        .is_err()
                    {
                        return false;
                    }
                    *hud_note.lock() = Some((
                        format!("已切换至屏幕 {}/{}", next + 1, monitor_count),
                        Instant::now(),
                    ));
                    sync_toolbar(
                        *resolution.lock(),
                        *scale_mode.lock(),
                        next,
                        audio_muted.load(Ordering::Relaxed),
                    );
                }
                Err(msg) => {
                    *hud_note.lock() = Some((msg, Instant::now()));
                }
            }
            hud_notify.notify_one();
        }
        ViewportAction::ToggleVirtualDisplay => {
            let enable = !topology.vdd_enabled.load(Ordering::Relaxed);
            let (mut req_w, mut req_h) = *prefs.vdd_dims.lock();
            if enable && (req_w < 1920 || req_h < 1080) {
                let (dw, dh) = desired_vdd_initial_dims(*resolution.lock(), None);
                if dw >= 1920 && dh >= 1080 {
                    req_w = dw;
                    req_h = dh;
                } else {
                    req_w = 2560;
                    req_h = 1440;
                }
                *prefs.vdd_dims.lock() = (req_w, req_h);
            }
            if out
                .send(ControlMessage::SetVirtualDisplayEnabled {
                    enabled: enable,
                    width: req_w,
                    height: req_h,
                    refresh_hz: u16::from(plan_fps.max(60)),
                })
                .is_err()
            {
                return false;
            }
            *hud_note.lock() = Some((
                if enable {
                    format!("正在新建虚拟第二屏 ({req_w}x{req_h})，保留屏幕 1...")
                } else {
                    "正在删除虚拟第二屏，切回屏幕 1...".to_string()
                },
                Instant::now(),
            ));
            hud_notify.notify_one();
        }
        ViewportAction::RemoveVirtualDisplay => {
            let (req_w, req_h) = *prefs.vdd_dims.lock();
            if out
                .send(ControlMessage::SetVirtualDisplayEnabled {
                    enabled: false,
                    width: req_w,
                    height: req_h,
                    refresh_hz: u16::from(plan_fps.max(60)),
                })
                .is_err()
            {
                return false;
            }
            *hud_note.lock() = Some(("正在删除虚拟第二屏，切回屏幕 1...".to_string(), Instant::now()));
            hud_notify.notify_one();
        }
        ViewportAction::OpenRemoteTerminal { shell, cols, rows } => {
            if (granted_caps & CAP_REMOTE_TERMINAL) == 0 {
                *hud_note.lock() = Some((
                    "告警: 被控端版本过旧或未授权远程终端，请升级被控端后重试".to_string(),
                    Instant::now(),
                ));
                hud_notify.notify_one();
            } else {
                spawn_remote_terminal_session(
                    conn_files.clone(),
                    proxy.clone(),
                    peer_label.to_string(),
                    shell,
                    cols,
                    rows,
                    hud_note.clone(),
                    hud_notify.clone(),
                );
            }
        }
        ViewportAction::ListRemoteTerminalShells => {
            if (granted_caps & CAP_REMOTE_TERMINAL) == 0 {
                let _ = proxy.send_event(ViewportEvent::UpdateHostTerminalShells {
                    session_id: 0,
                    available_shells: Vec::new(),
                    os_name: String::new(),
                    error: Some("被控端版本过旧或未授权远程终端，请升级被控端后重试".into()),
                });
            } else {
                spawn_fetch_host_terminal_shells(conn_files.clone(), proxy.clone());
            }
        }
        ViewportAction::SetVddResolution { width, height } => {
            *prefs.vdd_dims.lock() = (width, height);
            let target_stream_res = if width >= 3800 {
                StreamResolution::Fixed2160p
            } else if width >= 2500 {
                StreamResolution::Fixed1440p
            } else {
                StreamResolution::Fixed1080p
            };
            *resolution.lock() = target_stream_res;
            if topology.vdd_enabled.load(Ordering::Relaxed) {
                if out
                    .send(ControlMessage::SetVirtualDisplayMode {
                        width,
                        height,
                        refresh_hz: u16::from(plan_fps.max(60)),
                    })
                    .is_err()
                {
                    return false;
                }
                let plan =
                    plan_for_tier(target_stream_res, MAX_STREAM_DIMS, last_window, plan_fps, cur_tier);
                *last = plan;
                for msg in stream_control_messages_with_policy(
                    plan,
                    fps,
                    bitrate_mbps,
                    yuv444,
                    hevc,
                    fluid_motion,
                ) {
                    if matches!(msg, ControlMessage::SetVirtualDisplayMode { .. }) {
                        continue;
                    }
                    if out.send(msg).is_err() {
                        return false;
                    }
                }
                *hud_note.lock() = Some((
                    format!("虚拟屏已切换至 {width}x{height}"),
                    Instant::now(),
                ));
            } else {
                if out
                    .send(ControlMessage::SetVirtualDisplayEnabled {
                        enabled: true,
                        width,
                        height,
                        refresh_hz: u16::from(plan_fps.max(60)),
                    })
                    .is_err()
                {
                    return false;
                }
                *hud_note.lock() = Some((
                    format!("正在开启 {width}x{height} 虚拟第二屏..."),
                    Instant::now(),
                ));
            }
            sync_toolbar(
                target_stream_res,
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::MatchViewerVirtualDisplay {
            width,
            height,
            dpi_percent,
        } => {
            *prefs.vdd_dims.lock() = (width, height);
            prefs.vdd_dpi.store(dpi_percent, Ordering::Relaxed);
            *resolution.lock() = StreamResolution::Native;
            if topology.vdd_enabled.load(Ordering::Relaxed) {
                if out
                    .send(ControlMessage::SetVirtualDisplayMode {
                        width,
                        height,
                        refresh_hz: u16::from(plan_fps.max(60)),
                    })
                    .is_err()
                {
                    return false;
                }
                if out
                    .send(ControlMessage::SetVirtualDisplayDpi { dpi_percent })
                    .is_err()
                {
                    return false;
                }
                let plan = plan_for_tier(
                    StreamResolution::Native,
                    (width, height),
                    last_window,
                    plan_fps,
                    cur_tier,
                );
                *last = plan;
                for msg in stream_control_messages_with_policy(
                    plan,
                    fps,
                    bitrate_mbps,
                    yuv444,
                    hevc,
                    fluid_motion,
                ) {
                    if matches!(msg, ControlMessage::SetVirtualDisplayMode { .. }) {
                        continue;
                    }
                    if out.send(msg).is_err() {
                        return false;
                    }
                }
                *hud_note.lock() = Some((
                    format!("虚拟屏已一键匹配当前屏 ({width}x{height} @ {dpi_percent}%)"),
                    Instant::now(),
                ));
            } else {
                if out
                    .send(ControlMessage::SetVirtualDisplayEnabled {
                        enabled: true,
                        width,
                        height,
                        refresh_hz: u16::from(plan_fps.max(60)),
                    })
                    .is_err()
                {
                    return false;
                }
                if out
                    .send(ControlMessage::SetVirtualDisplayDpi { dpi_percent })
                    .is_err()
                {
                    return false;
                }
                *hud_note.lock() = Some((
                    format!("正在按主控屏规格开启虚拟屏 ({width}x{height} @ {dpi_percent}%)..."),
                    Instant::now(),
                ));
            }
            sync_toolbar(
                StreamResolution::Native,
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::ToggleSwapCtrlCmd => {
            let next = !prefs.swap_ctrl_cmd.load(Ordering::Acquire);
            prefs.swap_ctrl_cmd.store(next, Ordering::Release);
            *hud_note.lock() = Some((
                if next {
                    "已开启 Ctrl ⇄ Cmd 跨系统键位互换"
                } else {
                    "已关闭 Ctrl ⇄ Cmd 键位互换（恢复原生键位）"
                }
                .to_string(),
                Instant::now(),
            ));
            sync_toolbar(
                *resolution.lock(),
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::SetVddDpi(dpi) => {
            prefs.vdd_dpi.store(dpi, Ordering::Relaxed);
            if out
                .send(ControlMessage::SetVirtualDisplayDpi { dpi_percent: dpi })
                .is_err()
            {
                return false;
            }
            *hud_note.lock() = Some((format!("虚拟屏 DPI 缩放: {dpi}%"), Instant::now()));
            sync_toolbar(
                *resolution.lock(),
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::ToggleAudioMute => {
            if let Some(ref audio) = audio_handle {
                let muted = audio.toggle_muted();
                audio_muted.store(muted, Ordering::Relaxed);
                if (granted_caps & CAP_AUDIO_CONTROL) != 0 {
                    let _ = out.send(ControlMessage::SetAudioMuted { muted });
                }
                *hud_note.lock() = Some((
                    if muted { "音频: 已静音" } else { "音频: 已开启" }.to_string(),
                    Instant::now(),
                ));
                sync_toolbar(
                    *resolution.lock(),
                    *scale_mode.lock(),
                    active_monitor.load(Ordering::Relaxed),
                    muted,
                );
            } else {
                audio_muted.store(true, Ordering::Relaxed);
                *hud_note.lock() = Some((
                    "被控端未开启远程音频通道".to_string(),
                    Instant::now(),
                ));
                sync_toolbar(
                    *resolution.lock(),
                    *scale_mode.lock(),
                    active_monitor.load(Ordering::Relaxed),
                    true,
                );
            }
            hud_notify.notify_one();
        }
        ViewportAction::ToggleClipboardSync => {
            let next = !clipboard_sync_enabled.load(Ordering::Acquire);
            clipboard_hub.set_sync_enabled(next);
            *hud_note.lock() = Some((
                if next {
                    "共享剪贴板: 已开启（主被控与多设备间按需双向同步）"
                } else {
                    "共享剪贴板: 已关闭（已禁止主被控相互复制粘贴）"
                }
                .to_string(),
                Instant::now(),
            ));
            sync_toolbar(
                *resolution.lock(),
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::PullRemoteClipboardFiles => {
            clipboard_hub.trigger_manual_pull_to_local();
        }
        ViewportAction::ToggleViewOnly => {
            let next = !prefs.view_only.load(Ordering::Acquire);
            prefs.view_only.store(next, Ordering::Release);
            if (granted_caps & CAP_VIEW_ONLY_CONTROL) != 0 {
                let _ = out.send(ControlMessage::SetViewOnlyMode { enabled: next });
            }
            *hud_note.lock() = Some((
                if next {
                    "仅观看模式: 已开启（已拦截主控端与被控端全部键鼠操作）"
                } else {
                    "仅观看模式: 已关闭（已恢复远控键鼠操作）"
                }
                .to_string(),
                Instant::now(),
            ));
            sync_toolbar(
                *resolution.lock(),
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::TogglePrivacyScreen => {
            if (granted_caps & CAP_PRIVACY_SCREEN) == 0 {
                prefs.privacy_screen.store(false, Ordering::Release);
                *hud_note.lock() = Some((
                    "告警: 被控端版本不支持隐私屏防窥，请升级被控端至最新版本".to_string(),
                    Instant::now(),
                ));
            } else {
                let next = !prefs.privacy_screen.load(Ordering::Acquire);
                prefs.privacy_screen.store(next, Ordering::Release);
                let lock_inp = prefs.block_local_input.load(Ordering::Acquire);
                let _ = out.send(ControlMessage::SetPrivacyScreen {
                    enabled: next,
                    block_local_input: lock_inp,
                });
                *hud_note.lock() = Some((
                    if next {
                        "正在开启被控端隐私屏防窥..."
                    } else {
                        "正在关闭被控端隐私屏防窥..."
                    }
                    .to_string(),
                    Instant::now(),
                ));
            }
            sync_toolbar(
                *resolution.lock(),
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::ToggleBlockLocalInput => {
            if (granted_caps & CAP_PRIVACY_SCREEN) == 0 {
                prefs.block_local_input.store(false, Ordering::Release);
                *hud_note.lock() = Some((
                    "告警: 被控端版本不支持锁定物理键鼠，请升级被控端至最新版本".to_string(),
                    Instant::now(),
                ));
            } else {
                let next = !prefs.block_local_input.load(Ordering::Acquire);
                prefs.block_local_input.store(next, Ordering::Release);
                let curtain = prefs.privacy_screen.load(Ordering::Acquire);
                let _ = out.send(ControlMessage::SetPrivacyScreen {
                    enabled: curtain,
                    block_local_input: next,
                });
                *hud_note.lock() = Some((
                    if next {
                        "正在锁定被控端物理键鼠输入..."
                    } else {
                        "正在解除被控端物理键鼠锁定..."
                    }
                    .to_string(),
                    Instant::now(),
                ));
            }
            sync_toolbar(
                *resolution.lock(),
                *scale_mode.lock(),
                active_monitor.load(Ordering::Relaxed),
                audio_muted.load(Ordering::Relaxed),
            );
            hud_notify.notify_one();
        }
        ViewportAction::ExportDiagnostics => {
            if let Some(exporter) = DIAGNOSTICS_EXPORTER.get().cloned() {
                let peer = peer_label.to_string();
                let note_ref = hud_note.clone();
                let wake_ref = hud_notify.clone();
                tokio::task::spawn_blocking(move || {
                    let msg = match exporter(&peer) {
                        Ok(path) => format!("已导出诊断日志包: {path}"),
                        Err(err) => format!("告警: 导出诊断日志失败（{err}）"),
                    };
                    *note_ref.lock() = Some((msg, Instant::now()));
                    wake_ref.notify_one();
                });
            } else {
                *hud_note.lock() = Some((
                    "当前运行模式未注册诊断日志导出器".to_string(),
                    Instant::now(),
                ));
                hud_notify.notify_one();
            }
        }
        ViewportAction::SendCtrlAltDel => {
            if prefs.view_only.load(Ordering::Acquire) {
                *hud_note.lock() = Some((
                    "仅观看模式已开启，已拦截 Ctrl+Alt+Del".into(),
                    Instant::now(),
                ));
                hud_notify.notify_one();
                return true;
            }
            let _ = out.send(ControlMessage::SendCtrlAltDel);
            *hud_note.lock() = Some(("已发送 Ctrl+Alt+Del".into(), Instant::now()));
            hud_notify.notify_one();
        }
        ViewportAction::SendCombo("win") => {
            if prefs.view_only.load(Ordering::Acquire) {
                return true;
            }
            // Space synthetic Win Down -> 25 ms -> Win Up asynchronously so Windows 11
            // StartMenuExperienceHost reliably registers toolbar Win clicks.
            let tx = input_tx_ctrl.clone();
            tokio::spawn(async move {
                let _ = tx.send(InputEvent::KeyScanCode {
                    scan_code: 0x5B,
                    extended: true,
                    pressed: true,
                });
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = tx.send(InputEvent::KeyScanCode {
                    scan_code: 0x5B,
                    extended: true,
                    pressed: false,
                });
            });
        }
        ViewportAction::SendCombo("taskmgr") => {
            if prefs.view_only.load(Ordering::Acquire) {
                return true;
            }
            // Ctrl (0x1D) + Shift (0x2A) + Esc (0x01)
            for &(sc, ext, pressed) in &[
                (0x1Du16, false, true),
                (0x2A, false, true),
                (0x01, false, true),
                (0x01, false, false),
                (0x2A, false, false),
                (0x1D, false, false),
            ] {
                let _ = input_tx_ctrl.send(InputEvent::KeyScanCode {
                    scan_code: sc,
                    extended: ext,
                    pressed,
                });
            }
            *hud_note.lock() = Some(("已发送任务管理器快捷键".into(), Instant::now()));
            hud_notify.notify_one();
        }
        ViewportAction::SendCombo("lock") => {
            if prefs.view_only.load(Ordering::Acquire) {
                return true;
            }
            // Win (0x5B ext) + L (0x26)
            for &(sc, ext, pressed) in &[
                (0x5Bu16, true, true),
                (0x26, false, true),
                (0x26, false, false),
                (0x5B, true, false),
            ] {
                let _ = input_tx_ctrl.send(InputEvent::KeyScanCode {
                    scan_code: sc,
                    extended: ext,
                    pressed,
                });
            }
            *hud_note.lock() = Some(("已发送 Win+L 远程锁屏".into(), Instant::now()));
            hud_notify.notify_one();
        }
        other => handle_file_overlay_action(other, conn_files, proxy),
    }
    true
}

/// After staying paused (minimized, inactive background tab, or covered by embedded terminal)
/// for this long, the decode worker releases its hardware/software decoder context & DPB surface
/// pool to return ~100-250 MB of RAM/VRAM to the OS, reopening seamlessly on the next IDR frame.
const IDLE_DECODER_RELEASE_AFTER: Duration = Duration::from_secs(30);

/// Pure predicate deciding whether a session's remote desktop video stream & decoder should pause.
#[inline]
fn should_pause_video_stream(
    window_minimized: bool,
    session_active: bool,
    terminal_overlay_active: bool,
) -> bool {
    window_minimized || !session_active || terminal_overlay_active
}

#[allow(clippy::too_many_arguments)]
async fn drive_viewport_controls(
    size_rx: &mut UnboundedReceiver<(u32, u32)>,
    action_rx: &mut UnboundedReceiver<ViewportAction>,
    mut degrade_rx: UnboundedReceiver<TierDegradeTransition>,
    granted_caps: u32,
    out: UnboundedSender<ControlMessage>,
    input_tx_ctrl: UnboundedSender<InputEvent>,
    conn_files: QuicConnection,
    proxy: SessionEventTarget,
    resolution: Arc<Mutex<StreamResolution>>,
    scale_mode: Arc<Mutex<DisplayScaleMode>>,
    topology: Arc<SharedDisplayTopology>,
    prefs: Arc<RuntimeToolbarPrefs>,
    bitrate_mbps: u32,
    mut last: StreamPlan,
    active_monitor: Arc<AtomicU8>,
    audio_handle: Option<Arc<ViewerAudioHandle>>,
    audio_muted: Arc<AtomicBool>,
    scale_label: Arc<Mutex<String>>,
    hud_note: Arc<Mutex<Option<(String, Instant)>>>,
    hud_notify: Arc<Notify>,
    clipboard_hub: Arc<ClipboardHub>,
    mod_reset_flag: Arc<AtomicBool>,
    decode_queue: BoundedDecodeQueue,
    video_paused: Arc<AtomicBool>,
    need_pli_keyframe: Arc<AtomicBool>,
    ack_notify: Arc<Notify>,
    user_disconnected: Arc<AtomicBool>,
    session_active: Arc<AtomicBool>,
    clipboard_sync_enabled: Arc<AtomicBool>,
    peer_label: String,
) {
    let mut last_window: Option<(u32, u32)> = None;
    let mut pending_resize: Option<tokio::time::Instant> = None;
    let mut window_minimized = false;
    let mut terminal_overlay_active = false;
    let mut video_paused_sent = video_paused.load(Ordering::Acquire);
    if video_paused_sent && (granted_caps & CAP_VIDEO_PAUSE) != 0 {
        let _ = out.send(ControlMessage::SetVideoPaused { paused: true });
    }

    let mut sync_video_pause = |win_min: bool, active: bool, term_active: bool| -> bool {
        let want_paused = should_pause_video_stream(win_min, active, term_active);
        if want_paused == video_paused_sent {
            return want_paused;
        }
        video_paused_sent = want_paused;
        video_paused.store(want_paused, Ordering::Release);
        if want_paused {
            decode_queue.clear_for_pause();
            if (granted_caps & CAP_VIDEO_PAUSE) != 0 {
                let _ = out.send(ControlMessage::SetVideoPaused { paused: true });
            }
        } else {
            let _ = decode_queue.flush_for_restore();
            if (granted_caps & CAP_VIDEO_PAUSE) != 0 {
                let _ = out.send(ControlMessage::SetVideoPaused { paused: false });
            }
            need_pli_keyframe.store(true, Ordering::Relaxed);
            ack_notify.notify_one();
        }
        want_paused
    };

    let emit_toolbar = || {
        emit_full_toolbar_state(
            &proxy,
            *resolution.lock(),
            *scale_mode.lock(),
            &topology,
            active_monitor.load(Ordering::Relaxed),
            &prefs,
            audio_muted.load(Ordering::Relaxed),
            clipboard_sync_enabled.load(Ordering::Acquire),
        );
    };
    emit_toolbar();

    loop {
        let sleep_fut = async {
            if let Some(deadline) = pending_resize {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            _ = topology.notify.notified() => {
                emit_toolbar();
                let cur_res = *resolution.lock();
                let host = *topology.effective_host_dims.lock();
                let fps = prefs.fps.load(Ordering::Relaxed);
                let plan_fps = if fps == 0 { 60 } else { fps };
                let tier_now = prefs.active_tier();
                let plan = plan_for_tier(cur_res, host, last_window, plan_fps, tier_now);
                if plan.output != last.output || plan.max_output != last.max_output {
                    last = plan;
                    // Do not re-emit `SetVirtualDisplayMode` in response to `DisplayTopologyChanged`,
                    // and only send `StreamViewport` so active bitrate / ABR stays intact.
                    for msg in resolution_only_control_messages(plan, fps, false) {
                        if out.send(msg).is_err() {
                            return;
                        }
                    }
                }
            }
            maybe_size = size_rx.recv() => {
                let Some(size) = maybe_size else {
                    user_disconnected.store(true, Ordering::Relaxed);
                    break;
                };
                let delay_ms = if last_window.is_none() { 120 } else { 350 };
                last_window = Some(size);
                if resolution.lock().follows_window() {
                    pending_resize =
                        Some(tokio::time::Instant::now() + Duration::from_millis(delay_ms));
                }
            }
            _ = sleep_fut, if pending_resize.is_some() => {
                pending_resize = None;
                let cur_res = *resolution.lock();
                if cur_res.follows_window() {
                    let host = *topology.effective_host_dims.lock();
                    let fps = prefs.fps.load(Ordering::Relaxed);
                    let plan_fps = if fps == 0 { 60 } else { fps };
                    let tier_now = prefs.active_tier();
                    let plan = plan_for_tier(cur_res, host, last_window, plan_fps, tier_now);
                    if plan.output != last.output {
                        last = plan;
                        for msg in resolution_only_control_messages(plan, fps, false) {
                            if out.send(msg).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            Some(tr) = degrade_rx.recv() => {
                emit_toolbar();
                // Only send `RequestCodecTier` when the Viewer's own decoder degraded (`!tr.from_host`);
                // never echo a Host-originated `ReportActiveCodecTier` back as a permanent CAVLC lock.
                if !tr.from_host
                    && (granted_caps & CAP_CODEC_NEGOTIATION) != 0
                    && out
                        .send(ControlMessage::RequestCodecTier {
                            tier: tr.to.to_u8(),
                            reason: tr.wire_reason.clone(),
                        })
                        .is_err()
                {
                    return;
                }
                let cur_res = *resolution.lock();
                let host = *topology.effective_host_dims.lock();
                let fps = prefs.fps.load(Ordering::Relaxed);
                let plan_fps = if fps == 0 { 60 } else { fps };
                let yuv444 = prefs.yuv444.load(Ordering::Relaxed);
                let fluid_motion = prefs.fluid_motion.load(Ordering::Relaxed);
                let plan = plan_for_tier(cur_res, host, last_window, plan_fps, tr.to);
                last = plan;
                for msg in stream_control_messages_with_policy(
                    plan,
                    fps,
                    bitrate_mbps,
                    yuv444,
                    tr.to.uses_hevc(),
                    fluid_motion,
                ) {
                    // Never shrink virtual/physical desktop resolution during codec fallback.
                    if matches!(msg, ControlMessage::SetVirtualDisplayMode { .. }) {
                        continue;
                    }
                    if out.send(msg).is_err() {
                        return;
                    }
                }
            }
            maybe_action = action_rx.recv() => {
                let Some(action) = maybe_action else {
                    user_disconnected.store(true, Ordering::Relaxed);
                    break;
                };
                if let ViewportAction::SetSessionActive(active) = action {
                    session_active.store(active, Ordering::Release);
                    let effective_muted = !active || audio_muted.load(Ordering::Relaxed);
                    if let Some(ref audio) = audio_handle {
                        audio.set_muted(effective_muted);
                    }
                    if (granted_caps & CAP_AUDIO_CONTROL) != 0 {
                        let _ = out.send(ControlMessage::SetAudioMuted {
                            muted: effective_muted,
                        });
                    }
                    if !active {
                        mod_reset_flag.store(true, Ordering::Release);
                    }
                    let is_now_paused =
                        sync_video_pause(window_minimized, active, terminal_overlay_active);
                    if active {
                        emit_toolbar();
                        if (granted_caps & CAP_CURSOR_SHAPE_RESYNC) != 0 {
                            let _ = out.send(ControlMessage::RequestCursorShape);
                        }
                        if !is_now_paused {
                            need_pli_keyframe.store(true, Ordering::Relaxed);
                            ack_notify.notify_one();
                        }
                    }
                    continue;
                }
                if matches!(
                    action,
                    ViewportAction::SwitchSession(_)
                        | ViewportAction::CycleNextSession
                        | ViewportAction::DisconnectSession(_)
                        | ViewportAction::DisconnectCurrentSession
                ) {
                    continue;
                }
                if matches!(action, ViewportAction::WindowFocused) {
                    if matches!(proxy, SessionEventTarget::Direct(_)) {
                        clipboard_hub.on_window_focused();
                    }
                    if session_active.load(Ordering::Acquire) {
                        emit_toolbar();
                    }
                    continue;
                }
                if matches!(action, ViewportAction::WindowBlurred) {
                    mod_reset_flag.store(true, Ordering::Release);
                    if matches!(proxy, SessionEventTarget::Direct(_)) {
                        clipboard_hub.on_window_blurred();
                    }
                    continue;
                }
                if let ViewportAction::WindowMinimized(is_min) = action {
                    window_minimized = is_min;
                    let is_now_paused = sync_video_pause(
                        window_minimized,
                        session_active.load(Ordering::Acquire),
                        terminal_overlay_active,
                    );
                    if !is_min && !is_now_paused && decode_queue.flush_for_restore() {
                        need_pli_keyframe.store(true, Ordering::Relaxed);
                        ack_notify.notify_one();
                    }
                    continue;
                }
                if let ViewportAction::TerminalOverlayActive(active) = action {
                    terminal_overlay_active = active;
                    let _ = sync_video_pause(
                        window_minimized,
                        session_active.load(Ordering::Acquire),
                        terminal_overlay_active,
                    );
                    continue;
                }
                if matches!(action, ViewportAction::RequestCursorShapeRefresh) {
                    if (granted_caps & CAP_CURSOR_SHAPE_RESYNC) != 0 {
                        let _ = out.send(ControlMessage::RequestCursorShape);
                    }
                    continue;
                }
                if matches!(action, ViewportAction::Disconnect) {
                    user_disconnected.store(true, Ordering::Relaxed);
                    let _ = out.send(ControlMessage::Disconnect {
                        reason: "viewer disconnected".into(),
                    });
                    tokio::time::sleep(Duration::from_millis(35)).await;
                    conn_files.close(1u32.into(), b"viewer disconnected");
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    return;
                }
                if !handle_viewport_action(
                    action,
                    granted_caps,
                    &out,
                    &input_tx_ctrl,
                    &conn_files,
                    &proxy,
                    &resolution,
                    &scale_mode,
                    &topology,
                    &prefs,
                    bitrate_mbps,
                    &mut last,
                    last_window,
                    &mut pending_resize,
                    &active_monitor,
                    &audio_handle,
                    &audio_muted,
                    &clipboard_sync_enabled,
                    &clipboard_hub,
                    &peer_label,
                    &scale_label,
                    &hud_note,
                    &hud_notify,
                )
                .await
                {
                    return;
                }
            }
        }
    }
}

/// Phase 3 L9 (07-phase3-design doc §2.2 V-C): holds this Viewer's own round-1 P2P candidate
/// gather, started as soon as the fast-path socket is bound (right after `UdpFastPathOffer`)
/// instead of waiting for the Host's round-1 `P2pUdpCandidates` to arrive first. Those two ~400ms
/// gathers used to run back-to-back; starting ours early overlaps them.
///
/// `fp` is kept so a later `P2pUdpCandidates` can confirm this precollection was started for the
/// *current* fast path (a new `UdpFastPathOffer` replaces `viewer_udp_fp` with a fresh instance,
/// which must not be answered with a gather that ran against a socket that no longer exists).
struct PrecollectedCandidates {
    fp: Arc<aether_net::udp_fastpath::UdpFastPath>,
    started_at: Instant,
    handle: tokio::task::JoinHandle<ControlMessage>,
}

/// Phase 3 A8 (05-phase3-design doc §2.6 A8): is this QUIC path LAN-grade enough that NACK
/// retransmit requests should always go via QUIC, never the fast path? Whether to keep that
/// policy at all is out of scope here -- the doc's own §6 point 4 flags its original motivation
/// as unconfirmed, so this function only ever picks the classification *source*, never removes
/// or weakens the policy that reads its result.
///
/// `use_path_class`: when `false` (the default -- `AETHER_PATH_ARBITER` off or
/// `CAP_MEDIA_PATH_V2` not granted), reproduces the exact pre-A8 ad hoc formula byte-for-byte,
/// including its `rtt == 0` quirk (an unmeasured RTT reads as "LAN"). When `true`, classifies
/// through the same `PathClass::classify` pure function Host's shadow arbiter already uses (fed
/// by this same QUIC-only observation -- no `ControlMessage` needed, since this classifies
/// Viewer's own view of the QUIC path, not Host's real pick; 05 doc §2.7: uplink/NACK is "each
/// end decides its own sending direction, using the same cost function", not Host-authoritative),
/// which additionally requires `rtt > 0`.
///
/// A free function (not inlined into the `compute_nack_grace` closure) specifically so it can be
/// unit-tested directly instead of only reachable through that closure's captured thread state.
fn classify_is_lan_nack(stats: Option<&aether_net::ActivePathStats>, use_path_class: bool) -> bool {
    if use_path_class {
        use aether_net::path_policy::{Carrier, PathClass, PathKind, Transport};
        stats.is_some_and(|p| {
            let kind = if p.is_direct {
                PathKind::from_direct_mode_label(p.mode_label)
            } else {
                PathKind::QuicRelay
            };
            PathClass::classify(Carrier::new(Transport::Quic, kind), p.rtt).is_low_rtt
        })
    } else {
        stats.is_some_and(|p| p.is_direct && p.rtt < Duration::from_millis(8))
    }
}

async fn run_viewer_streams(
    session: ViewerSession,
    proxy: SessionEventTarget,
    input_rx: Arc<tokio::sync::Mutex<UnboundedReceiver<InputEvent>>>,
    file_rx: &mut UnboundedReceiver<DroppedFileBatch>,
    size_rx: &mut UnboundedReceiver<(u32, u32)>,
    action_rx: &mut UnboundedReceiver<ViewportAction>,
    setup: ViewerStreamConfig,
) -> SessionExitState {
    let epoch = Instant::now();
    let granted_caps = session.granted_caps;
    // Phase 3 A8 (05-phase3-design doc §2.6 A8), `AETHER_PATH_ARBITER=1` + `CAP_MEDIA_PATH_V2`,
    // default off: gates the NACK-path classification source swap in the `aether-fec-reasm`
    // thread below. Captured once here (plain `bool`, `Copy`) rather than re-deriving it from
    // `granted_caps` inside that thread's closure, matching the `media_path_v2_granted` naming
    // already used for the equivalent Host-side flag in `presenter.rs`.
    let media_path_v2_granted = (granted_caps & CAP_MEDIA_PATH_V2) != 0;
    let keepalive_ep = session.endpoint_handle();
    let local_iface_ips = session.local_interface_ips();
    let monitor_count = session.monitor_count.max(1);
    let active_monitor = Arc::new(AtomicU8::new(setup.start_monitor));
    let resolution_state = Arc::new(Mutex::new(setup.resolution));
    let scale_state = Arc::new(Mutex::new(setup.initial_scale));
    let relay_forced_fb = session.relay_forced;
    let nat_summary_fb = session.nat_summary.clone();
    let conn_dgram = session.conn.clone();
    let conn_reliable = session.conn.clone();
    let conn_files = session.conn.clone();
    if (granted_caps & CAP_REMOTE_TERMINAL) != 0 {
        spawn_fetch_host_terminal_shells(conn_files.clone(), proxy.clone());
    }
    let conn_ctrl_files = session.conn.clone();
    let conn_hud = session.conn.clone();
    let proxy_decode = proxy.clone();
    let proxy_stats = proxy.clone();
    let proxy_ctrl = proxy.clone();
    let mut ctrl_tx = session.ctrl_tx;
    let (ctrl_out_tx, mut ctrl_out_rx) = tokio::sync::mpsc::unbounded_channel::<ControlMessage>();
    let (input_ctrl_tx, mut input_ctrl_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
    let transfer_note = Arc::new(Mutex::new(
        setup.initial_note.map(|note| (note, Instant::now())),
    ));
    let scale_label = Arc::new(Mutex::new(setup.initial_scale.zh_label().to_string()));
    let video_dims = Arc::new(Mutex::new((
        setup.initial_plan.output.0,
        setup.initial_plan.output.1,
    )));
    let hud_notify = Arc::new(Notify::new());

    let session_active = setup.session_active.clone();
    let session_active_bi = session_active.clone();
    let session_active_ctrl = session_active.clone();
    let session_active_drv = session_active.clone();
    let clipboard_sync_enabled = setup.clipboard_sync_enabled.clone();
    let clip_sync_bi = clipboard_sync_enabled.clone();
    let clip_sync_ctrl = clipboard_sync_enabled.clone();
    let clip_sync_drv = clipboard_sync_enabled.clone();
    let clipboard_hub = setup.clipboard_hub.clone();
    let session_id_clip = setup.session_id;
    let peer_label_drv = setup.peer_label.clone();

    let audio_handle = if (granted_caps & CAP_AUDIO_STREAM) != 0 {
        Some(Arc::new(ViewerAudioHandle::spawn_with_mute(
            setup.initial_audio_muted || !session_active.load(Ordering::Acquire),
        )))
    } else {
        None
    };
    let audio_active = audio_handle.is_some();
    let audio_muted = Arc::new(AtomicBool::new(
        setup.initial_audio_muted || audio_handle.is_none(),
    ));

    // Register this Host session inside the viewer-wide `ClipboardHub` (lazy on-demand file/image
    // sync, zero unsolicited bytes on copy, seamless cross-device Ctrl+V/Cmd+V & OLE streaming).
    let clip_sync_allowed = (granted_caps & CAP_CLIPBOARD_SYNC) != 0;
    let clip_media_allowed = clip_sync_allowed && (granted_caps & CAP_CLIPBOARD_MEDIA) != 0;
    let clip_files_allowed = clip_media_allowed && (granted_caps & CAP_FILE_TRANSFER) != 0;
    let viewer_clip_cache = clipboard_staging_root();

    struct ClipboardSessionGuard {
        hub: Arc<ClipboardHub>,
        session_id: u64,
    }
    impl Drop for ClipboardSessionGuard {
        fn drop(&mut self) {
            self.hub.unregister_session(self.session_id);
        }
    }
    clipboard_hub.register_session(
        ClipboardSessionEndpoint {
            session_id: session_id_clip,
            conn: session.conn.clone(),
            ctrl_tx: ctrl_out_tx.clone(),
            input_tx: input_ctrl_tx.clone(),
            granted_caps,
            hud_note: transfer_note.clone(),
            hud_notify: hud_notify.clone(),
            label: setup.peer_label.clone(),
        },
        session_active.load(Ordering::Acquire),
    );
    let _clipboard_session_guard = ClipboardSessionGuard {
        hub: clipboard_hub.clone(),
        session_id: session_id_clip,
    };

    // Accept incoming Host-opened low-priority BiStreams:
    // - Lazy pull requests from Host (`ClipboardPullImage`, `ClipboardPullFiles`,
    //   `ClipboardPullFileRange` for Windows Host OLE IStream / cross-device relay)
    // - Legacy eager clipboard images & files from older `< v0.2.163` Hosts
    let conn_peer_bi = session.conn.clone();
    let hub_peer_bi = clipboard_hub.clone();
    let cache_peer_bi = viewer_clip_cache;
    let peer_bi_accept_task = tokio::spawn(async move {
        let dummy_dl = cache_peer_bi.join("unused_dl");
        while let Ok((tx, rx)) = conn_peer_bi.accept_bi().await {
            let hub_bi = hub_peer_bi.clone();
            let cache_dir = cache_peer_bi.clone();
            let dl_dir = dummy_dl.clone();
            let active_bi = session_active_bi.clone();
            let sync_bi = clip_sync_bi.clone();
            tokio::spawn(async move {
                let allow_now =
                    active_bi.load(Ordering::Acquire) && sync_bi.load(Ordering::Acquire);
                let policy = aether_net::PeerStreamPolicy {
                    files_allowed: clip_files_allowed && allow_now,
                    clipboard_allowed: clip_media_allowed && allow_now,
                    allow_browse_pull: false, // Never expose Viewer filesystem browse/pull to remote Host
                    allow_terminal: false,
                    drag_drop_allowed: false,
                    file_resume_allowed: false,
                    input_enabled: false,
                };
                match aether_net::handle_peer_bistream_with_policy(
                    tx,
                    rx,
                    &dl_dir,
                    &cache_dir,
                    policy,
                )
                .await
                {
                    Ok(
                        dispatch @ (aether_net::PeerBiStreamDispatch::ClipboardPullImage { .. }
                        | aether_net::PeerBiStreamDispatch::ClipboardPullFiles { .. }
                        | aether_net::PeerBiStreamDispatch::ClipboardPullFileRange { .. }),
                    ) => {
                        hub_bi.serve_incoming_pull_from_host(dispatch).await;
                    }
                    Ok(aether_net::PeerBiStreamDispatch::Transfer(
                        aether_net::IncomingTransferOutcome::ClipboardImage {
                            width,
                            height,
                            png_bytes,
                        },
                    )) => {
                        if active_bi.load(Ordering::Acquire) && sync_bi.load(Ordering::Acquire) {
                            hub_bi.on_legacy_remote_image(png_bytes, width, height);
                        }
                    }
                    Ok(aether_net::PeerBiStreamDispatch::Transfer(
                        aether_net::IncomingTransferOutcome::ClipboardFiles {
                            top_level_paths,
                            ..
                        },
                    )) => {
                        if active_bi.load(Ordering::Acquire) && sync_bi.load(Ordering::Acquire) {
                            hub_bi.on_legacy_remote_files(top_level_paths);
                        }
                    }
                    Ok(_) => {}
                    Err(err) if aether_net::is_superseded_clipboard_reset(&err) => {}
                    Err(err) => {
                        tracing::warn!("incoming host clipboard BiStream failed: {err:#}");
                    }
                }
            });
        }
    });

    let res_ctrl = resolution_state.clone();
    let scale_ctrl = scale_state.clone();
    let mon_ctrl = active_monitor.clone();
    let audio_ctrl = audio_handle.clone();
    let muted_ctrl = audio_muted.clone();
    let scale_lbl_ctrl = scale_label.clone();
    let note_ctrl = transfer_note.clone();
    let notify_ctrl = hud_notify.clone();
    let ctrl_out_ctrl = ctrl_out_tx.clone();
    let br_ctrl = setup.bitrate_mbps;
    let plan_ctrl = setup.initial_plan;
    let host_dims = (session.desktop_width, session.desktop_height);
    let init_vdd_dims = desired_vdd_initial_dims(setup.resolution, None);
    let (init_tier, init_badge) = {
        let g = setup.negotiator.lock();
        (g.active_tier(), g.hud_badge().map(str::to_string))
    };
    let local_hw_yuv444 = setup.local_hw_yuv444;
    let init_yuv444_reason = if !local_hw_yuv444 {
        ScreenDecoder::hw_yuv444_unavailable_reason().to_string()
    } else if (granted_caps & CAP_YUV444_NEGOTIATION) == 0 {
        "被控端版本过旧，不支持硬件 4:4:4 能力检测".to_string()
    } else {
        "被控端显卡不支持硬件 HEVC 4:4:4 编码".to_string()
    };
    let runtime_prefs = Arc::new(RuntimeToolbarPrefs::new(
        setup.fps,
        setup.yuv444 && local_hw_yuv444 && (granted_caps & CAP_YUV444_NEGOTIATION) != 0,
        setup.fluid_motion,
        init_vdd_dims,
        init_tier,
        init_badge,
    ));
    runtime_prefs.set_yuv444_support(false, init_yuv444_reason);
    let prefs_ctrl = runtime_prefs.clone();
    let prefs_hud = runtime_prefs.clone();
    let prefs_decode = runtime_prefs.clone();
    let (degrade_tx, degrade_rx) =
        tokio::sync::mpsc::unbounded_channel::<TierDegradeTransition>();
    let degrade_tx_decode = degrade_tx.clone();
    let topology = Arc::new(SharedDisplayTopology::new(monitor_count, host_dims));
    let topology_ctrl = topology.clone();
    let topology_hud = topology.clone();

    let note_files = transfer_note.clone();
    let hud_files = hud_notify.clone();
    let proxy_files = proxy.clone();
    let file_allowed = (granted_caps & CAP_FILE_TRANSFER) != 0;
    let drag_drop_supported = (granted_caps & CAP_DRAG_DROP_FILES) != 0;

    let decode_queue = BoundedDecodeQueue::new();
    let _decode_guard = DecodeQueueGuard(decode_queue.clone());
    let video_paused = Arc::new(AtomicBool::new(!setup.session_active.load(Ordering::Acquire)));
    let decode_paused_worker = video_paused.clone();
    let decode_paused_reasm = video_paused.clone();
    let video_paused_drv = video_paused.clone();
    let fps_counter = Arc::new(AtomicU32::new(0));
    let highest_acked_seq = Arc::new(AtomicU32::new(0));
    let loss_permille_shared = Arc::new(AtomicU32::new(0));
    let queue_delay_shared = Arc::new(AtomicU32::new(0));
    let latest_rtt_us = Arc::new(AtomicU32::new(0));
    let need_pli_keyframe = Arc::new(AtomicBool::new(false));
    let ack_notify = Arc::new(Notify::new());
    let host_telemetry = Arc::new(Mutex::new(HostTelemetrySnapshot::default()));
    let decode_in = Arc::new(AtomicU32::new(0));
    let decode_out = Arc::new(AtomicU32::new(0));
    let decode_us = Arc::new(AtomicU32::new(0));
    // Bytes of video shards and keyframes received since the last HUD refresh: the actual stream
    // rate, as opposed to the Host's target (which is only a ceiling).
    let rx_video_bytes = Arc::new(AtomicU64::new(0));
    let rx_keyframes = Arc::new(AtomicU32::new(0));
    let rx_last_hud_us = Arc::new(AtomicU64::new(0));
    let viewer_udp_fp = aether_net::new_shared_udp_fastpath();

    #[inline]
    fn send_fast_feedback_dgram(
        udp_fp: &aether_net::SharedUdpFastPath,
        conn: &QuicConnection,
        highest_frame_seq: u32,
        loss_shared: &AtomicU32,
        qdelay_shared: &AtomicU32,
        request_keyframe: bool,
    ) {
        let loss_pm = loss_shared.load(Ordering::Relaxed).min(u32::from(u16::MAX)) as u16;
        let dgram = ReceiverFeedbackDatagram {
            highest_frame_seq,
            loss_rate_permille: loss_pm,
            queuing_delay_us: qdelay_shared.load(Ordering::Relaxed),
            request_keyframe,
        }
        .to_bytes();
        // Redundant 12-byte credit ACK / PLI under 10-30% cross-ISP loss prevents Host ACK-window
        // starvation (0.3^2 = 9% / 0.3^3 = 2.7% drop at negligible <1 kbps overhead).
        let copies = if request_keyframe && loss_pm >= 200 {
            3
        } else if request_keyframe || loss_pm >= 100 {
            2
        } else {
            1
        };
        for _ in 0..copies {
            aether_net::send_datagram_prefer_fastpath(udp_fp, conn, dgram.clone());
        }
    }

    // 1. Gap-aware H.264 / HEVC / YUV444 decoder thread
    let decode_queue_worker = decode_queue.clone();
    let fps_for_decode = fps_counter.clone();
    let ack_seq_decode = highest_acked_seq.clone();
    let pli_decode = need_pli_keyframe.clone();
    let notify_decode = ack_notify.clone();
    let dims_decode = video_dims.clone();
    let decoder_label = Arc::new(Mutex::new(String::new()));
    let decoder_label_hud = decoder_label.clone();
    let latest_decode = setup.latest_frame.clone();
    let decode_in_thread = decode_in.clone();
    let decode_out_thread = decode_out.clone();
    let decode_us_thread = decode_us.clone();
    let neg_decode = setup.negotiator.clone();
    let note_decode = transfer_note.clone();
    let hud_wake_decode = hud_notify.clone();
    let last_fast_fb_seq = Arc::new(AtomicU32::new(0));
    let last_fast_fb_seq_decode = last_fast_fb_seq.clone();
    let last_fast_fb_seq_fb = last_fast_fb_seq.clone();
    let udp_fp_decode = viewer_udp_fp.clone();
    let conn_ack_decode = session.conn.clone();
    let loss_decode = loss_permille_shared.clone();
    let qdelay_decode = queue_delay_shared.clone();
    let decode_handle = std::thread::spawn(move || {
        let mut decoder = ScreenDecoder::new();
        if prefs_decode.active_tier().forces_openh264() {
            decoder.set_force_openh264(true);
        }
        let mut last_decoded_seq = 0u32;
        let mut last_pli_at = Instant::now();
        // Start gated on the first valid IDR keyframe so zero stray P-frames can ever enter the
        // hardware decoder before reference frame #1 is established in DPB.
        let mut awaiting_recovery_keyframe = true;
        let mut decode_samples = 0u32;
        let mut last_stall_check = Instant::now();
        let mut paused_since: Option<Instant> = None;
        let mut idle_decoders_released = false;

        let ack_one = ack_seq_decode.clone();
        let fps_one = fps_for_decode.clone();
        let proxy_one = proxy_decode.clone();
        let pli_one = pli_decode.clone();
        let notify_one = notify_decode.clone();
        let dims_one = dims_decode.clone();
        let latest_one = latest_decode.clone();
        let decode_out_one = decode_out_thread.clone();
        let decode_us_one = decode_us_thread.clone();
        let neg_one = neg_decode.clone();
        let prefs_one = prefs_decode.clone();
        let note_one = note_decode.clone();
        let hud_one = hud_wake_decode.clone();
        let deg_tx_one = degrade_tx_decode.clone();
        let udp_fp_one = udp_fp_decode.clone();
        let conn_ack_one = conn_ack_decode.clone();
        let loss_one = loss_decode.clone();
        let qdelay_one = qdelay_decode.clone();

        let commit_degrade = |tr: TierDegradeTransition,
                              decoder: &mut ScreenDecoder,
                              prefs_ref: &RuntimeToolbarPrefs,
                              note_ref: &Mutex<Option<(String, Instant)>>,
                              hud_ref: &Notify,
                              pli_ref: &AtomicBool,
                              notify_ref: &Notify,
                              deg_tx: &UnboundedSender<TierDegradeTransition>| {
            tracing::warn!(
                "viewer closed-loop codec degrade {:?} -> {:?}: {}",
                tr.from,
                tr.to,
                tr.wire_reason
            );
            if tr.to.forces_openh264() {
                decoder.set_force_openh264(true);
            }
            prefs_ref.codec_tier.store(tr.to.to_u8(), Ordering::Relaxed);
            if tr.to != CodecTier::HevcHardware {
                prefs_ref.yuv444.store(false, Ordering::Relaxed);
            }
            *prefs_ref.codec_degrade_badge.lock() = Some(tr.hud_badge.clone());
            *note_ref.lock() = Some((tr.hud_alert.clone(), Instant::now()));
            pli_ref.store(true, Ordering::Relaxed);
            notify_ref.notify_one();
            hud_ref.notify_one();
            let _ = deg_tx.send(tr);
        };

        let mut last_reliable_fb_notify = Instant::now() - Duration::from_secs(1);
        let mut decode_one = move |decoder: &mut ScreenDecoder,
                               seq: u32,
                               payload: &[u8],
                               is_keyframe: bool,
                               last_pli_at: &mut Instant,
                               awaiting_recovery: &mut bool,
                               decode_samples: &mut u32|
              -> bool {
            let pkt_codec = packet_video_codec(payload);
            let recycle = latest_one.take_recycle();
            let decode_start = Instant::now();
            let res = decoder.decode_packet_with_recycle(payload, recycle);
            if let Some(h264_hw_reason) = decoder.take_h264_hw_degrade_reason() {
                let maybe_tr = neg_one
                    .lock()
                    .on_local_hw_failure(aether_codec::VideoCodec::H264, &h264_hw_reason);
                if let Some(tr) = maybe_tr {
                    commit_degrade(
                        tr,
                        decoder,
                        &prefs_one,
                        &note_one,
                        &hud_one,
                        &pli_one,
                        &notify_one,
                        &deg_tx_one,
                    );
                }
            }
            match res {
                Ok(planes) => {
                    ack_one.fetch_max(seq, Ordering::Relaxed);
                    if let Some(planes) = planes {
                        if is_keyframe {
                            *awaiting_recovery = false;
                        }
                        neg_one.lock().on_frame_decoded(pkt_codec);
                        *decode_samples = decode_samples.saturating_add(1);
                        if *decode_samples > 3 {
                            let sample =
                                decode_start.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;
                            let prev = decode_us_one.load(Ordering::Relaxed);
                            decode_us_one.store(
                                if prev == 0 {
                                    sample
                                } else {
                                    (prev.saturating_mul(3).saturating_add(sample)) / 4
                                },
                                Ordering::Relaxed,
                            );
                        }
                        *dims_one.lock() = (planes.width, planes.height);
                        fps_one.fetch_add(1, Ordering::Relaxed);
                        decode_out_one.fetch_add(1, Ordering::Relaxed);
                        if latest_one.push_latest(planes) {
                            let _ = proxy_one.send_event(ViewportEvent::FrameAvailable);
                        }
                        send_fast_feedback_dgram(
                            &udp_fp_one,
                            &conn_ack_one,
                            seq,
                            &loss_one,
                            &qdelay_one,
                            false,
                        );
                        last_fast_fb_seq_decode.store(seq, Ordering::Relaxed);
                        if last_reliable_fb_notify.elapsed() >= Duration::from_millis(120) {
                            last_reliable_fb_notify = Instant::now();
                            notify_one.notify_one();
                        }
                        true
                    } else if !decoder.is_awaiting_keyframe() {
                        // Hardware decoder cleanly accepted the IDR / warm-up frame into its DPB
                        // lookahead queue: allow sequential P-frames to enter and flush frame #1!
                        *awaiting_recovery = false;
                        send_fast_feedback_dgram(
                            &udp_fp_one,
                            &conn_ack_one,
                            seq,
                            &loss_one,
                            &qdelay_one,
                            false,
                        );
                        last_fast_fb_seq_decode.store(seq, Ordering::Relaxed);
                        if last_reliable_fb_notify.elapsed() >= Duration::from_millis(120) {
                            last_reliable_fb_notify = Instant::now();
                            notify_one.notify_one();
                        }
                        true
                    } else {
                        *awaiting_recovery = true;
                        if last_pli_at.elapsed() >= Duration::from_millis(120) {
                            *last_pli_at = Instant::now();
                            pli_one.store(true, Ordering::Relaxed);
                            notify_one.notify_one();
                        }
                        false
                    }
                }
                Err(err) => {
                    if let CodecError::CodecDegradeRequired(failed_codec, reason) = err {
                        let maybe_tr = neg_one.lock().on_local_hw_failure(failed_codec, &reason);
                        if let Some(tr) = maybe_tr {
                            commit_degrade(
                                tr,
                                decoder,
                                &prefs_one,
                                &note_one,
                                &hud_one,
                                &pli_one,
                                &notify_one,
                                &deg_tx_one,
                            );
                        }
                    }
                    *awaiting_recovery = true;
                    if last_pli_at.elapsed() >= Duration::from_millis(120) {
                        *last_pli_at = Instant::now();
                        pli_one.store(true, Ordering::Relaxed);
                        notify_one.notify_one();
                    }
                    false
                }
            }
        };

        loop {
            let is_paused = decode_paused_worker.load(Ordering::Acquire);
            // Event-driven Condvar wait: `BoundedDecodeQueue::push` wakes this thread in <10 us
            // whenever a reassembled frame arrives. Keep idle wakeups <=4 Hz (250 ms) unless
            // actively retrying a recovery PLI every 120 ms.
            let wait_dur = if is_paused {
                Duration::from_millis(250)
            } else if awaiting_recovery_keyframe {
                Duration::from_millis(40)
            } else {
                Duration::from_millis(250)
            };
            let (maybe_item, closed_empty) = decode_queue_worker.pop_wait(wait_dur);
            if closed_empty {
                break;
            }
            if decode_paused_worker.load(Ordering::Acquire) {
                let since = *paused_since.get_or_insert_with(Instant::now);
                awaiting_recovery_keyframe = true;
                if let Some((seq, _)) = maybe_item {
                    ack_seq_decode.fetch_max(seq, Ordering::Relaxed);
                }
                if !idle_decoders_released && since.elapsed() >= IDLE_DECODER_RELEASE_AFTER {
                    decoder.release_idle_decoders();
                    latest_decode.clear_cached_buffers();
                    aether_render::trim_process_working_set();
                    idle_decoders_released = true;
                    tracing::info!(
                        "viewer session paused >= {}s; released idle video decoder & trimmed working set",
                        IDLE_DECODER_RELEASE_AFTER.as_secs()
                    );
                }
                continue;
            }
            if paused_since.take().is_some() {
                idle_decoders_released = false;
                awaiting_recovery_keyframe = true;
            }
            if decode_queue_worker.take_overflow() {
                awaiting_recovery_keyframe = true;
                if last_pli_at.elapsed() >= Duration::from_millis(120) {
                    last_pli_at = Instant::now();
                    pli_decode.store(true, Ordering::Relaxed);
                    notify_decode.notify_one();
                }
            }
            if let Some((seq, payload)) = maybe_item {
                decode_in_thread.fetch_add(1, Ordering::Relaxed);
                let is_kf = is_keyframe_packet(&payload);
                let pkt_codec = packet_video_codec(&payload);
                let mut skip_drain = false;
                if is_kf {
                    if last_decoded_seq != 0 && seq <= last_decoded_seq {
                        skip_drain = true;
                    } else if decode_one(
                        &mut decoder,
                        seq,
                        &payload[..],
                        true,
                        &mut last_pli_at,
                        &mut awaiting_recovery_keyframe,
                        &mut decode_samples,
                    ) {
                        last_decoded_seq = seq;
                    } else {
                        ack_seq_decode.fetch_max(seq, Ordering::Relaxed);
                        skip_drain = true;
                    }
                } else if awaiting_recovery_keyframe {
                    // Reject broken-chain P-frames while awaiting IDR recovery so corrupted motion
                    // vectors never smear black blocks across text, and advance credit ACK window.
                    ack_seq_decode.fetch_max(seq, Ordering::Relaxed);
                    if last_pli_at.elapsed() >= Duration::from_millis(120) {
                        last_pli_at = Instant::now();
                        pli_decode.store(true, Ordering::Relaxed);
                        notify_decode.notify_one();
                    }
                    skip_drain = true;
                } else if seq <= last_decoded_seq {
                    skip_drain = true;
                } else if last_decoded_seq == 0 || seq > last_decoded_seq + 1 {
                    // `FrameReassembler` already ran reorder + NACK recovery and permanently
                    // pruned any skipped `< seq` frames. Fire PLI at 0 ms immediately.
                    awaiting_recovery_keyframe = true;
                    ack_seq_decode.fetch_max(seq, Ordering::Relaxed);
                    if last_pli_at.elapsed() >= Duration::from_millis(120) {
                        last_pli_at = Instant::now();
                        pli_decode.store(true, Ordering::Relaxed);
                        send_fast_feedback_dgram(
                            &udp_fp_decode,
                            &conn_ack_decode,
                            seq,
                            &loss_decode,
                            &qdelay_decode,
                            true,
                        );
                        notify_decode.notify_one();
                    }
                    skip_drain = true;
                } else if decode_one(
                    &mut decoder,
                    seq,
                    &payload[..],
                    false,
                    &mut last_pli_at,
                    &mut awaiting_recovery_keyframe,
                    &mut decode_samples,
                ) {
                    last_decoded_seq = seq;
                } else {
                    ack_seq_decode.fetch_max(seq, Ordering::Relaxed);
                    skip_drain = true;
                }

                if !skip_drain {
                    let mut label = decoder_label.lock();
                    if label.as_str() != decoder.backend_name() {
                        *label = decoder.backend_name().to_string();
                    }
                }

                if let Some(c) = pkt_codec {
                    let yuv_now = prefs_decode.yuv444.load(Ordering::Relaxed);
                    let maybe_tr =
                        neg_decode
                            .lock()
                            .on_packet_observed(c, is_kf, yuv_now, Instant::now());
                    if let Some(tr) = maybe_tr {
                        awaiting_recovery_keyframe = true;
                        commit_degrade(
                            tr,
                            &mut decoder,
                            &prefs_decode,
                            &note_decode,
                            &hud_wake_decode,
                            &pli_decode,
                            &notify_decode,
                            &degrade_tx_decode,
                        );
                    }
                }
            }

            if last_stall_check.elapsed() >= Duration::from_millis(40) {
                last_stall_check = Instant::now();
                let yuv_now = prefs_decode.yuv444.load(Ordering::Relaxed);
                let maybe_timeout_tr = neg_decode.lock().poll_probe_timeout(yuv_now, Instant::now());
                if let Some(tr) = maybe_timeout_tr {
                    awaiting_recovery_keyframe = true;
                    commit_degrade(
                        tr,
                        &mut decoder,
                        &prefs_decode,
                        &note_decode,
                        &hud_wake_decode,
                        &pli_decode,
                        &notify_decode,
                        &degrade_tx_decode,
                    );
                }
                if awaiting_recovery_keyframe && last_pli_at.elapsed() >= Duration::from_millis(120)
                {
                    last_pli_at = Instant::now();
                    pli_decode.store(true, Ordering::Relaxed);
                    notify_decode.notify_one();
                }
            }
        }
    });

    // 2. Decoupled datagram demux + dedicated 4K RS-FEC reassembler OS thread:
    //    `dgram_task` dispatches `CursorPos` & `AudioPacket` in <5 us without ever running multi-ms
    //    4K Reed-Solomon GF(2^8) matrix recovery on Tokio's input/network reactor threads!
    let decode_q_dgram = decode_queue.clone();
    let rx_bytes_dgram = rx_video_bytes.clone();
    let rx_kf_dgram = rx_keyframes.clone();
    let loss_dgram = loss_permille_shared.clone();
    let qdelay_dgram = queue_delay_shared.clone();
    let proxy_dgram_close = proxy.clone();
    let audio_dgram = audio_handle.clone();
    let audio_reasm = audio_handle.clone();
    let (shard_tx, shard_rx) = std::sync::mpsc::sync_channel::<(Bytes, u32)>(1024);
    let reasm_stop = Arc::new(AtomicBool::new(false));
    let reasm_stop_worker = reasm_stop.clone();
    let epoch_reasm = epoch;
    let conn_nack = session.conn.clone();
    let udp_fp_nack = viewer_udp_fp.clone();
    let rtt_reasm = latest_rtt_us.clone();
    let ack_seq_reasm = highest_acked_seq.clone();
    let pli_reasm = need_pli_keyframe.clone();
    let notify_reasm = ack_notify.clone();
    let reasm_handle = std::thread::Builder::new()
        .name("aether-fec-reasm".into())
        .spawn(move || {
            let mut viewer_dump = aether_codec::dump::BitstreamDump::from_env("viewer");
            let mut reassembler = FrameReassembler::new(12);
            let mut last_decay = Instant::now();
            let mut gap_flush_deadline: Option<Instant> = None;
            let mut last_clock_frame_seq: u32 = 0;
            let mut shards_seen_since_decay = false;
            let mut was_paused_reasm = false;
            // Cache QUIC `active_path_stats` for 250 ms instead of locking `conn.paths()` +
            // formatting remote IP strings on every incoming video shard (~2,820 calls/s -> 4/s).
            let mut cached_path_stats: Option<aether_net::ActivePathStats> = None;
            let mut last_path_stats_at: Option<Instant> = None;

            let mut compute_nack_grace = || -> (bool, u32, u16, Duration) {
                let refresh = last_path_stats_at
                    .is_none_or(|t| t.elapsed() >= Duration::from_millis(250));
                if refresh {
                    cached_path_stats = aether_net::active_path_stats(&conn_nack);
                    last_path_stats_at = Some(Instant::now());
                }
                // Phase 3 A8 (05-phase3-design doc §2.6 A8), `AETHER_PATH_ARBITER=1` +
                // `CAP_MEDIA_PATH_V2`, default off: see `classify_is_lan_nack` doc comment for
                // what changes and what deliberately does not.
                let is_lan_nack = classify_is_lan_nack(
                    cached_path_stats.as_ref(),
                    aether_net::path_policy::path_arbiter_enabled() && media_path_v2_granted,
                );
                let path_rtt_ms = cached_path_stats
                    .as_ref()
                    .map(|p| p.rtt.as_millis() as u32)
                    .unwrap_or(0);
                let live_rtt_ms = (rtt_reasm.load(Ordering::Relaxed) / 1_000)
                    .max(path_rtt_ms)
                    .clamp(2, 200);
                let cur_loss_pm = loss_dgram
                    .load(Ordering::Relaxed)
                    .min(u32::from(u16::MAX)) as u16;
                let grace = if is_lan_nack {
                    Duration::from_millis(10)
                } else if cur_loss_pm >= 120 {
                    // Allow up to 2 RTTs + jitter margin under 15-30% cross-ISP loss so Round-2
                    // NACK completes cleanly instead of prematurely dropping frames & firing PLI.
                    Duration::from_millis(u64::from(live_rtt_ms) * 2 + 25)
                        .clamp(Duration::from_millis(30), Duration::from_millis(150))
                } else {
                    Duration::from_millis(u64::from(live_rtt_ms) * 5 / 4 + 10)
                        .clamp(Duration::from_millis(18), Duration::from_millis(65))
                };
                (is_lan_nack, live_rtt_ms, cur_loss_pm, grace)
            };

            let mut push_reassembled = |assembled: aether_media::ReassembledFrame| {
                if assembled.is_keyframe {
                    rx_kf_dgram.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(dump) = viewer_dump.as_mut() {
                    dump.write_packet(&assembled.bitstream);
                }
                decode_q_dgram.push(assembled.frame_seq, assembled.bitstream);
            };

            loop {
                if reasm_stop_worker.load(Ordering::Relaxed) {
                    break;
                }
                if decode_paused_reasm.load(Ordering::Acquire) {
                    if !was_paused_reasm {
                        was_paused_reasm = true;
                        reassembler.clear_for_resume();
                        gap_flush_deadline = None;
                    }
                    match shard_rx.recv_timeout(Duration::from_millis(200)) {
                        Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                if was_paused_reasm {
                    was_paused_reasm = false;
                    reassembler.clear_for_resume();
                    gap_flush_deadline = None;
                }
                let wait = match gap_flush_deadline {
                    Some(dl) => dl
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(3)),
                    None => Duration::from_millis(100),
                };
                let first_shard = match shard_rx.recv_timeout(wait) {
                    Ok(item) => Some(item),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                };
                if let Some(first) = first_shard {
                    // Drain any already-queued shards in a batch (up to 64) before polling NACK
                    // timers, avoiding per-shard wakeup and grace-calculation overhead during bursts.
                    let mut next = Some(first);
                    let mut processed = 0usize;
                    while let Some((raw, now_us)) = next {
                        if let Ok(hdr) = VideoShardHeader::decode(&raw) {
                            if (hdr.flags & FLAG_SYNTHETIC) == 0
                                && hdr.frame_seq > last_clock_frame_seq
                            {
                                last_clock_frame_seq = hdr.frame_seq;
                                shards_seen_since_decay = true;
                                reassembler.update_arrival_clock(now_us, hdr.capture_ts_us);
                            }
                            if let Ok(Some(assembled)) =
                                reassembler.push_datagram_with_header(hdr, raw, now_us)
                            {
                                push_reassembled(assembled);
                                for ready in reassembler.drain_ready_frames(false) {
                                    push_reassembled(ready);
                                }
                            }
                        }
                        processed += 1;
                        if processed >= 64 {
                            break;
                        }
                        next = shard_rx.try_recv().ok();
                    }

                    // Only arm `gap_flush_deadline` when an actual incomplete frame slot exists —
                    // trailing parity shards for already-emitted frames return `Ok(None)` without
                    // creating a slot and must NEVER re-arm a 3 ms poll timer!
                    if !reassembler.has_incomplete_slots() && !reassembler.has_inflight_nack() {
                        gap_flush_deadline = None;
                    } else if gap_flush_deadline.is_none() && reassembler.has_incomplete_slots() {
                        let (_, _, _, nack_grace) = compute_nack_grace();
                        gap_flush_deadline = Some(Instant::now() + nack_grace);
                    }
                }
                if gap_flush_deadline.is_some() {
                    let now_us = epoch_reasm.elapsed().as_micros() as u32;
                    let (is_lan_nack, live_rtt_ms, cur_loss_pm, _nack_grace) = compute_nack_grace();
                    let nack_delay_us = if is_lan_nack { 2_500 } else { 6_000 };
                    let nacks = reassembler.poll_nack_requests_adaptive(
                        now_us,
                        nack_delay_us,
                        live_rtt_ms.saturating_mul(1_000),
                        cur_loss_pm,
                    );
                    if !nacks.is_empty() {
                        let nack_copies = if cur_loss_pm >= 100 { 2 } else { 1 };
                        for nack in nacks {
                            let encoded_nack = nack.encode();
                            for _ in 0..nack_copies {
                                let sent_fp = !is_lan_nack
                                    && udp_fp_nack.read().as_ref().is_some_and(|fp| {
                                        fp.is_ready() && fp.try_send_datagram(&encoded_nack)
                                    });
                                if !sent_fp {
                                    let _ = conn_nack.send_datagram(encoded_nack.clone());
                                }
                            }
                        }
                    }
                }
                if let Some(dl) = gap_flush_deadline {
                    if Instant::now() >= dl {
                        gap_flush_deadline = None;
                        let now_us = epoch_reasm.elapsed().as_micros() as u32;
                        let (_, _, cur_loss_pm, nack_grace) = compute_nack_grace();
                        for ready in reassembler.drain_ready_frames(true) {
                            push_reassembled(ready);
                        }
                        // If the very last frame in flight lost >FEC shards and Host stopped
                        // sending behind `queue_budget`/`max_in_flight`, `drain_ready_frames(true)`
                        // returns empty — evict the stalled slot, release Host ACK credit, and
                        // immediately fire a PLI so 0-FPS scroll deadlocks are impossible!
                        let extra_age_us = if cur_loss_pm >= 120 { 40_000 } else { 12_000 };
                        let max_age_us = (nack_grace.as_micros() as u32).saturating_add(extra_age_us);
                        if let Some(evicted_seq) =
                            reassembler.expire_stalled_incomplete(now_us, max_age_us)
                        {
                            for ready in reassembler.drain_ready_frames(true) {
                                push_reassembled(ready);
                            }
                            ack_seq_reasm.fetch_max(evicted_seq, Ordering::Relaxed);
                            pli_reasm.store(true, Ordering::Relaxed);
                            send_fast_feedback_dgram(
                                &udp_fp_nack,
                                &conn_nack,
                                evicted_seq,
                                &loss_dgram,
                                &qdelay_dgram,
                                true,
                            );
                            notify_reasm.notify_one();
                        }
                        if reassembler.has_incomplete_slots() {
                            let (_, _, _, next_grace) = compute_nack_grace();
                            gap_flush_deadline = Some(Instant::now() + next_grace);
                        }
                    }
                } else if reassembler.has_incomplete_slots() {
                    let now_us = epoch_reasm.elapsed().as_micros() as u32;
                    let (_, _, cur_loss_pm, nack_grace) = compute_nack_grace();
                    let extra_age_us = if cur_loss_pm >= 120 { 40_000 } else { 12_000 };
                    let max_age_us = (nack_grace.as_micros() as u32).saturating_add(extra_age_us);
                    if let Some(evicted_seq) =
                        reassembler.expire_stalled_incomplete(now_us, max_age_us)
                    {
                        for ready in reassembler.drain_ready_frames(true) {
                            push_reassembled(ready);
                        }
                        ack_seq_reasm.fetch_max(evicted_seq, Ordering::Relaxed);
                        pli_reasm.store(true, Ordering::Relaxed);
                        send_fast_feedback_dgram(
                            &udp_fp_nack,
                            &conn_nack,
                            evicted_seq,
                            &loss_dgram,
                            &qdelay_dgram,
                            true,
                        );
                        notify_reasm.notify_one();
                    }
                }
                if last_decay.elapsed() >= Duration::from_millis(40) {
                    last_decay = Instant::now();
                    let stats = reassembler.snapshot_and_decay_stats();
                    loss_dgram.store(u32::from(stats.loss_rate_permille), Ordering::Relaxed);
                    if let Some(ref audio) = audio_reasm {
                        audio.set_loss_permille(stats.loss_rate_permille);
                    }
                    if shards_seen_since_decay {
                        shards_seen_since_decay = false;
                        qdelay_dgram.store(stats.estimated_queuing_delay_us, Ordering::Relaxed);
                    } else {
                        // Gently decay queued delay across quiet ticks instead of zeroing mid-stall.
                        let prev = qdelay_dgram.load(Ordering::Relaxed);
                        qdelay_dgram.store(prev.saturating_mul(3) / 4, Ordering::Relaxed);
                    }
                }
            }
        })
        .expect("spawn aether-fec-reasm thread");

    let shard_tx_fp = shard_tx.clone();
    let (udp_fp_tx, mut udp_fp_rx) =
        tokio::sync::mpsc::channel::<aether_net::IncomingDatagram>(1024);
    let dgram_task = tokio::spawn(async move {
        let mut last_cursor_seq = 0u32;
        loop {
            let dgram = tokio::select! {
                dgram_res = ViewerSession::next_datagram(&conn_dgram) => {
                    match dgram_res {
                        Ok(d) => d,
                        Err(err) => {
                            if conn_dgram.close_reason().is_some() {
                                break;
                            }
                            tracing::debug!("ignored transient viewer datagram error: {err:#}");
                            continue;
                        }
                    }
                }
                maybe_fp = udp_fp_rx.recv() => {
                    match maybe_fp {
                        Some(d) => d,
                        None => break,
                    }
                }
            };
            match dgram {
                IncomingDatagram::VideoShard(raw) => {
                    let now_us = epoch.elapsed().as_micros() as u32;
                    rx_bytes_dgram.fetch_add(raw.len() as u64, Ordering::Relaxed);
                    let _ = shard_tx.try_send((raw, now_us));
                }
                IncomingDatagram::CursorPos(pos) => {
                    if last_cursor_seq != 0
                        && pos.seq != 0
                        && (pos.seq == last_cursor_seq
                            || pos.seq.wrapping_sub(last_cursor_seq) > (u32::MAX / 2))
                    {
                        continue;
                    }
                    last_cursor_seq = pos.seq;
                    let _ = proxy_dgram_close.send_event(ViewportEvent::UpdateCursorPos {
                        norm_x: pos.x.clamp(0, 65_535) as u16,
                        norm_y: pos.y.clamp(0, 65_535) as u16,
                        visible: pos.visible,
                    });
                }
                IncomingDatagram::AudioPacket(pkt) => {
                    if let Some(ref audio) = audio_dgram {
                        audio.push_packet(pkt);
                    }
                }
                _ => {}
            }
        }
    });

    // 2b. Dedicated reliable video UniStream fallback receiver
    let decode_q_rel = decode_queue.clone();
    let reliable_video_task = tokio::spawn(async move {
        let mut active_rel_reader: Option<tokio::task::JoinHandle<()>> = None;
        while let Ok(mut rel_rx) = conn_reliable.accept_uni().await {
            if let Some(prev) = active_rel_reader.take() {
                prev.abort();
            }
            let q_inner = decode_q_rel.clone();
            active_rel_reader = Some(tokio::spawn(async move {
                while let Ok(msg) = aether_net::read_control_msg(&mut rel_rx).await {
                    if let ControlMessage::VideoFrameReliable {
                        frame_seq, payload, ..
                    } = msg
                    {
                        q_inner.push(frame_seq, Bytes::from(payload));
                    }
                }
            }));
        }
        if let Some(prev) = active_rel_reader {
            prev.abort();
        }
    });

    // 3. Fast credit-ACK sender + 500ms RTT probe & 1Hz Direct/Relay HUD telemetry updater
    let ack_seq_fb = highest_acked_seq.clone();
    let loss_fb = loss_permille_shared.clone();
    let qdelay_fb = queue_delay_shared.clone();
    let pli_fb = need_pli_keyframe.clone();
    let notify_fb = ack_notify.clone();
    let fps_fb = fps_counter.clone();
    let rtt_fb = latest_rtt_us.clone();
    let note_fb = transfer_note.clone();
    let dims_fb = video_dims.clone();
    let scale_fb = scale_label.clone();
    let mon_hud = active_monitor.clone();
    let muted_hud = audio_muted.clone();
    let hud_wake = hud_notify.clone();
    let telemetry_fb = host_telemetry.clone();
    let decode_in_fb = decode_in.clone();
    let decode_out_fb = decode_out.clone();
    let decode_us_fb = decode_us.clone();
    let rx_bytes_fb = rx_video_bytes.clone();
    let rx_kf_fb = rx_keyframes.clone();
    let rx_last_hud_fb = rx_last_hud_us.clone();
    let latest_fb = setup.latest_frame.clone();
    let peer_label_hud = setup.peer_label.clone();
    let udp_fp_hud = viewer_udp_fp.clone();
    let last_ctrl_rx_at = Arc::new(Mutex::new(Instant::now()));
    let last_ctrl_rx_fb = last_ctrl_rx_at.clone();
    let local_watchdog_recovery = Arc::new(AtomicBool::new(false));
    let watchdog_recovery_fb = local_watchdog_recovery.clone();
    let video_paused_fb = video_paused.clone();
    let feedback_task = tokio::spawn(async move {
        let _ = aether_net::write_control_msg_bounded(
            &mut ctrl_tx,
            &ControlMessage::Ping {
                sent_ts_us: epoch.elapsed().as_micros() as u64,
            },
            Duration::from_millis(2500),
        )
        .await;

        let mut ping_hud_interval = tokio::time::interval(Duration::from_millis(500));
        ping_hud_interval.tick().await;
        let mut half_ticks = 0u64;
        let mut last_fps = 0u32;
        let session_started = Instant::now();
        let mut p2p_announced = false;
        let mut relay_explained = false;
        let mut last_rx_mbps = 0.0f64;
        let mut xdp_dead_loss_secs: u32 = 0;
        let mut zero_frame_ticks: u32 = 0;
        let mut last_rx_bytes_watch: u64 = 0;
        let mut last_video_rx_watch = Instant::now();

        let emit_hud = |fps: u32, rx_mbps_cached: &mut f64| {
            let loss_pm = loss_fb.load(Ordering::Relaxed);
            let loss_pct = (loss_pm as f32) / 10.0;
            let path = aether_net::active_path_stats(&conn_hud);
            let quic_relay_rtt = aether_net::best_relay_path_rtt(&conn_hud);
            let (fp_route, xdp_relay_rtt) = {
                let g = udp_fp_hud.read();
                if let Some(fp) = g.as_ref() {
                    if fp.relay_addr().is_none() {
                        let ext_us = quic_relay_rtt
                            .map(|d| d.as_micros().min(u128::from(u32::MAX)) as u32)
                            .unwrap_or(0);
                        fp.set_external_relay_rtt_us(ext_us);
                    }
                    let r = fp.active_route_snapshot();
                    let rtt = {
                        let us = fp.relay_rtt_us();
                        (us > 0).then(|| Duration::from_micros(u64::from(us)))
                    };
                    (r, rtt)
                } else {
                    (None, None)
                }
            };
            let effective_relay_rtt = xdp_relay_rtt.or(quic_relay_rtt);
            let quic_direct_preferred =
                aether_net::should_prefer_quic_direct(path.as_ref(), effective_relay_rtt, loss_pm);
            let fp_is_direct = matches!(fp_route, Some(UdpFastPathRoute::DirectP2p { .. }));
            // Phase 3 A3 (05-phase3-design doc §2.7/§3.3, `CAP_MEDIA_PATH_V2`): once the Host has
            // granted this bit, it has promised this session's negotiator is itself running the
            // new unconditional-establish / lazy-teardown logic and no longer depends on this
            // Viewer's own independent judgment -- tearing the fast path down here too would
            // fight the Host for control (05 doc §1.3 "机制3": the Host keeps it alive, the
            // Viewer tears it down, the Host's receive side goes silent for ~4s, rebinds, and the
            // cycle repeats). Unchanged -- this HUD-local teardown still runs exactly as before --
            // whenever the Host has not granted it: an old Host, or a new Host that was not
            // itself opted into `AETHER_PATH_ARBITER`.
            if quic_direct_preferred
                && !fp_is_direct
                && udp_fp_hud.read().is_some()
                && (granted_caps & CAP_MEDIA_PATH_V2) == 0
            {
                if let Some(old_fp) = udp_fp_hud.write().take() {
                    old_fp.mark_closed();
                }
            }
            let xdp_fp_ready = !quic_direct_preferred
                && matches!(fp_route, Some(UdpFastPathRoute::Relay { .. }));
            let ping_rtt_us = rtt_fb.load(Ordering::Relaxed);
            let quic_rtt_us = match path.as_ref() {
                Some(p) => {
                    let quic_us = p.rtt.as_micros().min(u128::from(u32::MAX)) as u32;
                    if p.is_direct && ping_rtt_us > 0 && quic_us > 0 {
                        quic_us.min(ping_rtt_us)
                    } else if quic_us > 0 {
                        quic_us
                    } else {
                        ping_rtt_us
                    }
                }
                None => ping_rtt_us,
            };
            let rtt_us = match &fp_route {
                Some(UdpFastPathRoute::DirectP2p { rtt_us, .. }) if *rtt_us > 0 => *rtt_us,
                Some(UdpFastPathRoute::Relay { rtt_us, .. })
                    if *rtt_us > 0 && !quic_direct_preferred =>
                {
                    *rtt_us
                }
                _ => quic_rtt_us,
            };
            let rtt_ms = f64::from(rtt_us) / 1000.0;
            let mode_short = match &fp_route {
                Some(UdpFastPathRoute::DirectP2p { mode_label, .. }) => *mode_label,
                _ if xdp_fp_ready => "Relay-XDP",
                _ => match &path {
                    Some(p) => p.mode_label,
                    None => {
                        if rtt_ms > 0.05 {
                            "QUIC"
                        } else {
                            "连接中"
                        }
                    }
                },
            };

            let telemetry = telemetry_fb.lock().clone();
            let (wait_us, present_us) = latest_fb.render_timings_us();
            let dec_us = decode_us_fb.load(Ordering::Relaxed);
            let net_us = rtt_us / 2;
            let total_us = u64::from(telemetry.pipeline_us)
                + u64::from(net_us)
                + u64::from(dec_us)
                + u64::from(wait_us)
                + u64::from(present_us);
            let total_ms = total_us as f64 / 1000.0;
            let enc_ms = f64::from(telemetry.encode_us.max(telemetry.pipeline_us)) / 1000.0;
            let net_ms = f64::from(net_us) / 1000.0;
            let dec_ms = f64::from(dec_us + present_us) / 1000.0;

            let _ = decode_in_fb.swap(0, Ordering::Relaxed);
            let _ = decode_out_fb.swap(0, Ordering::Relaxed);
            let _ = rx_kf_fb.swap(0, Ordering::Relaxed);
            let now_us = epoch.elapsed().as_micros() as u64;
            let prev_us = rx_last_hud_fb.swap(now_us, Ordering::Relaxed);
            let rx_bytes = rx_bytes_fb.swap(0, Ordering::Relaxed);
            if prev_us > 0 && now_us > prev_us + 80_000 {
                let secs = (now_us - prev_us) as f64 / 1_000_000.0;
                *rx_mbps_cached = (rx_bytes as f64 * 8.0 / 1_000_000.0 / secs).max(0.0);
            }
            let rate_str = if *rx_mbps_cached >= 1.0 {
                format!("{:.1} Mbps", *rx_mbps_cached)
            } else {
                format!("{:.0} kbps", *rx_mbps_cached * 1000.0)
            };

            let (vw, vh) = *dims_fb.lock();
            let scale_str = scale_fb.lock().clone();
            let live_mon_count = topology_hud.monitor_count.load(Ordering::Relaxed).max(1);
            let is_vdd = topology_hud.active_is_owned_vdd.load(Ordering::Relaxed);
            let mon_idx = mon_hud.load(Ordering::Relaxed);
            let decoder_name = decoder_label_hud.lock().clone();
            let yuv444_hud = prefs_hud.yuv444.load(Ordering::Relaxed);
            let live_tier = prefs_hud.active_tier();
            let codec_short = summarize_codec_short(
                &telemetry.encoder,
                &decoder_name,
                yuv444_hud,
                live_tier.uses_hevc(),
            );
            let badge_str = if yuv444_hud {
                String::new()
            } else {
                prefs_hud
                    .codec_degrade_badge
                    .lock()
                    .as_ref()
                    .map(|b| format!(" [{b}]"))
                    .unwrap_or_default()
            };
            let active_note = note_fb
                .lock()
                .as_ref()
                .filter(|(_, at)| at.elapsed() < TRANSFER_NOTE_TTL)
                .map(|(n, _)| n.clone());
            let has_alert_note = active_note
                .as_deref()
                .is_some_and(|n| n.starts_with("告警:"));

            let elapsed_secs = session_started.elapsed().as_secs();
            let session_timer_text = {
                let h = elapsed_secs / 3600;
                let m = (elapsed_secs % 3600) / 60;
                let s = elapsed_secs % 60;
                if h > 0 {
                    format!("{h:02}:{m:02}:{s:02}")
                } else {
                    format!("{m:02}:{s:02}")
                }
            };
            let signal_level = if rtt_ms <= 0.05 && total_ms <= 0.05 {
                3
            } else if loss_pct >= 5.0 || total_ms >= 150.0 {
                1
            } else if loss_pct >= 2.0 || total_ms >= 85.0 {
                2
            } else if loss_pct >= 0.5 || total_ms >= 45.0 {
                3
            } else {
                4
            };
            let channel_text = match &fp_route {
                Some(UdpFastPathRoute::DirectP2p { mode_label, .. }) => match *mode_label {
                    "LAN" => "LAN 局域网直连 (UDP AES-256-GCM)".to_string(),
                    "VPN-Direct" => "虚拟专网直连 (UDP AES-256-GCM)".to_string(),
                    "P2P-v6" => "IPv6 打洞直连 (UDP AES-256-GCM)".to_string(),
                    _ => "P2P 打洞直连 (UDP AES-256-GCM)".to_string(),
                },
                _ if xdp_fp_ready => "XDP 内核加速中转 (AES-256-GCM)".to_string(),
                _ => match path.as_ref() {
                    Some(p) if p.mode_label == "LAN" => "LAN 局域网直连 (TLS 1.3)".to_string(),
                    Some(p) if p.mode_label == "VPN-Direct" => {
                        "虚拟专网直连 (TLS 1.3)".to_string()
                    }
                    Some(p) if p.is_direct => format!("{} 原生直连 (TLS 1.3)", p.mode_label),
                    Some(_) => "QUIC 安全加密中转 (TLS 1.3)".to_string(),
                    None => "正在协商加密通道...".to_string(),
                },
            };
            let remote_addr_text = match &fp_route {
                Some(UdpFastPathRoute::DirectP2p { peer_addr, .. }) => peer_addr.to_string(),
                Some(UdpFastPathRoute::Relay { relay_addr, .. }) if xdp_fp_ready => {
                    relay_addr.to_string()
                }
                _ => path
                    .as_ref()
                    .map(|p| p.peer_addr.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        if !nat_summary_fb.is_empty() {
                            nat_summary_fb.clone()
                        } else {
                            "--".into()
                        }
                    }),
            };
            let enc_upper = telemetry.encoder.to_ascii_uppercase();
            let capture_text = if enc_upper.contains("VIDEOTOOLBOX") {
                if live_mon_count > 1 {
                    format!("macOS ScreenCaptureKit (屏幕 {}/{live_mon_count})", mon_idx + 1)
                } else {
                    "macOS ScreenCaptureKit + 硬件光标".to_string()
                }
            } else if enc_upper.contains("VAAPI") || enc_upper.contains("VAH26") {
                if live_mon_count > 1 {
                    format!("Linux 桌面采集 (屏幕 {}/{live_mon_count})", mon_idx + 1)
                } else {
                    "Linux 桌面采集 + 硬件光标".to_string()
                }
            } else if is_vdd {
                "DXGI 虚拟扩展屏采集 + 硬件光标".to_string()
            } else if live_mon_count > 1 {
                format!("DXGI 桌面复制 (屏幕 {}/{live_mon_count})", mon_idx + 1)
            } else {
                "DXGI 桌面复制 + 硬件光标".to_string()
            };

            let pill_text = if total_ms > 0.05 {
                format!("{total_ms:.0} ms · {fps} FPS")
            } else {
                format!("-- ms · {fps} FPS")
            };
            // Phase-0 observability: the HUD already computes this full capture->encode->network
            // ->decode->present latency breakdown every ~1 Hz, but it previously never left the
            // UI event (lost once the session ends, and never captured in diagnostic bundles).
            // Logging it lets real sessions become a source of ground-truth numbers instead of
            // only ever having code-derived estimates or adversarial chaos-test SLA bounds.
            // Logged here, before `details` moves `rate_str` into `bitrate_text` below (`String`
            // isn't `Copy`, so the borrow for `%rate_str` must happen before that move).
            tracing::info!(
                target: "aether_viewer::telemetry",
                rtt_ms,
                total_ms,
                enc_ms,
                net_ms,
                dec_ms,
                fps,
                loss_pct,
                bitrate = %rate_str,
                codec = %codec_short,
                width = vw,
                height = vh,
                channel = mode_short,
                "viewer pipeline telemetry"
            );
            let details = aether_render::overlay::StatusDetailsSnapshot {
                signal_level,
                session_timer_text,
                rtt_text: if rtt_ms > 0.05 {
                    format!("{rtt_ms:.1} ms")
                } else {
                    "测量中...".into()
                },
                frame_latency_text: if total_ms > 0.05 {
                    format!("{total_ms:.1} ms (编 {enc_ms:.1} / 网 {net_ms:.1} / 解 {dec_ms:.1})")
                } else {
                    "-- ms".into()
                },
                fps_text: format!("{fps} FPS"),
                bitrate_text: rate_str,
                loss_text: format!("{loss_pct:.1}%"),
                channel_text,
                remote_addr_text,
                app_version_text: concat!("v", env!("CARGO_PKG_VERSION")).to_string(),
                resolution_text: format!("{vw}x{vh} · {scale_str}"),
                codec_text: format!("{codec_short}{badge_str}"),
                capture_text,
                active_note,
            };
            let title_suffix = format!("{vw}x{vh} [{scale_str}]  ·  {mode_short}");
            let warn = loss_pct >= 2.0 || total_ms >= 90.0 || has_alert_note;
            let _ = (format_latency_stages, telemetry.encoded_fps, telemetry.drops);
            let _ = audio_active;
            let _ = muted_hud.load(Ordering::Relaxed);
            if let Some(obs) = TELEMETRY_OBSERVER.get() {
                obs(&peer_label_hud, &details);
            }
            let _ = proxy_stats.send_event(ViewportEvent::UpdateHudTelemetry {
                title_suffix,
                pill_text,
                warn,
                details,
            });
        };

        let mut last_reliable_fb_at = Instant::now() - Duration::from_secs(1);
        let mut last_intra_refresh_at = Instant::now() - Duration::from_secs(2);

        loop {
            tokio::select! {
                Some(out_msg) = ctrl_out_rx.recv() => {
                    if matches!(out_msg, ControlMessage::Disconnect { .. }) {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(80),
                            aether_net::write_control_msg(&mut ctrl_tx, &out_msg),
                        )
                        .await;
                        let _ = ctrl_tx.finish();
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        conn_hud.close(1u32.into(), b"viewer disconnected");
                        break;
                    }
                    if aether_net::write_control_msg_bounded(
                        &mut ctrl_tx,
                        &out_msg,
                        Duration::from_millis(2500),
                    )
                    .await
                    .is_err()
                    {
                        tracing::warn!("viewer control write stalled/failed; closing connection for recovery");
                        watchdog_recovery_fb.store(true, Ordering::Release);
                        conn_hud.close(2u32.into(), b"ctrl_write_stalled");
                        break;
                    }
                }
                _ = notify_fb.notified() => {
                    let req_kf = pli_fb.swap(false, Ordering::Relaxed);
                    let seq = ack_seq_fb.load(Ordering::Relaxed);
                    let loss_pm = loss_fb.load(Ordering::Relaxed).min(u32::from(u16::MAX)) as u16;
                    let qd_us = qdelay_fb.load(Ordering::Relaxed);
                    // Per-frame credit ACKs already ride the zero-HoL UDP/XDP fast-path directly
                    // from `decode_one`; only re-send a fast datagram here for PLI or a newer seq
                    // so we never double-emit identical ReceiverFeedbackDatagrams per frame.
                    if req_kf || seq != last_fast_fb_seq_fb.load(Ordering::Relaxed) {
                        send_fast_feedback_dgram(
                            &udp_fp_hud,
                            &conn_hud,
                            seq,
                            &loss_fb,
                            &qdelay_fb,
                            req_kf,
                        );
                        last_fast_fb_seq_fb.store(seq, Ordering::Relaxed);
                    }
                    if req_kf || last_reliable_fb_at.elapsed() >= Duration::from_millis(120) {
                        last_reliable_fb_at = Instant::now();
                        let fb = ControlMessage::ReceiverFeedback {
                            highest_frame_seq: seq,
                            loss_rate_permille: loss_pm,
                            queuing_delay_us: qd_us,
                            request_keyframe: req_kf,
                        };
                        if aether_net::write_control_msg_bounded(
                            &mut ctrl_tx,
                            &fb,
                            Duration::from_millis(2500),
                        )
                        .await
                        .is_err()
                        {
                            tracing::warn!("viewer feedback control write stalled/failed; closing connection for recovery");
                            watchdog_recovery_fb.store(true, Ordering::Release);
                            conn_hud.close(2u32.into(), b"ctrl_write_stalled");
                            break;
                        }
                        if !req_kf
                            && (granted_caps & CAP_INTRA_REFRESH) != 0
                            && last_intra_refresh_at.elapsed() >= Duration::from_millis(250)
                        {
                            if let WeakNetRecoveryAction::IntraRefresh { wave_frames } =
                                decide_weak_net_recovery(loss_pm, false, true, 20)
                            {
                                last_intra_refresh_at = Instant::now();
                                let _ = aether_net::write_control_msg_bounded(
                                    &mut ctrl_tx,
                                    &ControlMessage::RequestIntraRefresh { wave_frames },
                                    Duration::from_millis(1200),
                                )
                                .await;
                            }
                        }
                    }
                }
                _ = hud_wake.notified() => {
                    emit_hud(last_fps, &mut last_rx_mbps);
                }
                _ = ping_hud_interval.tick() => {
                    half_ticks = half_ticks.wrapping_add(1);
                    let cur_rx_bytes = rx_bytes_fb.load(Ordering::Relaxed);
                    if cur_rx_bytes != last_rx_bytes_watch {
                        last_rx_bytes_watch = cur_rx_bytes;
                        last_video_rx_watch = Instant::now();
                    }
                    // Under 15-30% cross-ISP packet loss, QUIC control stream retransmissions can
                    // briefly stretch past 10s while raw UDP video is flowing smoothly; extend
                    // control watchdog grace to 20s whenever video bytes are actively arriving.
                    let video_flowing = last_video_rx_watch.elapsed() < Duration::from_secs(3);
                    let ctrl_watchdog_limit =
                        if video_flowing && loss_fb.load(Ordering::Relaxed) >= 150 {
                            Duration::from_secs(20)
                        } else {
                            Duration::from_secs(10)
                        };
                    if session_started.elapsed() >= ctrl_watchdog_limit
                        && last_ctrl_rx_fb.lock().elapsed() >= ctrl_watchdog_limit
                    {
                        tracing::warn!(
                            "viewer control channel silent for >={}s (no Pong/HostTelemetry); closing connection for auto-recovery",
                            ctrl_watchdog_limit.as_secs()
                        );
                        watchdog_recovery_fb.store(true, Ordering::Release);
                        conn_hud.close(2u32.into(), b"control_watchdog_timeout");
                        break;
                    }
                    let now_us = epoch.elapsed().as_micros() as u64;
                    if aether_net::write_control_msg_bounded(
                        &mut ctrl_tx,
                        &ControlMessage::Ping { sent_ts_us: now_us },
                        Duration::from_millis(2500),
                    )
                    .await
                    .is_err()
                    {
                        tracing::warn!("viewer Ping write stalled/failed; closing connection for recovery");
                        watchdog_recovery_fb.store(true, Ordering::Release);
                        conn_hud.close(2u32.into(), b"ctrl_ping_stalled");
                        break;
                    }

                    let req_kf = pli_fb.swap(false, Ordering::Relaxed);
                    last_reliable_fb_at = Instant::now();
                    let fb = ControlMessage::ReceiverFeedback {
                        highest_frame_seq: ack_seq_fb.load(Ordering::Relaxed),
                        loss_rate_permille: loss_fb.load(Ordering::Relaxed) as u16,
                        queuing_delay_us: qdelay_fb.load(Ordering::Relaxed),
                        request_keyframe: req_kf,
                    };
                    if aether_net::write_control_msg_bounded(
                        &mut ctrl_tx,
                        &fb,
                        Duration::from_millis(2500),
                    )
                    .await
                    .is_err()
                    {
                        tracing::warn!("viewer periodic ReceiverFeedback write stalled/failed; closing connection for recovery");
                        watchdog_recovery_fb.store(true, Ordering::Release);
                        conn_hud.close(2u32.into(), b"ctrl_fb_stalled");
                        break;
                    }

                    if !relay_forced_fb {
                        let fp_direct = udp_fp_hud
                            .read()
                            .as_ref()
                            .and_then(|fp| fp.active_route_snapshot())
                            .and_then(|r| match r {
                                UdpFastPathRoute::DirectP2p {
                                    peer_addr,
                                    rtt_us,
                                    mode_label,
                                } => Some((peer_addr, rtt_us, mode_label)),
                                _ => None,
                            });
                        if let Some((peer_addr, fp_rtt_us, mode_label)) = fp_direct {
                            if !p2p_announced {
                                p2p_announced = true;
                                *note_fb.lock() = Some((
                                    format!(
                                        "P2P UDP 直连已建立 ({mode_label} {peer_addr} · {:.1} ms)",
                                        f64::from(fp_rtt_us) / 1000.0
                                    ),
                                    Instant::now(),
                                ));
                            }
                        } else if let Some(p) = aether_net::active_path_stats(&conn_hud) {
                            if p.is_direct && !p2p_announced {
                                p2p_announced = true;
                                *note_fb.lock() = Some((
                                    format!(
                                        "P2P {} direct after {:.1}s",
                                        p.mode_label,
                                        session_started.elapsed().as_secs_f32()
                                    ),
                                    Instant::now(),
                                ));
                            } else if !p.is_direct
                                && !p2p_announced
                                && !relay_explained
                                && session_started.elapsed() >= Duration::from_secs(8)
                            {
                                relay_explained = true;
                                *note_fb.lock() = Some((
                                    format!("Hole punching not established yet, on relay ({nat_summary_fb})"),
                                    Instant::now(),
                                ));
                            }
                        }
                    }

                    if half_ticks % 2 == 0 {
                        last_fps = fps_fb.swap(0, Ordering::Relaxed);
                        // General video-pipeline stall watchdog: if connected, unpaused, and
                        // >= 8 s into the session yet zero frames have been decoded for >= 6
                        // consecutive ~1 Hz ticks, ask the Host to fully re-acquire its capturer
                        // and soft-reset its encoder instead of only requesting a keyframe (which
                        // cannot help when nothing is being captured/encoded at all). Modeled on
                        // RustDesk's `ClientFirstFrameWatchdog` -> `refresh_video_display` ->
                        // `video_service::refresh()` recovery path and Sunshine's capture `reinit`
                        // handling; keeps retrying every ~6 s until frames resume.
                        if (granted_caps & CAP_VIDEO_PIPELINE_WATCHDOG_V2) != 0
                            && !video_paused_fb.load(Ordering::Acquire)
                            && session_started.elapsed() >= Duration::from_secs(8)
                        {
                            if last_fps == 0 {
                                zero_frame_ticks = zero_frame_ticks.saturating_add(1);
                                if zero_frame_ticks >= 6 {
                                    zero_frame_ticks = 0;
                                    tracing::warn!(
                                        "no video frames decoded for >=6s while connected; requesting Host video pipeline restart"
                                    );
                                    let _ = aether_net::write_control_msg_bounded(
                                        &mut ctrl_tx,
                                        &ControlMessage::RequestVideoPipelineRestart,
                                        Duration::from_millis(1200),
                                    )
                                    .await;
                                }
                            } else {
                                zero_frame_ticks = 0;
                            }
                        }
                        // Viewer-side XDP Severe-Loss Circuit Breaker: if L4-XDP stays at 0 FPS
                        // with >=35% shard loss for >=2 consecutive seconds (tiny keepalives still
                        // passing so 4s silence timer never trips), park local UDP relay for 25s
                        // so mouse/input/feedback fail over to healthy QUIC in 0 ms and request IDR!
                        let cur_loss_pm = loss_fb.load(Ordering::Relaxed);
                        let on_xdp_relay = udp_fp_hud
                            .read()
                            .as_ref()
                            .is_some_and(|fp| fp.is_relay_ready() && !fp.is_direct_active());
                        if on_xdp_relay && last_fps == 0 && cur_loss_pm >= 500 {
                            xdp_dead_loss_secs = xdp_dead_loss_secs.saturating_add(1);
                            if xdp_dead_loss_secs >= 4 {
                                xdp_dead_loss_secs = 0;
                                if let Some(fp) = udp_fp_hud.read().as_ref() {
                                    tracing::warn!(
                                        "Viewer L4-XDP circuit breaker tripped (0 FPS, {:.1}% loss for >=4s); failing input/feedback over to QUIC for 25s",
                                        f64::from(cur_loss_pm) / 10.0
                                    );
                                    fp.park_relay_for(Duration::from_secs(25));
                                }
                                pli_fb.store(true, Ordering::Relaxed);
                                notify_fb.notify_one();
                            }
                        } else {
                            xdp_dead_loss_secs = 0;
                        }
                        emit_hud(last_fps, &mut last_rx_mbps);
                    }
                }
            }
        }
    });

    // 4. Dual-path input sender (routes real-time mouse/key datagrams via 3478/udp XDP when ready,
    //    auto-upgrading discrete clicks/keys to 3x time-staggered datagrams under >=12% loss)
    let mut input_sender = DualPathInputSender::with_udp_fastpath_and_loss(
        session.conn.clone(),
        session.input_tx,
        viewer_udp_fp.clone(),
        loss_permille_shared.clone(),
    );
    let conn_input_health = session.conn.clone();
    // Absolute mouse moves bypass this task entirely: the UI thread sends them straight to QUIC
    // as latest-wins datagrams. This task keeps clicks/keys/wheel/relative motion (ordered,
    // reliable backup) and re-sends the final resting position once the pointer stops, so a lost
    // move datagram can never leave the remote pointer parked at a stale spot.
    let fast_sender = input_sender.fast_move_sender();
    let prefs_in_fast = runtime_prefs.clone();
    let prefs_in_task = runtime_prefs.clone();
    {
        let fast_for_ui = fast_sender.clone();
        *setup
            .fast_move
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(Box::new(move |x, y| {
            if !prefs_in_fast.view_only.load(Ordering::Acquire) {
                fast_for_ui.send_move(x, y);
            }
        }));
    }
    let mod_reset_flag = Arc::new(AtomicBool::new(false));
    let mod_reset_in = mod_reset_flag.clone();
    let clipboard_hub_in = clipboard_hub.clone();
    let input_send_task = tokio::spawn(async move {
        let mut input_rx = input_rx.lock().await;
        let mut mod_state = RemoteModifierState::default();
        let mut ctrl_cmd_remap = CtrlCmdRemapState::default();
        let mut swallowed_paste_v_up = false;
        if !prefs_in_task.view_only.load(Ordering::Acquire) {
            let _ = input_sender
                .send(InputEvent::MouseMove {
                    norm_x: 32768,
                    norm_y: 32768,
                })
                .await;
        }

        const SETTLE_QUIET: Duration = Duration::from_millis(12);
        const SETTLE_POLL: Duration = Duration::from_millis(8);

        // Pure event-driven settle loop: when the pointer is idle/settled (`!has_pending_work()`),
        // wait on `fast_sender.wait_for_move()` with ZERO periodic timer wakeups (0 Hz vs 125 Hz).
        loop {
            let need_settle_tick = fast_sender.has_pending_work();
            tokio::select! {
                maybe = input_rx.recv() => {
                    let Some(first) = maybe else {
                        break;
                    };
                    if prefs_in_task.view_only.load(Ordering::Acquire) {
                        while input_rx.try_recv().is_ok() {}
                        continue;
                    }
                    if mod_reset_in.swap(false, Ordering::AcqRel) {
                        mod_state.reset();
                        ctrl_cmd_remap.reset();
                        swallowed_paste_v_up = false;
                    }
                    // Ensure any throttled sub-6.5ms UI pointer move is transmitted with an
                    // earlier sequence number right before a mouse button, wheel, or key edge.
                    fast_sender.flush_pending_fast();
                    let mut batch = vec![first];
                    while batch.len() < 512 {
                        match input_rx.try_recv() {
                            Ok(next) => batch.push(next),
                            Err(_) => break,
                        }
                    }
                    for mut ev in aether_proto::coalesce_mouse_motion(batch) {
                        if let InputEvent::KeyScanCode {
                            ref mut scan_code,
                            ref mut extended,
                            pressed,
                        } = ev
                        {
                            let swap = prefs_in_task.swap_ctrl_cmd.load(Ordering::Acquire);
                            let (mapped_sc, mapped_ext) =
                                ctrl_cmd_remap.translate(*scan_code, *extended, pressed, swap);
                            *scan_code = mapped_sc;
                            *extended = mapped_ext;
                            mod_state.update(mapped_sc, mapped_ext, pressed);
                            if mapped_sc == 0x2F && !pressed && swallowed_paste_v_up {
                                swallowed_paste_v_up = false;
                                continue;
                            }
                            if clipboard_hub_in.maybe_intercept_remote_paste(
                                session_id_clip,
                                mod_state.ctrl_down,
                                mod_state.meta_down,
                                mod_state.alt_down,
                                mod_state.shift_down,
                                mapped_sc,
                                pressed,
                            ) {
                                swallowed_paste_v_up = true;
                                continue;
                            }
                        }
                        if let Err(err) = input_sender.send(ev).await {
                            tracing::debug!("input send error: {err:#}");
                            if conn_input_health.close_reason().is_some() {
                                return;
                            }
                        }
                    }
                }
                maybe_ctrl_ev = input_ctrl_rx.recv() => {
                    if let Some(ev) = maybe_ctrl_ev {
                        if !prefs_in_task.view_only.load(Ordering::Acquire) {
                            let _ = input_sender.send(ev).await;
                        }
                    }
                }
                _ = fast_sender.wait_for_move(), if !need_settle_tick => {
                    // Pointer just moved; loop around to arm the short 8 ms settle sleep.
                }
                _ = tokio::time::sleep(SETTLE_POLL), if need_settle_tick => {
                    if prefs_in_task.view_only.load(Ordering::Acquire) {
                        continue;
                    }
                    fast_sender.flush_pending_fast();
                    if let Some((norm_x, norm_y)) = fast_sender.take_unsettled(SETTLE_QUIET) {
                        if let Err(err) = input_sender
                            .send(InputEvent::MouseMove { norm_x, norm_y })
                            .await
                        {
                            tracing::debug!("settle move send error: {err:#}");
                            if conn_input_health.close_reason().is_some() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    });

    // 5. Reliable control stream receiver + in-session file/viewport control multiplexing
    let mut ctrl_rx = session.ctrl_rx;
    let conn_close_watch = session.conn.clone();
    // Phase 3 A3 optional optimization (05-phase3-design doc §3.3): a dedicated clone for the
    // `P2pUdpCandidates` handler further below, which runs in this same loop, not inside
    // `input_send_task`'s own `async move` closure above -- `conn_input_health` was fully moved
    // into that closure (`QuicConnection` is not `Copy`) and is not reachable here.
    let conn_p2p_punch_hint = session.conn.clone();
    let local_user_disconnected = Arc::new(AtomicBool::new(false));
    let mut host_disconnect_reason: Option<String> = None;
    let mut active_udp_fp_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut precollected_p2p_candidates: Option<PrecollectedCandidates> = None;
    let neg_ctrl_rx = setup.negotiator.clone();
    let mut ctrl_fut = Box::pin(drive_viewport_controls(
        size_rx,
        action_rx,
        degrade_rx,
        granted_caps,
        ctrl_out_ctrl,
        input_ctrl_tx,
        conn_ctrl_files,
        proxy_ctrl,
        res_ctrl,
        scale_ctrl,
        topology_ctrl,
        prefs_ctrl,
        br_ctrl,
        plan_ctrl,
        mon_ctrl,
        audio_ctrl,
        muted_ctrl,
        scale_lbl_ctrl,
        note_ctrl,
        notify_ctrl,
        clipboard_hub.clone(),
        mod_reset_flag,
        decode_queue.clone(),
        video_paused_drv,
        need_pli_keyframe.clone(),
        ack_notify.clone(),
        local_user_disconnected.clone(),
        session_active_drv,
        clip_sync_drv,
        peer_label_drv,
    ));
    let mut upload_fut = Box::pin(async {
        let mut pending_next: Option<DroppedFileBatch> = None;
        loop {
            let mut batch = match pending_next.take() {
                Some(b) => b,
                None => match file_rx.recv().await {
                    Some(b) => b,
                    None => break,
                },
            };

            // Coalesce multi-file bursts emitted one-by-one by winit on non-Windows or legacy paths
            // within a 25ms window when they share the same destination routing.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(25);
            loop {
                match tokio::time::timeout_at(deadline, file_rx.recv()).await {
                    Ok(Some(next)) => {
                        if next.target_drawer_dir == batch.target_drawer_dir {
                            batch.paths.extend(next.paths);
                            if batch.remote_norm_pos.is_none() {
                                batch.remote_norm_pos = next.remote_norm_pos;
                            }
                        } else {
                            pending_next = Some(next);
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }

            let mut deduped: Vec<PathBuf> = Vec::with_capacity(batch.paths.len());
            for p in batch.paths {
                if !deduped.contains(&p) {
                    deduped.push(p);
                }
            }
            if deduped.is_empty() {
                continue;
            }

            let count = deduped.len();
            let first_label = deduped[0]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| deduped[0].display().to_string());
            let batch_label = if count == 1 {
                first_label.clone()
            } else {
                format!("{first_label} 等 {count} 项")
            };

            if !file_allowed {
                *note_files.lock() = Some((
                    format!("告警: 当前会话未允许文件传输 ({batch_label})"),
                    Instant::now(),
                ));
                hud_files.notify_one();
                continue;
            }

            if drag_drop_supported {
                *note_files.lock() = Some((
                    format!("正在拖拽复制 {batch_label}..."),
                    Instant::now(),
                ));
                hud_files.notify_one();
                let note_up = note_files.clone();
                let hud_up = hud_files.clone();
                let prog_label = batch_label.clone();
                let mut last_pct = u64::MAX;
                let res = aether_net::send_dropped_files(
                    &conn_files,
                    &deduped,
                    batch.remote_norm_pos,
                    batch.target_drawer_dir.clone(),
                    |sent, total| {
                        let pct = if total == 0 { 100 } else { sent * 100 / total };
                        if pct != last_pct && (pct == 100 || last_pct == u64::MAX || pct >= last_pct + 2) {
                            last_pct = pct;
                            *note_up.lock() = Some((
                                format!("正在拖拽复制 {prog_label} {pct}%"),
                                Instant::now(),
                            ));
                            hud_up.notify_one();
                        }
                    },
                )
                .await;
                match res {
                    Ok(Some((top_count, _saved))) => {
                        if let Some(dir) = batch.target_drawer_dir {
                            *note_files.lock() = Some((
                                format!("已上传 {top_count} 项至远端目录: {dir}"),
                                Instant::now(),
                            ));
                            hud_files.notify_one();
                            handle_file_overlay_action(
                                ViewportAction::ListRemoteDir(Some(dir)),
                                &conn_files,
                                &proxy_files,
                            );
                        } else {
                            *note_files.lock() = Some((
                                format!("已拖拽复制 {top_count} 项到远端目标窗口"),
                                Instant::now(),
                            ));
                            hud_files.notify_one();
                        }
                    }
                    Ok(None) => {
                        *note_files.lock() =
                            Some(("拖拽项目中无有效文件可复制".into(), Instant::now()));
                        hud_files.notify_one();
                    }
                    Err(err) => {
                        *note_files.lock() = Some((
                            format!("拖拽复制失败: {err}"),
                            Instant::now(),
                        ));
                        hud_files.notify_one();
                    }
                }
            } else {
                // Backward-compatible fallback for older Host builds without `CAP_DRAG_DROP_FILES`.
                for path in deduped {
                    let label = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.display().to_string());
                    if path.is_dir() {
                        *note_files.lock() = Some((
                            format!("对端版本较旧，不支持文件夹拖拽 ({label})，请升级被控端"),
                            Instant::now(),
                        ));
                        hud_files.notify_one();
                        continue;
                    }
                    let note_up = note_files.clone();
                    let hud_up = hud_files.clone();
                    let mut last_pct = u64::MAX;
                    let res = aether_net::send_file(&conn_files, &path, |sent, total| {
                        let pct = if total == 0 { 100 } else { sent * 100 / total };
                        if pct != last_pct {
                            last_pct = pct;
                            *note_up.lock() = Some((
                                format!("正在上传 {label} {pct}%"),
                                Instant::now(),
                            ));
                            hud_up.notify_one();
                        }
                    })
                    .await;
                    match res {
                        Ok(saved) => {
                            *note_files.lock() = Some((
                                format!("已发送 {label} ({saved})"),
                                Instant::now(),
                            ));
                            hud_files.notify_one();
                        }
                        Err(err) => {
                            *note_files.lock() = Some((
                                format!("上传失败: {err}"),
                                Instant::now(),
                            ));
                            hud_files.notify_one();
                        }
                    }
                }
            }
        }
    });

    let exit_branch: String;
    loop {
        tokio::select! {
            _ = &mut ctrl_fut => {
                exit_branch = "ctrl_fut".to_string();
                break;
            }
            _ = &mut upload_fut => {
                exit_branch = "upload_fut".to_string();
                local_user_disconnected.store(true, Ordering::Relaxed);
                break;
            }
            _ = conn_close_watch.closed() => {
                exit_branch = "conn_closed".to_string();
                break;
            }
            msg_res = aether_net::read_control_msg(&mut ctrl_rx) => {
                let msg = match msg_res {
                    Ok(m) => m,
                    Err(err) => {
                        exit_branch = format!("ctrl_rx_err({err:#})");
                        break;
                    }
                };
                *last_ctrl_rx_at.lock() = Instant::now();
                match msg {
                    ControlMessage::Disconnect { reason } => {
                        exit_branch = format!("host_disconnect({reason})");
                        host_disconnect_reason = Some(reason);
                        break;
                    }
                    ControlMessage::VideoFrameReliable {
                        frame_seq, payload, ..
                    } => {
                        decode_queue.push(frame_seq, Bytes::from(payload));
                    }
                    ControlMessage::Pong { echo_ts_us } => {
                        let now_us = epoch.elapsed().as_micros() as u64;
                        let rtt = now_us.saturating_sub(echo_ts_us) as u32;
                        latest_rtt_us.store(rtt, Ordering::Relaxed);
                    }
                    ControlMessage::CursorShape {
                        shape_hash,
                        hotspot_x,
                        hotspot_y,
                        width,
                        height,
                        rgba_pixels,
                    } => {
                        let _ = proxy.send_event(ViewportEvent::UpdateCursorShape {
                            shape_hash,
                            rgba: rgba_pixels,
                            width,
                            height,
                            hotspot_x,
                            hotspot_y,
                        });
                    }
                    ControlMessage::CursorShapeSelect { shape_hash } => {
                        let _ = proxy.send_event(ViewportEvent::SelectCursorShape { shape_hash });
                    }
                    ControlMessage::ClipboardText { text } => {
                        tracing::info!("viewer<-host received clipboard text ({} bytes)", text.len());
                        if session_active_ctrl.load(Ordering::Acquire)
                            && clip_sync_ctrl.load(Ordering::Acquire)
                        {
                            clipboard_hub.on_remote_text(session_id_clip, text);
                        }
                    }
                    ControlMessage::ClipboardOfferAnnounce { offer_id, meta } => {
                        tracing::info!(
                            "viewer<-host received lazy clipboard offer (sid={session_id_clip}, offer={offer_id})"
                        );
                        if session_active_ctrl.load(Ordering::Acquire)
                            && clip_sync_ctrl.load(Ordering::Acquire)
                        {
                            clipboard_hub.on_remote_offer_announce(session_id_clip, offer_id, meta);
                        }
                    }
                    ControlMessage::HostNotice { text } => {
                        *transfer_note.lock() = Some((text, Instant::now()));
                        hud_notify.notify_one();
                    }
                    ControlMessage::ReportPrivacyState {
                        privacy_screen,
                        local_input_blocked,
                        supported,
                        reason,
                    } => {
                        runtime_prefs
                            .privacy_screen
                            .store(privacy_screen, Ordering::Release);
                        runtime_prefs
                            .block_local_input
                            .store(local_input_blocked, Ordering::Release);
                        let msg = if !reason.trim().is_empty() {
                            if !supported {
                                format!("告警: {reason}")
                            } else {
                                reason
                            }
                        } else {
                            match (privacy_screen, local_input_blocked) {
                                (true, true) => {
                                    "已开启隐私屏防窥并锁定被控端物理键鼠（远控正常）".to_string()
                                }
                                (true, false) => {
                                    "已开启被控端隐私屏防窥（物理显示器黑屏，远控画面不受影响）"
                                        .to_string()
                                }
                                (false, true) => {
                                    "已锁定被控端物理键鼠输入（远控操作不受影响）".to_string()
                                }
                                (false, false) => "已关闭隐私屏防窥与物理键鼠锁定".to_string(),
                            }
                        };
                        *transfer_note.lock() = Some((msg, Instant::now()));
                        emit_full_toolbar_state(
                            &proxy,
                            *resolution_state.lock(),
                            *scale_state.lock(),
                            &topology,
                            active_monitor.load(Ordering::Relaxed),
                            &runtime_prefs,
                            audio_muted.load(Ordering::Relaxed),
                            clip_sync_ctrl.load(Ordering::Acquire),
                        );
                        hud_notify.notify_one();
                    }
                    ControlMessage::SetViewOnlyMode { enabled } => {
                        runtime_prefs.view_only.store(enabled, Ordering::Release);
                        *transfer_note.lock() = Some((
                            if enabled {
                                "仅观看模式已生效（已禁用远控键鼠输入）"
                            } else {
                                "仅观看模式已关闭（已恢复远控键鼠输入）"
                            }
                            .to_string(),
                            Instant::now(),
                        ));
                        emit_full_toolbar_state(
                            &proxy,
                            *resolution_state.lock(),
                            *scale_state.lock(),
                            &topology,
                            active_monitor.load(Ordering::Relaxed),
                            &runtime_prefs,
                            audio_muted.load(Ordering::Relaxed),
                            clip_sync_ctrl.load(Ordering::Acquire),
                        );
                        hud_notify.notify_one();
                    }
                    ControlMessage::ReportYuv444Support { supported, reason } => {
                        let eff_ok = local_hw_yuv444 && supported;
                        let why = if !local_hw_yuv444 {
                            ScreenDecoder::hw_yuv444_unavailable_reason().to_string()
                        } else if reason.trim().is_empty() {
                            "被控端显卡不支持硬件 HEVC 4:4:4 编码".to_string()
                        } else {
                            reason
                        };
                        runtime_prefs.set_yuv444_support(eff_ok, why.clone());
                        if !eff_ok && runtime_prefs.yuv444.swap(false, Ordering::Relaxed) {
                            *transfer_note.lock() = Some((
                                format!("告警: 无法开启 4:4:4 原画（{why}），已自动切回硬件加速"),
                                Instant::now(),
                            ));
                        }
                        emit_full_toolbar_state(
                            &proxy,
                            *resolution_state.lock(),
                            *scale_state.lock(),
                            &topology,
                            active_monitor.load(Ordering::Relaxed),
                            &runtime_prefs,
                            audio_muted.load(Ordering::Relaxed),
                            clip_sync_ctrl.load(Ordering::Acquire),
                        );
                        hud_notify.notify_one();
                    }
                    ControlMessage::ReportActiveCodecTier { tier, reason } => {
                        let host_tier = CodecTier::from_u8(tier);
                        let maybe_tr = neg_ctrl_rx.lock().on_host_reported_tier(host_tier, &reason);
                        if let Some(tr) = maybe_tr {
                            tracing::warn!(
                                "host reported encoder downgrade {:?} -> {:?} ({reason})",
                                tr.from,
                                tr.to
                            );
                            runtime_prefs
                                .codec_tier
                                .store(tr.to.to_u8(), Ordering::Relaxed);
                            if tr.to != CodecTier::HevcHardware {
                                runtime_prefs.yuv444.store(false, Ordering::Relaxed);
                            }
                            *runtime_prefs.codec_degrade_badge.lock() = Some(tr.hud_badge.clone());
                            *transfer_note.lock() = Some((tr.hud_alert.clone(), Instant::now()));
                            emit_full_toolbar_state(
                                &proxy,
                                *resolution_state.lock(),
                                *scale_state.lock(),
                                &topology,
                                active_monitor.load(Ordering::Relaxed),
                                &runtime_prefs,
                                audio_muted.load(Ordering::Relaxed),
                                clip_sync_ctrl.load(Ordering::Acquire),
                            );
                            if tr.to.clamps_to_1080p() {
                                let _ = degrade_tx.send(tr);
                            }
                            hud_notify.notify_one();
                        }
                    }
                    ControlMessage::DisplayTopologyChanged {
                        monitor_count: new_count,
                        active_monitor: new_active,
                        active_width,
                        active_height,
                        vdd_enabled,
                        active_is_owned_vdd,
                    } => {
                        topology
                            .monitor_count
                            .store(new_count.max(1), Ordering::Relaxed);
                        active_monitor.store(new_active, Ordering::Relaxed);
                        topology.vdd_enabled.store(vdd_enabled, Ordering::Relaxed);
                        topology
                            .active_is_owned_vdd
                            .store(active_is_owned_vdd, Ordering::Relaxed);
                        if vdd_enabled
                            && active_is_owned_vdd
                            && active_width >= 1920
                            && active_height >= 1080
                        {
                            *runtime_prefs.vdd_dims.lock() = (active_width, active_height);
                        }
                        // Always bind `effective_host_dims` to the active screen's real dimensions
                        // so changing `编码分辨率` scales the encoded stream strictly within the
                        // Host's actual screen size without modifying the Host's screen resolution.
                        *topology.effective_host_dims.lock() =
                            (active_width.max(2), active_height.max(2));
                        let _ = proxy.send_event(ViewportEvent::UpdateRemoteDesktopSize {
                            width: active_width.max(2),
                            height: active_height.max(2),
                        });
                        topology.notify.notify_one();
                        hud_notify.notify_one();
                    }
                    ControlMessage::UdpFastPathOffer {
                        relay_udp_addr,
                        session_id_send,
                        session_id_recv,
                        relay_secret,
                        e2ee_key,
                    } => {
                        let relay_choice: Option<Option<std::net::SocketAddr>> =
                            if relay_udp_addr.trim().is_empty() {
                                if (granted_caps & CAP_P2P_UDP_PUNCH) != 0 && !relay_forced_fb {
                                    Some(None)
                                } else {
                                    None
                                }
                            } else {
                                relay_udp_addr.parse::<std::net::SocketAddr>().ok().map(Some)
                            };
                        if let Some(relay_addr_opt) = relay_choice {
                            if let Some(prev) = active_udp_fp_task.take() {
                                prev.abort();
                            }
                            if let Some(old_fp) = viewer_udp_fp.write().take() {
                                old_fp.mark_closed();
                            }
                            // Phase 3 L9: a new offer replaces the fast path outright; any
                            // precollection in flight was for the socket we just tore down.
                            if let Some(stale) = precollected_p2p_candidates.take() {
                                stale.handle.abort();
                            }
                            if let Ok(fp) =
                                aether_net::udp_fastpath::UdpFastPath::bind_optional_relay(
                                    relay_addr_opt,
                                    session_id_send,
                                    session_id_recv,
                                    relay_secret,
                                    e2ee_key,
                                )
                                .await
                            {
                                if let Some(addr) = relay_addr_opt {
                                    tracing::info!("Viewer bound UDP fast-path to {addr}");
                                } else {
                                    tracing::info!(
                                        "Viewer bound direct-only P2P UDP punch socket (v4={})",
                                        fp.v4_local_port()
                                    );
                                }
                                // Phase 3 L9: start our own round-1 gather now, in parallel with
                                // whatever the Host is doing on its side, instead of waiting for
                                // the Host's round-1 `P2pUdpCandidates` to arrive first (the
                                // `P2pUdpCandidates` handler below awaits this instead of
                                // re-gathering serially once that message lands).
                                if !relay_forced_fb {
                                    let ips_pre = local_iface_ips.clone();
                                    let fp_pre = fp.clone();
                                    precollected_p2p_candidates = Some(PrecollectedCandidates {
                                        fp: fp.clone(),
                                        started_at: Instant::now(),
                                        handle: tokio::spawn(async move {
                                            fp_pre.gather_p2p_candidates(&ips_pre, 1, true).await
                                        }),
                                    });
                                }
                                // Populate synchronously BEFORE reading the next BiStream #0
                                // `P2pUdpCandidates` frame so candidate exchange never races bind!
                                *viewer_udp_fp.write() = Some(fp.clone());
                                let tx_fp = udp_fp_tx.clone();
                                let shard_fp = shard_tx_fp.clone();
                                let rx_bytes_fp = rx_video_bytes.clone();
                                let note_fp = transfer_note.clone();
                                let hud_fp = hud_notify.clone();
                                let shared_fp = viewer_udp_fp.clone();
                                active_udp_fp_task = Some(tokio::spawn(async move {
                                    let fp_punch = fp.clone();
                                    let punch_task = tokio::spawn(async move {
                                        let mut tick = tokio::time::interval(
                                            aether_net::udp_fastpath::UDP_FASTPATH_PUNCH_INTERVAL,
                                        );
                                        tick.set_missed_tick_behavior(
                                            tokio::time::MissedTickBehavior::Delay,
                                        );
                                        loop {
                                            tick.tick().await;
                                            if !fp_punch.send_punch() {
                                                break;
                                            }
                                        }
                                    });
                                    let mut announced = false;
                                    let mut rx_batch: Vec<Bytes> = Vec::with_capacity(64);
                                    while fp.recv_datagrams_batch(&mut rx_batch, 64).await.is_ok() {
                                        if !announced {
                                            announced = true;
                                            if let Some(addr) = relay_addr_opt {
                                                if !fp.is_direct_active() {
                                                    *note_fp.lock() = Some((
                                                        format!("UDP Fast-Path active ({addr})"),
                                                        Instant::now(),
                                                    ));
                                                    hud_fp.notify_one();
                                                }
                                            }
                                        }
                                        let now_us = epoch.elapsed().as_micros() as u32;
                                        let mut tx_closed = false;
                                        for raw in rx_batch.drain(..) {
                                            if let Ok(dgram) =
                                                aether_net::parse_incoming_datagram(raw)
                                            {
                                                match dgram {
                                                    // Zero-hop fast path: deliver video shards
                                                    // straight to `reasm_handle`, skipping the
                                                    // intermediate `udp_fp_tx -> dgram_task` hop.
                                                    IncomingDatagram::VideoShard(shard) => {
                                                        rx_bytes_fp.fetch_add(
                                                            shard.len() as u64,
                                                            Ordering::Relaxed,
                                                        );
                                                        let _ = shard_fp.try_send((shard, now_us));
                                                    }
                                                    other => {
                                                        if tx_fp.try_send(other).is_err()
                                                            && tx_fp.is_closed()
                                                        {
                                                            tx_closed = true;
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if tx_closed {
                                            break;
                                        }
                                    }
                                    punch_task.abort();
                                    let mut g = shared_fp.write();
                                    if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &fp)) {
                                        *g = None;
                                    }
                                }));
                            }
                        }
                    }
                    ControlMessage::P2pUdpCandidates {
                        round,
                        nat_kind,
                        port_delta,
                        candidates,
                        is_ack_sync,
                    } => {
                        if !relay_forced_fb {
                            if let Some(fp) = viewer_udp_fp.read().clone() {
                                let peer_msg = ControlMessage::P2pUdpCandidates {
                                    round,
                                    nat_kind,
                                    port_delta,
                                    candidates,
                                    is_ack_sync,
                                };
                                // Phase 3 A3 optional optimization (05-phase3-design doc §3.3,
                                // "加快快速通道直连建立"), `AETHER_PATH_ARBITER=1` +
                                // `CAP_MEDIA_PATH_V2`, default off/`None`: see
                                // `direct_path_ip_hint`'s doc comment for what this is and, just
                                // as importantly, what it deliberately is not (never a
                                // replacement for the peer's own candidates, never treated as "no
                                // hint means no good path").
                                let hint_ip = if aether_net::path_policy::path_arbiter_enabled()
                                    && media_path_v2_granted
                                {
                                    aether_net::active_path_stats(&conn_p2p_punch_hint)
                                        .and_then(|s| aether_net::direct_path_ip_hint(&s))
                                } else {
                                    None
                                };
                                if !is_ack_sync {
                                    let ips = local_iface_ips.clone();
                                    let tx_out = ctrl_out_tx.clone();
                                    // Phase 3 L9: reuse our own round-1 gather started right
                                    // after binding (see the `UdpFastPathOffer` handler above)
                                    // instead of gathering again from scratch -- the two ~400ms
                                    // gathers used to run fully serially. Only valid for round 1
                                    // (round >= 2 always re-gathers fresh, matching the
                                    // pre-existing repunch behavior), for this same fp (a
                                    // replaced fast path invalidates it), and within a 5s
                                    // freshness window (NAT mappings can shift by the time the
                                    // Host's candidates actually arrive).
                                    let precollected = (round == 1)
                                        .then(|| precollected_p2p_candidates.take())
                                        .flatten()
                                        .filter(|p| {
                                            Arc::ptr_eq(&p.fp, &fp)
                                                && p.started_at.elapsed() < Duration::from_secs(5)
                                        });
                                    tokio::spawn(async move {
                                        let reply = match precollected {
                                            Some(pre) => match pre.handle.await {
                                                Ok(reply) => reply,
                                                Err(_) => {
                                                    fp.gather_p2p_candidates(&ips, round, true)
                                                        .await
                                                }
                                            },
                                            None => {
                                                fp.gather_p2p_candidates(&ips, round, true).await
                                            }
                                        };
                                        let _ = tx_out.send(reply);
                                        tokio::time::sleep(Duration::from_millis(10)).await;
                                        fp.spawn_synchronized_punch(peer_msg, hint_ip);
                                    });
                                } else {
                                    fp.spawn_synchronized_punch(peer_msg, hint_ip);
                                }
                            }
                        }
                    }
                    ControlMessage::HostTelemetry {
                        encode_latency_us,
                        encoded_fps,
                        local_drops,
                        host_pipeline_us,
                        encoder_label,
                    } => {
                        *host_telemetry.lock() = HostTelemetrySnapshot {
                            encode_us: encode_latency_us,
                            encoded_fps,
                            drops: local_drops,
                            pipeline_us: host_pipeline_us,
                            encoder: encoder_label,
                        };
                    }
                    _ => {}
                }
            }
        }
    }

    let user_disc = local_user_disconnected.load(Ordering::Relaxed);
    let watchdog_recovery = local_watchdog_recovery.load(Ordering::Acquire);
    let (close_summary, close_class) = aether_net::classify_quic_close(&conn_close_watch);
    tracing::info!(
        "viewer stream loop ended ({exit_branch}): host_reason={:?}, user_disc={user_disc}, watchdog_recovery={watchdog_recovery}, quic_close={close_summary} ({close_class:?})",
        host_disconnect_reason
    );

    let reconnect_reason = classify_viewer_reconnect_reason(
        user_disc,
        watchdog_recovery,
        host_disconnect_reason.as_deref(),
        &close_summary,
        close_class,
    );

    let actionable_host_err = if user_disc {
        None
    } else {
        host_disconnect_reason.as_ref().and_then(|r| {
            let t = r.trim();
            if t.is_empty()
                || t == "host disconnected"
                || t == "client disconnected"
                || t == aether_proto::DISCONNECT_REASON_HOST_UPDATING
                || t == aether_proto::DISCONNECT_REASON_TRANSPORT_INTERRUPTED
            {
                None
            } else {
                Some(t.to_string())
            }
        })
    };

    match reconnect_reason {
        ReconnectReason::HostUpdating => {
            let _ = proxy.send_event(ViewportEvent::SetOverlayStatus(Some(
                "被控端正在应用更新并重启，正在保持窗口并自动重连...".into(),
            )));
        }
        ReconnectReason::NetworkInterrupted => {
            let _ = proxy.send_event(ViewportEvent::SetOverlayStatus(Some(
                "网络连接波动，正在保持窗口并自动恢复远控会话...".into(),
            )));
        }
        ReconnectReason::None => {
            if let Some(ref err_msg) = actionable_host_err {
                // Show the localized Host error banner and let the outer session loop record
                // `fatal_host_error` BEFORE dispatching `CloseSession` (avoiding exit-race drops).
                let _ = proxy.send_event(ViewportEvent::SetOverlayStatus(Some(err_msg.clone())));
            } else {
                // Close the remote control window immediately on explicit user/peer disconnect.
                let _ = proxy.send_event(ViewportEvent::CloseSession);
            }
        }
    }

    if let Some(prev) = active_udp_fp_task.take() {
        prev.abort();
    }
    if let Some(old_fp) = viewer_udp_fp.write().take() {
        old_fp.mark_closed();
    }
    drop(ctrl_fut);
    drop(upload_fut);
    peer_bi_accept_task.abort();
    drop(_clipboard_session_guard);
    if let Some(ref audio) = audio_handle {
        audio.signal_stop();
    }
    input_send_task.abort();
    feedback_task.abort();
    reliable_video_task.abort();
    reasm_stop.store(true, Ordering::Relaxed);
    dgram_task.abort();
    let _ = dgram_task.await;
    decode_queue.close();
    let audio_join = audio_handle.and_then(|arc_h| Arc::try_unwrap(arc_h).ok());
    let join_res = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || {
            let _ = reasm_handle.join();
            let _ = decode_handle.join();
            if let Some(h) = audio_join {
                h.stop_and_join();
            }
        }),
    )
    .await;
    if join_res.is_err() {
        tracing::warn!("viewer stream worker join exceeded 3s; detaching stalled worker to avoid reconnect hang");
    }
    let _ = tokio::time::timeout(Duration::from_millis(600), keepalive_ep.close()).await;

    let res_out = *resolution_state.lock();
    let scale_out = *scale_state.lock();
    let mon_out = active_monitor.load(Ordering::Relaxed);
    let muted_out = audio_muted.load(Ordering::Relaxed);
    SessionExitState {
        resolution: res_out,
        scale: scale_out,
        monitor: mon_out,
        audio_muted: muted_out,
        reconnect_reason,
        fatal_host_error: actionable_host_err,
    }
}

/// Classifies why the Viewer's active QUIC session ended, ensuring internal watchdog/stall closes
/// (`LocallyClosed` with `user_disc == false`) ALWAYS trigger seamless auto-reconnection instead
/// of silently destroying the remote desktop window like a crash.
fn classify_viewer_reconnect_reason(
    user_disc: bool,
    watchdog_recovery: bool,
    host_disconnect_reason: Option<&str>,
    close_summary: &str,
    close_class: aether_net::QuicCloseClass,
) -> ReconnectReason {
    if user_disc {
        ReconnectReason::None
    } else if watchdog_recovery {
        ReconnectReason::NetworkInterrupted
    } else if host_disconnect_reason == Some(aether_proto::DISCONNECT_REASON_HOST_UPDATING)
        || close_class == aether_net::QuicCloseClass::HostUpdatingRestart
    {
        ReconnectReason::HostUpdating
    } else if host_disconnect_reason == Some(aether_proto::DISCONNECT_REASON_TRANSPORT_INTERRUPTED) {
        ReconnectReason::NetworkInterrupted
    } else if host_disconnect_reason.is_some() {
        ReconnectReason::None
    } else if close_class == aether_net::QuicCloseClass::ExplicitUserDisconnect {
        if close_summary.contains("LocallyClosed") {
            ReconnectReason::NetworkInterrupted
        } else {
            ReconnectReason::None
        }
    } else {
        ReconnectReason::NetworkInterrupted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_is_lan_nack_legacy_formula_when_flag_off() {
        let mk = |is_direct: bool, rtt_ms: u64, mode_label: &'static str| aether_net::ActivePathStats {
            is_direct,
            rtt: Duration::from_millis(rtt_ms),
            mode_label,
            peer_addr: "10.0.0.5:3478".to_string(),
        };
        assert!(classify_is_lan_nack(Some(&mk(true, 5, "LAN")), false));
        // The legacy ad hoc formula never guards against an unmeasured RTT, so a fresh direct
        // path that hasn't completed its first round trip yet reads as "LAN" here -- preserved
        // byte-for-byte when the flag is off so default sessions see zero behavior change.
        assert!(classify_is_lan_nack(Some(&mk(true, 0, "LAN")), false));
        assert!(
            !classify_is_lan_nack(Some(&mk(false, 1, "Relay")), false),
            "a relay is never LAN"
        );
        assert!(
            !classify_is_lan_nack(Some(&mk(true, 10, "LAN")), false),
            "10ms is over the 8ms threshold"
        );
        assert!(!classify_is_lan_nack(None, false));
    }

    #[test]
    fn classify_is_lan_nack_path_class_formula_when_flag_on_fixes_the_unmeasured_rtt_quirk() {
        let mk = |is_direct: bool, rtt_ms: u64, mode_label: &'static str| aether_net::ActivePathStats {
            is_direct,
            rtt: Duration::from_millis(rtt_ms),
            mode_label,
            peer_addr: "10.0.0.5:3478".to_string(),
        };
        assert!(classify_is_lan_nack(Some(&mk(true, 5, "LAN")), true));
        // Unlike the legacy formula, `PathClass::is_low_rtt` requires `rtt > 0`, so an
        // unmeasured path is correctly not treated as "LAN" instead of defaulting to it.
        assert!(!classify_is_lan_nack(Some(&mk(true, 0, "LAN")), true));
        assert!(
            !classify_is_lan_nack(Some(&mk(false, 1, "Relay")), true),
            "a relay is never LAN"
        );
        assert!(
            !classify_is_lan_nack(Some(&mk(true, 10, "LAN")), true),
            "10ms is over the 8ms threshold"
        );
        assert!(!classify_is_lan_nack(None, true));
    }

    #[test]
    fn test_resolve_monitor_target_cycle_and_bounds() {
        assert_eq!(
            resolve_monitor_target(&ViewportAction::CycleMonitor, 0, 1),
            Err("Single monitor (1/1)".to_string())
        );
        assert_eq!(
            resolve_monitor_target(&ViewportAction::CycleMonitor, 0, 3),
            Ok(1)
        );
        assert_eq!(
            resolve_monitor_target(&ViewportAction::CycleMonitor, 2, 3),
            Ok(0)
        );
        assert_eq!(
            resolve_monitor_target(&ViewportAction::SelectMonitor(1), 0, 2),
            Ok(1)
        );
        assert!(resolve_monitor_target(&ViewportAction::SelectMonitor(2), 0, 2).is_err());
    }

    #[test]
    fn test_stream_control_messages_yuv444_floor_and_negotiate_bounds() {
        let res = StreamResolution::Fixed1080p;
        let plan = res.plan((3840, 2160), None, 60);
        let msgs = stream_control_messages(plan, 0, 0, true, false);
        assert_eq!(msgs.len(), 4);
        assert!(matches!(msgs[0], ControlMessage::ConfigureCodec { hevc: false }));
        assert!(matches!(
            msgs[2],
            ControlMessage::ConfigureStream {
                max_fps: 60,
                target_bitrate_kbps: aether_codec::OPTIMAL_STREAM_BITRATE_KBPS,
                yuv444: true
            }
        ));
        assert!(matches!(
            msgs[3],
            ControlMessage::NegotiateStream {
                auto_fps: true,
                auto_bitrate: true,
                min_fps: 15,
                max_fps: 60,
                ..
            }
        ));

        // All resolution presets (720p/1080p/2K/4K) must request the same optimal bitrate
        // without emitting SetVirtualDisplayMode.
        for r in [
            StreamResolution::Fixed720p,
            StreamResolution::Fixed1080p,
            StreamResolution::Fixed1440p,
            StreamResolution::Fixed2160p,
        ] {
            let p = r.plan((3840, 2160), None, 60);
            let m = stream_control_messages(p, 0, 0, false, true);
            assert!(!m
                .iter()
                .any(|msg| matches!(msg, ControlMessage::SetVirtualDisplayMode { .. })));
            assert!(matches!(
                m[2],
                ControlMessage::ConfigureStream {
                    target_bitrate_kbps: aether_codec::OPTIMAL_STREAM_BITRATE_KBPS,
                    ..
                }
            ));
        }

        // Changing `编码分辨率` emits ONLY StreamViewport (never modifying Host desktop resolution).
        let res_only = resolution_only_control_messages(plan, 0, false);
        assert_eq!(res_only.len(), 1);
        assert!(matches!(
            res_only[0],
            ControlMessage::StreamViewport {
                max_width: 1920,
                max_height: 1080
            }
        ));
        let res_with_vdd = resolution_only_control_messages(plan, 0, true);
        assert_eq!(res_with_vdd.len(), 1);
        assert!(matches!(
            res_with_vdd[0],
            ControlMessage::StreamViewport {
                max_width: 1920,
                max_height: 1080
            }
        ));

        let fluid_msgs = stream_control_messages_with_policy(plan, 0, 0, false, true, true);
        assert_eq!(fluid_msgs.len(), 5);
        assert!(matches!(
            fluid_msgs[4],
            ControlMessage::SetDegradePolicy { fluid_motion: true }
        ));
    }

    #[test]
    fn test_desired_vdd_initial_dims_and_dynamic_super_res_plan() {
        // Opening second virtual screen in Native or 4K mode unlocks 3840x2160 super-resolution.
        assert_eq!(
            desired_vdd_initial_dims(StreamResolution::Native, Some((1920, 1080))),
            (3840, 2160)
        );
        assert_eq!(
            desired_vdd_initial_dims(StreamResolution::Fixed2160p, None),
            (3840, 2160)
        );
        assert_eq!(
            desired_vdd_initial_dims(StreamResolution::Fixed1440p, None),
            (2560, 1440)
        );
        assert_eq!(
            desired_vdd_initial_dims(StreamResolution::Auto, Some((2881, 1801))),
            (2880, 1800)
        );

        // On a 1080p physical/borrowed monitor, Fixed2160p caps output at 1920x1080;
        // once DisplayTopologyChanged flips active_is_owned_vdd=true, MAX_STREAM_DIMS unlocks 4K.
        let phy_plan = StreamResolution::Fixed2160p.plan((1920, 1080), None, 60);
        assert_eq!(phy_plan.output, (1920, 1080));
        assert_eq!(phy_plan.bitrate_kbps, aether_codec::OPTIMAL_STREAM_BITRATE_KBPS);
        let vdd_plan = StreamResolution::Fixed2160p.plan(MAX_STREAM_DIMS, None, 60);
        assert_eq!(vdd_plan.output, (3840, 2160));
        assert_eq!(vdd_plan.bitrate_kbps, phy_plan.bitrate_kbps);
    }

    #[test]
    fn test_summarize_codec_short_and_runtime_toolbar_prefs() {
        assert_eq!(
            summarize_codec_short("NVENC Direct (HEVC P4 ULL)", "D3D11VA HEVC", false, true),
            "HEVC (NVENC/硬解)"
        );
        assert_eq!(
            summarize_codec_short("AMD AMF Direct", "D3D11VA", true, true),
            "YUV444 (AMF/硬解)"
        );
        assert_eq!(
            summarize_codec_short("AMD AMF Direct (HEVC)", "AMD AMF Direct (HEVC UVD/VCN)", false, true),
            "HEVC (AMF/硬解)"
        );
        assert_eq!(
            summarize_codec_short("OpenH264 (software)", "OpenH264 (software)", false, false),
            "H.264 (OpenH264/软解)"
        );
        assert_eq!(
            summarize_codec_short("cap 40.0M q0ms", "", false, true),
            "HEVC (等待首帧)"
        );
        assert_eq!(
            summarize_codec_short(
                "cap 40.0M q0ms | VideoToolbox HW (HEVC)",
                "NVIDIA NVDEC Direct (HEVC HW)",
                false,
                true
            ),
            "HEVC (VideoToolbox/硬解)"
        );
        assert_eq!(
            summarize_codec_short(
                "cap 40.0M q0ms | NVENC Direct (H.264)",
                "VideoToolbox HW (H.264)",
                false,
                false
            ),
            "H.264 (NVENC/硬解)"
        );
        assert_eq!(
            summarize_codec_short(
                "cap 40.0M q0ms | NVENC Direct (H.264)",
                "VideoToolbox SW (H.264)",
                false,
                false
            ),
            "H.264 (NVENC/软解)"
        );
        let prefs = RuntimeToolbarPrefs::new(
            60,
            false,
            true,
            (3840, 2160),
            CodecTier::HevcHardware,
            None,
        );
        assert_eq!(prefs.degrade_mode(), 1);
        assert_eq!(prefs.active_tier(), CodecTier::HevcHardware);
        assert!(!prefs.can_use_hw_yuv444());
        prefs.set_yuv444_support(true, String::new());
        assert!(prefs.can_use_hw_yuv444());
        prefs.codec_tier.store(CodecTier::AvcHardware.to_u8(), Ordering::Relaxed);
        assert!(!prefs.can_use_hw_yuv444());
        prefs.codec_tier.store(CodecTier::HevcHardware.to_u8(), Ordering::Relaxed);
        prefs.yuv444.store(true, Ordering::Relaxed);
        assert_eq!(prefs.degrade_mode(), 2);

        // OpenH264 software fallback clamps stream output from 4K to 1080p while keeping aspect ratio.
        let hw_plan = plan_for_tier(
            StreamResolution::Fixed2160p,
            (3840, 2160),
            None,
            60,
            CodecTier::HevcHardware,
        );
        assert_eq!(hw_plan.output, (3840, 2160));
        let sw_plan = plan_for_tier(
            StreamResolution::Fixed2160p,
            (3840, 2160),
            None,
            60,
            CodecTier::OpenH264Software,
        );
        assert_eq!(sw_plan.output, (1920, 1080));
        assert_eq!(sw_plan.max_output, (1920, 1080));
    }

    #[test]
    fn watchdog_locally_closed_always_auto_reconnects_instead_of_closing_window() {
        use aether_net::QuicCloseClass;
        // Watchdog-triggered local close MUST auto-reconnect even though Quinn reports LocallyClosed.
        assert_eq!(
            classify_viewer_reconnect_reason(
                false,
                true,
                None,
                "LocallyClosed",
                QuicCloseClass::ExplicitUserDisconnect,
            ),
            ReconnectReason::NetworkInterrupted
        );
        // Any unexpected LocallyClosed without explicit user disconnect must also auto-reconnect.
        assert_eq!(
            classify_viewer_reconnect_reason(
                false,
                false,
                None,
                "LocallyClosed",
                QuicCloseClass::ExplicitUserDisconnect,
            ),
            ReconnectReason::NetworkInterrupted
        );
        // Explicit user disconnect closes cleanly without reconnecting.
        assert_eq!(
            classify_viewer_reconnect_reason(
                true,
                false,
                None,
                "LocallyClosed",
                QuicCloseClass::ExplicitUserDisconnect,
            ),
            ReconnectReason::None
        );
        // Explicit remote Host disconnect (ApplicationClosed / ControlMessage::Disconnect) closes cleanly.
        assert_eq!(
            classify_viewer_reconnect_reason(
                false,
                false,
                Some("host disconnected"),
                "ApplicationClosed(1, host disconnected)",
                QuicCloseClass::ExplicitUserDisconnect,
            ),
            ReconnectReason::None
        );
        assert_eq!(
            classify_viewer_reconnect_reason(
                false,
                false,
                None,
                "ApplicationClosed(1, host disconnected)",
                QuicCloseClass::ExplicitUserDisconnect,
            ),
            ReconnectReason::None
        );
        // Host updating restarts keep the window open for update-reconnect.
        assert_eq!(
            classify_viewer_reconnect_reason(
                false,
                false,
                Some(aether_proto::DISCONNECT_REASON_HOST_UPDATING),
                "ApplicationClosed(1, host_updating)",
                QuicCloseClass::HostUpdatingRestart,
            ),
            ReconnectReason::HostUpdating
        );
    }

    #[test]
    fn test_should_pause_video_stream_matrix() {
        // Active visible desktop -> streaming enabled.
        assert!(!should_pause_video_stream(false, true, false));
        // Window minimized -> paused regardless of active tab or terminal.
        assert!(should_pause_video_stream(true, true, false));
        assert!(should_pause_video_stream(true, false, false));
        assert!(should_pause_video_stream(true, true, true));
        // Inactive background session tab -> paused even while window is visible.
        assert!(should_pause_video_stream(false, false, false));
        assert!(should_pause_video_stream(false, false, true));
        // Active session covered by full-window embedded terminal -> desktop video paused.
        assert!(should_pause_video_stream(false, true, true));
    }

    #[test]
    fn test_ctrl_cmd_remap_state_no_stuck_keys_across_mid_press_toggle() {
        let mut r = CtrlCmdRemapState::default();
        // Disabled: Left Ctrl & Left Cmd pass through unchanged.
        assert_eq!(r.translate(0x1D, false, true, false), (0x1D, false));
        assert_eq!(r.translate(0x1D, false, false, false), (0x1D, false));
        assert_eq!(r.translate(0x5B, true, true, false), (0x5B, true));
        assert_eq!(r.translate(0x5B, true, false, false), (0x5B, true));

        // Enabled: Left/Right Ctrl <-> Left/Right Cmd swap cleanly.
        assert_eq!(r.translate(0x5B, true, true, true), (0x1D, false));
        assert_eq!(r.translate(0x1D, true, true, true), (0x5C, true));
        // Non-modifier keys untouched.
        assert_eq!(r.translate(0x2F, false, true, true), (0x2F, false));
        // Toggle swap OFF while physical Left Cmd (0x5B, true) is still held:
        // releasing physical Left Cmd MUST release remote Left Ctrl (0x1D, false) so nothing sticks!
        assert_eq!(r.translate(0x5B, true, false, false), (0x1D, false));
        assert_eq!(r.translate(0x1D, true, false, false), (0x5C, true));
    }
}
