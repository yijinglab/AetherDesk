use crate::presenter_helpers::*;
use aether_capture::{CapturedDesktopFrame, DesktopCapturer};
use aether_vdd::{SessionDisplay, VddController, VddResolution};
use aether_codec::{clamp_max_dims_for_tier, CodecTier, ScreenEncoder, DEFAULT_MAX_OUTPUT};
use aether_input::{
    clipboard_staging_root, ClipboardBridge, ClipboardItem, InputInjector, LazyClipboardProvider,
    LazyFileRangeReader,
};
use aether_media::{
    keyframe_arbiter_enabled, packetize_frame_with_fec, AbrController, AbrDecision, DeliveryRate,
    KeyframeArbiter, KeyframeReason, KeyframeRequestParams, NetworkTier, ShardRetransmitCache,
    WindowedMin,
};
use aether_net::{
    clipboard_lazy::{
        pull_clipboard_files_to_cache, pull_clipboard_image, serve_clipboard_pull_file_range,
        serve_clipboard_pull_files, serve_clipboard_pull_image, LocalClipboardOfferStore,
        RemoteFileRangeStream,
    },
    udp_fastpath::UdpFastPathRoute,
    HostSession, IncomingDatagram, QuicConnection, ViewerSession,
};
use aether_proto::{
    normalize_cursor_coord, ClipboardOfferMeta, ControlMessage, CursorPosDatagram,
    FileTransferFrame, InputEvent, InputOrderer, ReceiverFeedbackDatagram, SequencedInputFrame,
    TerminalStreamMsg, CAP_AUDIO_STREAM, CAP_CLIPBOARD_LAZY, CAP_CLIPBOARD_MEDIA,
    CAP_CLIPBOARD_SYNC, CAP_CODEC_NEGOTIATION, CAP_DRAG_DROP_FILES, CAP_FILE_RESUME,
    CAP_FILE_TRANSFER, CAP_INPUT_CONTROL, CAP_INTRA_REFRESH, CAP_MEDIA_PATH_V2, CAP_P2P_UDP_PUNCH,
    CAP_PRIVACY_SCREEN, CAP_REMOTE_TERMINAL, CAP_VIEW_ONLY_CONTROL, CAP_VIEWER_HW_YUV444_DEC,
    CAP_VIRTUAL_DISPLAY, CAP_YUV444_NEGOTIATION, CURSOR_SHAPE_CACHE_CAPACITY,
};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
struct SharedEncoderState {
    decision: AbrDecision,
    yuv444: bool,
    force_keyframe: bool,
    switch_monitor: Option<u8>,
    highest_acked_seq: u32,
    last_ack_at: Instant,
    /// EWMA of the measured send->decode-ACK round trip. The QUIC path RTT alone underestimates
    /// the credit loop because it excludes reassembly and hardware decode time.
    ack_rtt_us: u32,
    /// Windowed minimum of the send->ACK round trip (uncongested loop delay).
    min_ack_rtt_us: u32,
    /// Excess of the latest send->ACK time over its windowed floor: how long the newest frame sat in
    /// queues on the path (0 when no measurement yet).
    ack_queue_us: u32,
    /// Viewer requested AV1 (`ConfigureAv1`), masked by monotonic `min_locked_tier`.
    av1: bool,
    /// Viewer requested HEVC (`ConfigureCodec`), masked by monotonic `min_locked_tier`.
    hevc: bool,
    /// Pending gradual Intra-Refresh wave length (`Some(wave_frames)`) requested on mild packet loss.
    pending_intra_refresh: Option<u16>,
    /// Latched when `RequestCodecTier` or Host HW failure degrades the session to Tier-2 OpenH264.
    force_openh264: bool,
    /// Monotonic session codec tier floor (`Av1Hardware <= HevcHardware <= AvcHardware <= OpenH264Software`).
    min_locked_tier: CodecTier,
    /// Largest stream size requested by the Viewer (`ControlMessage::StreamViewport`).
    max_output: (u32, u32),
    /// Pending virtual display resolution request (`SetVirtualDisplayMode` or client Auto match).
    pending_vdd_mode: Option<VddResolution>,
    /// Pending on-demand second virtual screen toggle (`(enabled, initial_mode)`).
    pending_vdd_toggle: Option<(bool, VddResolution)>,
    /// Pending virtual display DPI percentage (`Some(0)` = auto, `Some(100..=400)` = manual).
    pending_vdd_dpi: Option<u16>,
    /// Monotonic counter bumped whenever capture switches monitor or virtual display geometry so
    /// the encoder never re-encodes a stale pre-switch surface during the 50ms DXGI settle window.
    capture_epoch: u32,
    /// Active 5-tier network path class driving ABR ceilings, BDP frame pacing & IDR boost.
    active_tier: NetworkTier,
    /// True when automatic FPS negotiation is active (`false` = user picked manual 30/60/90/120 FPS).
    auto_fps: bool,
    /// True when ABR automatic bitrate is active (`false` = manual fixed Mbps).
    auto_bitrate: bool,
    /// `false` = OfficeSharp (default: lock native/requested resolution, lower bitrate + FPS on weak links);
    /// `true` = FluidMotion (lock native/requested resolution and FPS, lower only bitrate on weak links).
    fluid_motion: bool,
    /// Set by the encoder thread when desktop motion resumes after `>= 4 s` of 0-FPS idle on an
    /// `L5-Relay` TCP WebSocket tunnel so `ctrl_task` soft-starts ABR alongside TCP slow-start.
    relay_idle_resumed: bool,
    /// Set by the encoder thread when desktop motion resumes after `>= 3 s` of 0-FPS idle on a
    /// non-LAN WAN/XDP path so `ctrl_task` synchronizes ABR's 12 Mbps soft-start clamp.
    wan_idle_resumed: bool,
}

/// Channel used to surface short host-side notices (e.g. received files) in the launcher UI.
pub type HostNotice = tokio::sync::mpsc::UnboundedSender<String>;

/// Tracks whether this session's GPU can do hardware HEVC 4:4:4, and which probe last decided it.
///
/// Phase 3 H-A: the cheap "primary adapter" probe (`ScreenEncoder::probe_primary_hw_yuv444`) runs
/// off the handshake-critical path because it can take tens to hundreds of ms (it may spin up a
/// throwaway NVENC session). The authoritative per-device check that the encoder thread performs
/// once it sees a real capture device (`ScreenEncoder::check_device_hw_yuv444` /
/// `take_yuv444_rejection`) is strictly more trustworthy, so `device_checked` prevents a
/// late-arriving primary-adapter probe result from clobbering it if the two race.
#[derive(Clone)]
struct Yuv444Status {
    supported: bool,
    reason: String,
    device_checked: bool,
}

struct HostLazyRangeReader {
    rt: tokio::runtime::Handle,
    stream: RemoteFileRangeStream,
}

impl LazyFileRangeReader for HostLazyRangeReader {
    fn read_range(&mut self, offset: u64, len: u32) -> anyhow::Result<Vec<u8>> {
        self.rt.block_on(self.stream.read_range(offset, len))
    }
}

struct HostRemoteLazyProvider {
    conn: QuicConnection,
    rt: tokio::runtime::Handle,
    staging_root: std::path::PathBuf,
}

impl LazyClipboardProvider for HostRemoteLazyProvider {
    fn pull_image(&self, offer_id: u64) -> anyhow::Result<(u32, u32, Vec<u8>)> {
        self.rt.block_on(pull_clipboard_image(&self.conn, offer_id))
    }

    fn open_file_range_reader(
        &self,
        offer_id: u64,
        entry_index: u32,
        _file_size: u64,
    ) -> anyhow::Result<Box<dyn LazyFileRangeReader>> {
        let stream = self.rt.block_on(RemoteFileRangeStream::open(
            &self.conn,
            offer_id,
            entry_index,
        ))?;
        Ok(Box::new(HostLazyRangeReader {
            rt: self.rt.clone(),
            stream,
        }))
    }

    fn pull_files_to_cache(&self, offer_id: u64) -> anyhow::Result<Vec<std::path::PathBuf>> {
        let cancel = AtomicBool::new(false);
        let res = self.rt.block_on(pull_clipboard_files_to_cache(
            &self.conn,
            offer_id,
            &self.staging_root,
            &cancel,
            |_, _| {},
        ))?;
        match res {
            Some((paths, _)) => Ok(paths),
            None => anyhow::bail!("clipboard file pull cancelled"),
        }
    }
}

/// RAII guard activating Windows 1 ms multimedia timer resolution (`timeBeginPeriod(1)`) while a
/// Host streaming session is active so capture/pacing sleeps never stall on Windows' 15.625 ms quantum.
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

pub async fn serve_authenticated_peer(
    session: HostSession,
    stop_flag: Arc<AtomicBool>,
    updating_restart: Arc<AtomicBool>,
    on_notice: HostNotice,
    // Phase 3 T3: `main.rs`'s `Instant::now()` taken right when `accept_incoming_conn()` returned
    // this connection, so the two logs below can report true end-to-end "accept -> settled/first
    // frame" latency instead of only "time since this function started".
    accept_at: Instant,
) -> anyhow::Result<bool> {
    let _timer_guard = WinTimerPeriodGuard::activate_1ms();
    let _latency_activity = crate::host_power::LatencyActivity::begin();
    let shared_cfg = Arc::new(Mutex::new(SharedEncoderState {
        decision: AbrDecision {
            target_bitrate_kbps: 15_000,
            max_fps: 30,
            fec_redundancy_ratio: 0.08,
            release_qp_cap: false,
        },
        yuv444: false,
        force_keyframe: true,
        switch_monitor: None,
        highest_acked_seq: 0,
        last_ack_at: Instant::now(),
        ack_rtt_us: 0,
        min_ack_rtt_us: 0,
        ack_queue_us: 0,
        av1: false,
        hevc: false,
        pending_intra_refresh: None,
        force_openh264: false,
        min_locked_tier: CodecTier::Av1Hardware,
        max_output: DEFAULT_MAX_OUTPUT,
        pending_vdd_mode: None,
        pending_vdd_toggle: None,
        pending_vdd_dpi: None,
        capture_epoch: 1,
        active_tier: NetworkTier::Tier5PublicRelay,
        auto_fps: true,
        auto_bitrate: true,
        fluid_motion: false,
        relay_idle_resumed: false,
        wan_idle_resumed: false,
    }));

    let active_monitor = Arc::new(AtomicU32::new(0));
    let force_cursor_refresh = Arc::new(AtomicBool::new(false));
    let force_cursor_ctrl = force_cursor_refresh.clone();
    let force_cursor_cap = force_cursor_refresh;
    let force_capture_reacquire = Arc::new(AtomicBool::new(false));
    let force_capture_reacquire_ctrl = force_capture_reacquire.clone();
    let force_capture_reacquire_cap = force_capture_reacquire;
    let active_monitor_rect = Arc::new(Mutex::new(None::<(i32, i32, i32, i32)>));
    let conn = session.conn.clone();
    let local_iface_ips = session.local_interface_ips();
    let relay_forced = aether_net::is_relay_forced_env();
    let configured_relay_url = session
        .configured_relay_url
        .clone()
        .or_else(crate::load_saved_relay_url);
    let granted_caps = session.granted_caps;
    let p2p_punch_enabled = (granted_caps & CAP_P2P_UDP_PUNCH) != 0 && !relay_forced;
    // Phase 3 A3 (`CAP_MEDIA_PATH_V2`, aether-proto doc comment): per-session gate for every
    // `path_arbiter_enabled()` check below. The env flag alone is process-wide and says nothing
    // about which Viewer is on the other end of *this* session -- an old Viewer that never
    // requested this bit (or a Host build that granted it before this Viewer connected and then
    // had the flag flipped, though that is not a supported runtime reconfiguration) would keep
    // running its own independent fast-path teardown (`emit_hud`'s old A3f logic) while this
    // Host's negotiator stopped doing the one thing that used to keep both sides' judgment in
    // sync. `session.granted_caps` already reflects the Host's own grant decision
    // (`grant_media_path_v2_if_requested` in aether-net, itself conditioned on
    // `path_arbiter_enabled()`), so checking both here is belt-and-suspenders, not redundant: it
    // stays correct even if the flag were ever toggled mid-process.
    let media_path_v2_granted = (granted_caps & CAP_MEDIA_PATH_V2) != 0;
    let ctrl_tx = Arc::new(tokio::sync::Mutex::new(session.ctrl_tx));
    let frame_sent_times = Arc::new(Mutex::new(VecDeque::<(u32, Instant, u32)>::with_capacity(64)));
    let retransmit_cache = Arc::new(Mutex::new(ShardRetransmitCache::new(32)));
    let last_idr_sent_seq = Arc::new(AtomicU32::new(0));
    let last_idr_sent_us = Arc::new(AtomicU64::new(0));
    let idr_clock_epoch = Instant::now();
    // Phase 3 T2 (06-phase3-design-keyframe-arbitration.md §4 stage A): shadow-mode keyframe
    // arbiter. Every real keyframe-request call site also calls `observe_request` here so we get
    // a real-traffic baseline of how many "repeated IDR" events its rules would have suppressed,
    // without changing any real `force_keyframe` behavior (the existing `last_idr_sent_*`-based
    // cooldown above is still what actually drives behavior). Kept in its own lock, never nested
    // with `shared_cfg`'s, per the design doc's "two short critical sections, never nested" rule.
    let keyframe_arbiter = Arc::new(Mutex::new(KeyframeArbiter::new()));
    // Phase 3 A1 (path_policy.rs module doc) / A3 stage 1-3: the unified path arbiter. `ctrl_task`
    // is the sole writer (calls `decide()` once per feedback tick, already gathering the same
    // QUIC/fast-path stats the real per-call-site decisions use); the `udp_fp_negotiator` task
    // and the encode loop are readers of its `current()` carrier. Lazily created on the first
    // feedback that has at least one candidate, since `PathArbiter::new` needs an initial
    // carrier. Kept in its own lock, never nested with `shared_cfg`'s or `keyframe_arbiter`'s.
    let path_arbiter: Arc<Mutex<Option<aether_net::path_policy::PathArbiter>>> =
        Arc::new(Mutex::new(None));
    let capture_wake = Arc::new(CaptureWakeSignal::new());
    // Phase 1.1 (04-F1): `RequestVideoPipelineRestart` false-positive guard. These are the
    // Host-side ground truth the Viewer cannot see on its own: `capture_last_ok_us` /
    // `capture_consecutive_errors` are written every `poll_next()` call on the capture thread,
    // `encoder_heartbeat_us` is written at the top of every encoder loop iteration, and all three
    // are read only by `ctrl_task` when the Viewer reports zero decoded frames. `Relaxed` is
    // sufficient throughout: independent liveness timestamps/counters, never used to order or gate
    // access to other memory.
    let capture_last_ok_us = Arc::new(AtomicU64::new(0));
    let capture_last_ok_us_ctrl = capture_last_ok_us.clone();
    let capture_last_ok_us_cap = capture_last_ok_us;
    let capture_consecutive_errors_shared = Arc::new(AtomicU32::new(0));
    let capture_consecutive_errors_ctrl = capture_consecutive_errors_shared.clone();
    let capture_consecutive_errors_cap = capture_consecutive_errors_shared;
    let encoder_heartbeat_us = Arc::new(AtomicU64::new(0));
    let encoder_heartbeat_us_ctrl = encoder_heartbeat_us.clone();
    let encoder_heartbeat_us_enc = encoder_heartbeat_us;
    // Relocated from just above `cap_handle` below (still assigned there via the `fatal_cap`
    // clone) so `ctrl_task` can also hold a clone and escalate a stuck encoder straight to a
    // full disconnect (see `RequestVideoPipelineRestart` below) instead of only being able to
    // report fatal errors from the capture thread.
    let fatal_disconnect_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let fatal_disconnect_reason_ctrl = fatal_disconnect_reason.clone();
    let udp_fastpath: Arc<Mutex<Option<Arc<aether_net::udp_fastpath::UdpFastPath>>>> =
        Arc::new(Mutex::new(None));
    let xdp_severe_loss_trip = Arc::new(AtomicBool::new(false));
    let live_loss_permille = Arc::new(AtomicU32::new(0));
    // Per-session cap advertised by the UDP relay (0 = unknown).
    let relay_rate_mbps = Arc::new(AtomicU32::new(0));
    // Phase 3 T1 (05-phase3-design doc §2.10 stage 1-0): session-level path-decision counters.
    // Simplified from the design doc's full per-carrier dwell-time breakdown to "switches since
    // session start" + "time of the last switch" (from which dwell-since-last-switch is derived
    // at log time) -- cheap to thread across the negotiator task and the encoder thread's
    // existing 1Hz telemetry log without a new cross-task aggregation point.
    let path_switch_count = Arc::new(AtomicU32::new(0));
    let path_switch_triggered_idr_count = Arc::new(AtomicU32::new(0));
    let last_path_switch_us = Arc::new(AtomicU64::new(0));
    let allocated_udp_session: Arc<Mutex<Option<(String, u64)>>> = Arc::new(Mutex::new(None));
    let (input_frame_tx, input_frame_rx) =
        std::sync::mpsc::sync_channel::<(SequencedInputFrame, bool)>(512);
    let (fb_dgram_tx, mut fb_dgram_rx) =
        tokio::sync::mpsc::channel::<ReceiverFeedbackDatagram>(64);
    let tx_delivery = Arc::new(Mutex::new(DeliveryRate::new(Duration::from_millis(600))));
    let input_enabled = (granted_caps & CAP_INPUT_CONTROL) != 0;
    let view_only_enforced = Arc::new(AtomicBool::new(false));
    let privacy_shield = Arc::new(Mutex::new(crate::privacy_shield::PrivacyShieldGuard::new()));
    let viewer_hw_yuv444 = (granted_caps & CAP_VIEWER_HW_YUV444_DEC) != 0;
    // Phase 3 H-A (07-phase3-design doc §2.3): used to be a synchronous
    // `ScreenEncoder::probe_primary_hw_yuv444()` call right here, blocking this session's startup
    // (and thus the handshake's tail: `ReportYuv444Support` gates the Viewer's codec negotiation)
    // for however long the primary-adapter probe takes. The pipeline now starts assuming
    // "unsupported" and the real answer follows asynchronously; `ReportYuv444Support` was already
    // a fire-and-forget async message below, so this only changes *when* it is sent, not whether.
    let hw_yuv444_state = Arc::new(Mutex::new(Yuv444Status {
        supported: false,
        reason: if viewer_hw_yuv444 {
            "硬件 4:4:4 支持检测中".to_string()
        } else {
            "主控端显卡不支持硬件 HEVC 4:4:4 硬解".to_string()
        },
        device_checked: false,
    }));
    // Held by `ctrl_task` so a 4:4:4 request that beats the probe waits for its answer. The
    // Viewer's first `ConfigureStream` arrives right after auth, and rejecting it on the
    // "unsupported" placeholder above switched the user's saved 4:4:4 preference off.
    let mut yuv444_probe: Option<tokio::task::JoinHandle<()>> = None;
    if (granted_caps & CAP_YUV444_NEGOTIATION) != 0 {
        let tx_444 = ctrl_tx.clone();
        if viewer_hw_yuv444 {
            let state_444 = hw_yuv444_state.clone();
            yuv444_probe = Some(tokio::spawn(async move {
                let probed = tokio::task::spawn_blocking(ScreenEncoder::probe_primary_hw_yuv444)
                    .await
                    .unwrap_or_else(|_| Err("4:4:4 探测任务异常退出".to_string()));
                tracing::info!(
                    target: "aether_host::handshake_timing",
                    accept_to_probe444_settled_ms = accept_at.elapsed().as_millis() as u64,
                    supported = probed.is_ok(),
                    "handshake timing: primary-adapter 4:4:4 probe settled"
                );
                let (supported, reason) = match probed {
                    Ok(()) => (true, String::new()),
                    Err(reason) => (false, reason),
                };
                let report = {
                    let mut g = state_444.lock();
                    // A real per-device check from the encoder thread always wins if it already
                    // landed first; never clobber it with this best-effort primary-adapter guess.
                    if g.device_checked {
                        None
                    } else {
                        let changed = g.supported != supported || g.reason != reason;
                        g.supported = supported;
                        g.reason = reason.clone();
                        changed.then_some(ControlMessage::ReportYuv444Support { supported, reason })
                    }
                };
                if let Some(rep) = report {
                    let _ = aether_net::write_control_msg_locked_bounded(
                        &tx_444,
                        &rep,
                        Duration::from_millis(1200),
                        Duration::from_millis(2500),
                    )
                    .await;
                }
            }));
        } else {
            // Known instantly (the Viewer never declared decode support): no probe needed, report
            // it right away like before.
            let rep = ControlMessage::ReportYuv444Support {
                supported: false,
                reason: "主控端显卡不支持硬件 HEVC 4:4:4 硬解".to_string(),
            };
            tokio::spawn(async move {
                let _ = aether_net::write_control_msg_locked_bounded(
                    &tx_444,
                    &rep,
                    Duration::from_millis(1200),
                    Duration::from_millis(2500),
                )
                .await;
            });
        }
    }

    // Self-healing raw UDP relay fast-path supervisor (`aether-relay:3478/udp`, eBPF/XDP):
    // - Sends 400 ms bidirectional keepalive punches (`64 * 0.4s = 25.6s < 35s` in-kernel XDP TTL
    //   window) + 20s HTTP control-plane renewals so long idle periods never expire `L4-XDP`.
    // - Ignores degraded high-RTT (`>= 95 ms`) direct paths cached by `iroh`'s 60s `RemoteStateActor`
    //   so `BiasedRttPathSelector` can never hijack a 22–50 ms XDP session onto a 500 ms+ path.
    // - Automatically re-binds a fresh UDP port and re-offers `UdpFastPathOffer` if NAT mapping or
    //   relay session state ever expires, and sends `DELETE /udp/session` cleanly on teardown.
    let udp_fp_negotiator = {
        let conn_fp = conn.clone();
        let configured_relay_url_fp = configured_relay_url.clone();
        let ctrl_tx_fp = ctrl_tx.clone();
        let fp_slot = udp_fastpath.clone();
        let xdp_loss_trip_fp = xdp_severe_loss_trip.clone();
        let live_loss_fp = live_loss_permille.clone();
        let relay_rate_fp = relay_rate_mbps.clone();
        let path_arbiter_fp = path_arbiter.clone();
        let alloc_slot = allocated_udp_session.clone();
        let fp_input_tx = input_frame_tx.clone();
        let fp_fb_tx = fb_dgram_tx.clone();
        let fp_nack_cache = retransmit_cache.clone();
        let local_ips_fp = local_iface_ips.clone();
        let stop_fp = Arc::new(AtomicBool::new(false));
        let stop_fp_task = stop_fp.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let ctrl_token = crate::load_saved_relay_control_token();
            let env_trusted_relays: Vec<String> = std::env::var("AETHER_RELAY_URLS")
                .ok()
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let token_for_relay = |relay_url: &str| -> Option<&str> {
                let tok = ctrl_token.as_deref().filter(|t| !t.is_empty())?;
                let matches_cfg = configured_relay_url_fp
                    .as_deref()
                    .is_some_and(|cfg| aether_net::udp_fastpath::same_relay_origin(relay_url, cfg));
                let matches_env = env_trusted_relays
                    .iter()
                    .any(|cfg| aether_net::udp_fastpath::same_relay_origin(relay_url, cfg));
                if matches_cfg || matches_env {
                    Some(tok)
                } else {
                    None
                }
            };
            let mut unconfirmed_attempt: u32 = 0;
            let mut was_quic_direct_clean = false;

            while !stop_fp_task.load(Ordering::Relaxed) && conn_fp.close_reason().is_none() {
                let fp_path_stats = aether_net::active_path_stats(&conn_fp);
                let quic_backup_relay_rtt = aether_net::best_relay_path_rtt(&conn_fp);
                let quic_direct_clean = aether_net::should_prefer_quic_direct(
                    fp_path_stats.as_ref(),
                    quic_backup_relay_rtt,
                    live_loss_fp.load(Ordering::Relaxed),
                );
                // Phase-0 observability: this decision previously had no log trail at all, which
                // hid a real-world "slow start" where sessions ran 15-46 s on the plain QUIC path
                // before `UdpFastPathOffer` was ever sent, purely because this flag stayed true
                // right at `should_prefer_quic_direct`'s LAN/VPN RTT boundary. See investigation
                // 02-network-fec-abr.md section 1/6 for the full threshold inventory.
                if quic_direct_clean != was_quic_direct_clean {
                    was_quic_direct_clean = quic_direct_clean;
                    tracing::info!(
                        quic_direct_clean,
                        rtt_ms = fp_path_stats
                            .as_ref()
                            .map(|s| s.rtt.as_secs_f64() * 1000.0)
                            .unwrap_or(-1.0),
                        mode = fp_path_stats.as_ref().map_or("none", |s| s.mode_label),
                        relay_rtt_ms = quic_backup_relay_rtt
                            .map(|d| d.as_secs_f64() * 1000.0)
                            .unwrap_or(-1.0),
                        loss_permille = live_loss_fp.load(Ordering::Relaxed),
                        "UDP fast-path negotiator: QUIC-direct-clean state changed"
                    );
                }
                // Phase 3 A3 stage 1-3 (05-phase3-design doc §2.8 "懒拆除" / §3.3 新障碍),
                // `AETHER_PATH_ARBITER=1`, default off: this is 方案B's core existence-level
                // change. The raw RTT-based `quic_direct_clean` above is still computed and
                // logged unchanged (it stays a useful diagnostic either way); only the actual
                // teardown-and-skip decision below is gated off, so the fast path always gets
                // established/kept instead of being torn down the moment QUIC looks clean. Once
                // it exists, the shared `path_arbiter` (fed every feedback tick by `ctrl_task`)
                // is what actually picks which carrier serves each frame -- see the encode loop's
                // `fast_direct_path`. Leaving this short-circuit active while also consulting the
                // arbiter elsewhere would fight the arbiter for control: 05 doc §1.3 "机制1"
                // traces exactly this -- judging "is QUIC clean" from the currently-active
                // carrier's own loss reading forms a feedback loop that tears the fast path back
                // down the instant it successfully takes over.
                if quic_direct_clean
                    && !(aether_net::path_policy::path_arbiter_enabled() && media_path_v2_granted)
                {
                    if let Some(old_fp) = fp_slot.lock().take() {
                        old_fp.mark_closed();
                    }
                    let prev_alloc = alloc_slot.lock().take();
                    if let Some((base, sid)) = prev_alloc {
                        let _ = aether_net::udp_fastpath::delete_udp_relay_session(
                            &base,
                            sid,
                            token_for_relay(&base),
                        )
                        .await;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }

                let discovered_relay = aether_net::any_relay_url(&conn_fp)
                    .or_else(|| configured_relay_url_fp.clone());
                let mut candidates = env_trusted_relays.clone();
                if let Some(ref url) = discovered_relay {
                    if !candidates.iter().any(|u| u == url) {
                        candidates.insert(0, url.clone());
                    }
                }

                let alloc_opt = if let Some(primary_relay) = candidates.first().cloned() {
                    // Phase 3 H-C: served from a process-wide cache kept warm by a background
                    // task (see `select_fastest_relay_node_cached`'s doc comment) instead of a
                    // synchronous `/ping` round-trip to every candidate on every session start.
                    let chosen_relay =
                        aether_net::udp_fastpath::select_fastest_relay_node_cached(&candidates)
                            .await
                            .unwrap_or(primary_relay);
                    match aether_net::udp_fastpath::allocate_udp_relay_session(
                        &chosen_relay,
                        token_for_relay(&chosen_relay),
                    )
                    .await
                    {
                        Ok(a) => {
                            relay_rate_fp.store(a.rate_mbps.unwrap_or(0), Ordering::Relaxed);
                            Some(a)
                        }
                        Err(err) => {
                            tracing::debug!(
                                "UDP fast-path relay unavailable on {chosen_relay}: {err:#}"
                            );
                            None
                        }
                    }
                } else {
                    None
                };

                if alloc_opt.is_none() && !p2p_punch_enabled {
                    unconfirmed_attempt = unconfirmed_attempt.saturating_add(1);
                    let backoff_s = match unconfirmed_attempt {
                        1 => 5,
                        2 => 15,
                        _ => 45,
                    };
                    tokio::time::sleep(Duration::from_secs(backoff_s)).await;
                    continue;
                }

                let e2ee_key = aether_net::udp_fastpath::generate_e2ee_key();
                let (relay_udp_opt, sid_a_to_b, sid_b_to_a, relay_secret, offer_addr_str, ttl_secs) =
                    if let Some(ref alloc) = alloc_opt {
                        *alloc_slot.lock() =
                            Some((alloc.relay_http_base.clone(), alloc.session_a_to_b));
                        (
                            Some(alloc.relay_udp_addr),
                            alloc.session_a_to_b,
                            alloc.session_b_to_a,
                            alloc.relay_secret,
                            alloc.relay_udp_addr.to_string(),
                            alloc.ttl_secs,
                        )
                    } else {
                        let (a, b, sec) =
                            aether_net::udp_fastpath::generate_direct_session_credentials();
                        (None, a, b, sec, String::new(), 0)
                    };

                let fp = match aether_net::udp_fastpath::UdpFastPath::bind_optional_relay(
                    relay_udp_opt,
                    sid_a_to_b,
                    sid_b_to_a,
                    relay_secret,
                    e2ee_key,
                )
                .await
                {
                    Ok(fp) => fp,
                    Err(err) => {
                        tracing::debug!("UDP fast-path bind failed: {err:#}");
                        let prev_alloc = alloc_slot.lock().take();
                        if let Some((base, sid)) = prev_alloc {
                            let _ = aether_net::udp_fastpath::delete_udp_relay_session(
                                &base,
                                sid,
                                token_for_relay(&base),
                            )
                            .await;
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                };

                // Phase 3 H-D: start round-1 candidate gathering (STUN classify + gateway
                // mapping, ~400ms) as soon as `fp` is bound, concurrently with writing the Offer
                // below, instead of only starting it after that write finishes. Only the write
                // of its *result* is deferred until the Offer write is confirmed to have
                // succeeded (see the two sites below) -- wire order ("Offer, then candidates for
                // it") and the existing "nothing P2P-related reaches the Viewer before
                // AuthResult" invariant are both unchanged, since this whole negotiator only
                // ever runs inside an already-authenticated session.
                let round1_gather_handle = p2p_punch_enabled.then(|| {
                    let fp_gather = fp.clone();
                    let ips_gather = local_ips_fp.clone();
                    tokio::spawn(
                        async move { fp_gather.gather_p2p_candidates(&ips_gather, 1, false).await },
                    )
                });

                let offer = ControlMessage::UdpFastPathOffer {
                    relay_udp_addr: offer_addr_str,
                    session_id_send: sid_b_to_a,
                    session_id_recv: sid_a_to_b,
                    relay_secret,
                    e2ee_key,
                };
                let offer_res = aether_net::write_control_msg_locked_bounded(
                    &ctrl_tx_fp,
                    &offer,
                    Duration::from_millis(1200),
                    Duration::from_millis(2500),
                )
                .await;
                if offer_res.is_err() {
                    // The Offer never reached the Viewer, so a round-1 candidate list for it
                    // would be meaningless (and could confuse the Viewer with session IDs/keys
                    // it was never told about). Abort the in-flight gather instead of letting it
                    // run to completion and try to send one.
                    if let Some(handle) = round1_gather_handle {
                        handle.abort();
                    }
                    fp.mark_closed();
                    let prev_alloc = alloc_slot.lock().take();
                    if let Some((base, sid)) = prev_alloc {
                        let _ = aether_net::udp_fastpath::delete_udp_relay_session(
                            &base,
                            sid,
                            token_for_relay(&base),
                        )
                        .await;
                    }
                    if conn_fp.close_reason().is_some() || stop_fp_task.load(Ordering::Relaxed) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
                if let Some(addr) = relay_udp_opt {
                    tracing::info!(
                        "UDP fast-path offered to viewer via {} (ttl={}s, p2p_punch={})",
                        addr,
                        ttl_secs,
                        p2p_punch_enabled
                    );
                } else {
                    tracing::info!(
                        "Direct P2P UDP punch session offered to viewer (no :3478 relay)"
                    );
                }
                *fp_slot.lock() = Some(fp.clone());

                let fp_rx = fp.clone();
                let stop_rx = stop_fp_task.clone();
                let rx_input_tx = fp_input_tx.clone();
                let rx_fb_tx = fp_fb_tx.clone();
                let rx_nack_cache = fp_nack_cache.clone();
                let rx_conn = conn_fp.clone();
                let rx_path_arbiter = path_arbiter_fp.clone();
                let rx_task = tokio::spawn(async move {
                    while !stop_rx.load(Ordering::Relaxed) {
                        let Ok(raw) = fp_rx.recv_datagram().await else {
                            break;
                        };
                        match aether_net::parse_incoming_datagram(raw) {
                            Ok(IncomingDatagram::UrgentInput(frame)) if input_enabled => {
                                if matches!(
                                    rx_input_tx.try_send((frame, true)),
                                    Err(std::sync::mpsc::TrySendError::Disconnected(_))
                                ) {
                                    break;
                                }
                            }
                            Ok(IncomingDatagram::VideoNack(nack)) => {
                                let shards = rx_nack_cache.lock().take_retransmits(&nack);
                                // Phase 3 A3 stage 1-3 continuation, `AETHER_PATH_ARBITER=1`
                                // (default off): this entry point (NACKs arriving *via* the fast
                                // path itself) previously never consulted A3 at all, unlike the
                                // other NACK entry point (QUIC-side) -- 05 doc §1.2 A3d flags
                                // this as a pre-existing inconsistency. Own independent read of
                                // the shared `path_arbiter`, computed once for the whole batch,
                                // not per shard; decoupled from the video pacer the same way
                                // cursor/audio are. Unchanged with the flag off: always prefer
                                // fast path when it can send.
                                let prefer_fastpath_nack =
                                    !(aether_net::path_policy::path_arbiter_enabled()
                                        && media_path_v2_granted)
                                        || rx_path_arbiter.lock().as_ref().is_none_or(|a| {
                                            a.current().transport
                                                == aether_net::path_policy::Transport::FastPath
                                        });
                                for shard in shards {
                                    let sent_fp = prefer_fastpath_nack
                                        && fp_rx.can_send_now()
                                        && fp_rx.try_send_datagram(&shard);
                                    if !sent_fp {
                                        let _ = rx_conn.send_datagram(shard);
                                    }
                                }
                            }
                            Ok(IncomingDatagram::ReceiverFeedback(fb)) => {
                                let _ = rx_fb_tx.try_send(fb);
                            }
                            _ => {}
                        }
                    }
                });

                // Round 1 candidates: the gather itself was already started above, concurrently
                // with the Offer write; only the write of its result happens here, now that the
                // Offer write is confirmed to have succeeded.
                let mut punch_round: u16 = 1;
                if let Some(handle) = round1_gather_handle {
                    let tx_gather = ctrl_tx_fp.clone();
                    tokio::spawn(async move {
                        if let Ok(msg) = handle.await {
                            let _ = aether_net::write_control_msg_locked_bounded(
                                &tx_gather,
                                &msg,
                                Duration::from_millis(1200),
                                Duration::from_millis(2500),
                            )
                            .await;
                        }
                    });
                }

                let bound_at = Instant::now();
                let mut last_renew_at = Instant::now();
                let mut last_repunch_at = Instant::now();
                let unconfirmed_timeout = match unconfirmed_attempt {
                    0 => Duration::from_secs(6),
                    1 => Duration::from_secs(15),
                    2 => Duration::from_secs(30),
                    _ => Duration::from_secs(60),
                };
                let mut punch_tick =
                    tokio::time::interval(aether_net::udp_fastpath::UDP_FASTPATH_PUNCH_INTERVAL);
                punch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                punch_tick.tick().await;

                let mut need_rebind = false;
                let mut severe_loss_cooldown = false;
                let mut not_ready_since: Option<Instant> = None;
                while !stop_fp_task.load(Ordering::Relaxed) && conn_fp.close_reason().is_none() {
                    punch_tick.tick().await;
                    let cur_path_stats = aether_net::active_path_stats(&conn_fp);
                    let quic_relay_rtt = aether_net::best_relay_path_rtt(&conn_fp);
                    if fp.relay_addr().is_none() {
                        let ext_us = quic_relay_rtt
                            .map(|d| d.as_micros().min(u128::from(u32::MAX)) as u32)
                            .unwrap_or(0);
                        fp.set_external_relay_rtt_us(ext_us);
                    }
                    let xdp_relay_rtt = {
                        let us = fp.relay_rtt_us();
                        (us > 0).then(|| Duration::from_micros(u64::from(us)))
                    };
                    let effective_relay_rtt = xdp_relay_rtt.or(quic_relay_rtt);
                    let quic_direct_clean = aether_net::should_prefer_quic_direct(
                        cur_path_stats.as_ref(),
                        effective_relay_rtt,
                        live_loss_fp.load(Ordering::Relaxed),
                    );
                    // Phase 3 A3 stage 1-3: same override as the outer loop's short-circuit --
                    // see its doc comment for the full rationale. Only disables THIS "stop
                    // maintaining the fast path because QUIC looks clean" break; the XDP circuit
                    // breaker right below and every other health-based `break`/`need_rebind`
                    // further down in this loop are untouched and still apply regardless.
                    if quic_direct_clean
                        && !fp.is_direct_active()
                        && !(aether_net::path_policy::path_arbiter_enabled()
                            && media_path_v2_granted)
                    {
                        tracing::info!(
                            "low-RTT clean QUIC direct path promoted; parking Tier-4 XDP UDP fast-path"
                        );
                        break;
                    }
                    if xdp_loss_trip_fp.swap(false, Ordering::AcqRel) && !fp.is_direct_active() {
                        tracing::warn!(
                            "L4-XDP circuit breaker tripped (>=55% sustained loss); parking on QUIC for 25s before re-probing fresh UDP port"
                        );
                        fp.park_relay_for(Duration::from_secs(25));
                        need_rebind = true;
                        severe_loss_cooldown = true;
                        break;
                    }
                    let _ = fp.send_punch();

                    if p2p_punch_enabled {
                        // Limit scheduled background retries while L4-XDP is already live to ONE
                        // lightweight exact-candidate retry at +15s (`punch_round < 2`, no Wave 2/3
                        // port sweeps) so repeated NAT port scans at 00:08/00:33 never trigger ISP
                        // UDP flood throttling on the live video socket!
                        let scheduled_retry = !fp.is_direct_active()
                            && punch_round < 2
                            && last_repunch_at.elapsed() >= Duration::from_secs(15);
                        if fp.take_repunch_needed() || scheduled_retry {
                            punch_round = punch_round.saturating_add(1);
                            last_repunch_at = Instant::now();
                            let fp_gather = fp.clone();
                            let ips_gather = local_ips_fp.clone();
                            let tx_gather = ctrl_tx_fp.clone();
                            let r = punch_round;
                            tokio::spawn(async move {
                                let msg = fp_gather
                                    .gather_p2p_candidates(&ips_gather, r, false)
                                    .await;
                                let _ = aether_net::write_control_msg_locked_bounded(
                                    &tx_gather,
                                    &msg,
                                    Duration::from_millis(1200),
                                    Duration::from_millis(2500),
                                )
                                .await;
                            });
                        }
                    }

                    // Phase 3 L2 (05-phase3-design doc §1.5 "new obstacle 2" / §3.3): the
                    // "peer went silent after connecting" and "never confirmed within the
                    // timeout" checks are generic liveness checks (`has_ever_connected` /
                    // `is_ready` cover direct-or-relay, see their own doc comments) and must run
                    // whether or not a relay session was allocated. Previously both lived inside
                    // `if let Some(ref alloc) = alloc_opt`, so a pure-direct session (no :3478
                    // relay reachable, P2P punch only) that never got `has_ever_connected()` true
                    // had no way back into the `unconfirmed_attempt` rebuild/backoff ladder: it
                    // just sat there for the rest of the session with P2P permanently off. Only
                    // the HTTP relay-session renewal below is genuinely relay-specific and stays
                    // gated on `alloc_opt`.
                    //
                    // A confirmed relay-less route that drops out briefly is *not* rebuilt right
                    // away: `send_punch` removes the silent route and requests a re-punch on the
                    // same socket, which keeps the NAT mapping. Only a lasting loss rebuilds.
                    if fp.has_ever_connected() {
                        unconfirmed_attempt = 0;
                        if fp.is_ready() {
                            not_ready_since = None;
                        } else if alloc_opt.is_some()
                            || not_ready_since.get_or_insert_with(Instant::now).elapsed()
                                >= DIRECT_ONLY_REBIND_AFTER
                        {
                            tracing::warn!(
                                "UDP fast-path peer silent for {}ms; self-healing onto fresh UDP session",
                                not_ready_since.map_or_else(
                                    || fp.peer_silence_ms(),
                                    |t| t.elapsed().as_millis() as u64,
                                )
                            );
                            need_rebind = true;
                            break;
                        }
                    } else if bound_at.elapsed() >= unconfirmed_timeout {
                        unconfirmed_attempt = unconfirmed_attempt.saturating_add(1);
                        tracing::debug!(
                            "UDP fast-path unconfirmed after {:?} (attempt #{}); refreshing session",
                            unconfirmed_timeout,
                            unconfirmed_attempt
                        );
                        need_rebind = true;
                        break;
                    }

                    if let Some(ref alloc) = alloc_opt {
                        if last_renew_at.elapsed()
                            >= aether_net::udp_fastpath::UDP_FASTPATH_RENEW_INTERVAL
                        {
                            last_renew_at = Instant::now();
                            let renewed = aether_net::udp_fastpath::renew_udp_relay_session(
                                &alloc.relay_http_base,
                                alloc.session_a_to_b,
                                token_for_relay(&alloc.relay_http_base),
                            )
                            .await;
                            if !renewed {
                                tracing::warn!(
                                    "UDP fast-path HTTP renewal rejected by relay; re-allocating fresh session"
                                );
                                need_rebind = true;
                                break;
                            }
                        }
                    }
                }

                rx_task.abort();
                fp.mark_closed();
                *fp_slot.lock() = None;
                let prev_alloc = alloc_slot.lock().take();
                if let Some((base, sid)) = prev_alloc {
                    let _ = aether_net::udp_fastpath::delete_udp_relay_session(
                        &base,
                        sid,
                        token_for_relay(&base),
                    )
                    .await;
                }
                if severe_loss_cooldown {
                    // Cool down 25s on healthy QUIC so any ISP/CGNAT/router UDP flood policer
                    // decays cleanly before probing a brand-new ephemeral UDP port + XDP session.
                    let cooldown_until = Instant::now() + Duration::from_secs(25);
                    while Instant::now() < cooldown_until
                        && !stop_fp_task.load(Ordering::Relaxed)
                        && conn_fp.close_reason().is_none()
                    {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                } else if need_rebind {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        });
        (stop_fp, handle)
    };

    // 0. Two-way lazy rich clipboard sync:
    //    - Text syncs immediately over BiStream #0.
    //    - Images & files NEVER push payload bytes on local copy (`Ctrl+C`): only lightweight
    //      metadata (`ClipboardOfferAnnounce`) is sent when `CAP_CLIPBOARD_LAZY` is granted, and
    //      actual bytes are served lazily on demand via `ClipboardPullImage`, `ClipboardPullFiles`,
    //      or `ClipboardPullFileRange` (Windows OLE `IStream` up to 8 GiB / 4096 items).
    let clip_sync_allowed = (granted_caps & CAP_CLIPBOARD_SYNC) != 0;
    let clip_media_allowed = clip_sync_allowed && (granted_caps & CAP_CLIPBOARD_MEDIA) != 0;
    let clip_files_allowed = clip_media_allowed && (granted_caps & CAP_FILE_TRANSFER) != 0;
    let clip_lazy_allowed = clip_sync_allowed && (granted_caps & CAP_CLIPBOARD_LAZY) != 0;
    let clip_sync_enabled = Arc::new(AtomicBool::new(true));
    let clip_sync_fwd = clip_sync_enabled.clone();
    let clip_sync_ctrl = clip_sync_enabled.clone();
    let clip_sync_input = clip_sync_enabled.clone();
    let clip_sync_bi = clip_sync_enabled.clone();
    let host_offer_store = Arc::new(LocalClipboardOfferStore::new());
    let host_offer_store_fwd = host_offer_store.clone();
    let host_offer_store_bi = host_offer_store.clone();
    let host_clip_cache = clipboard_staging_root();
    let host_clip_cache_ctrl = host_clip_cache.clone();
    let (clip_out_tx, mut clip_out_rx) = tokio::sync::mpsc::unbounded_channel::<ClipboardItem>();
    let clipboard = if clip_sync_allowed {
        match ClipboardBridge::spawn_rich_with_controls(
            host_clip_cache.clone(),
            clip_files_allowed,
            false,
            None,
            None,
            Some(clip_sync_enabled.clone()),
            move |item| clip_out_tx.send(item).is_ok(),
        ) {
            Ok(bridge) => {
                tracing::info!(
                    "Host clipboard bridge ready (system={}, files={clip_files_allowed}, media={clip_media_allowed}, lazy={clip_lazy_allowed})",
                    aether_input::is_running_as_system()
                );
                Some(bridge)
            }
            Err(err) => {
                tracing::warn!("clipboard sync disabled: {err:#}");
                None
            }
        }
    } else {
        None
    };
    let clipboard_for_bi = clipboard.clone();
    let clipboard_for_input = clipboard.clone();
    let ctrl_tx_clip = ctrl_tx.clone();
    let conn_clip = conn.clone();
    let clip_fwd_task = tokio::spawn(async move {
        let active_gen = Arc::new(AtomicU64::new(0));
        let mut active_transfer: Option<tokio::task::JoinHandle<()>> = None;
        while let Some(item) = clip_out_rx.recv().await {
            if !clip_sync_fwd.load(Ordering::Acquire) {
                continue;
            }
            match item {
                ClipboardItem::Text(text) => {
                    tracing::info!("host->viewer syncing clipboard text ({} bytes)", text.len());
                    let _ = active_gen.fetch_add(1, Ordering::Relaxed);
                    // Let any superseded transfer observe `active_gen != my_gen` and send `tx.reset(2)`
                    // cleanly rather than calling `prev.abort()` (which drops `SendStream` and sends a truncated `FIN`).
                    let _ = active_transfer.take();
                    let msg = ControlMessage::ClipboardText { text };
                    if aether_net::write_control_msg_locked_bounded(
                        &ctrl_tx_clip,
                        &msg,
                        Duration::from_millis(1200),
                        Duration::from_millis(2500),
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                ClipboardItem::OversizedNotice(text) => {
                    let msg = ControlMessage::HostNotice { text };
                    let _ = aether_net::write_control_msg_locked_bounded(
                        &ctrl_tx_clip,
                        &msg,
                        Duration::from_millis(1200),
                        Duration::from_millis(2500),
                    )
                    .await;
                }
                ClipboardItem::ImagePng {
                    width,
                    height,
                    png_bytes,
                } => {
                    if !clip_media_allowed {
                        continue;
                    }
                    if clip_lazy_allowed {
                        let png_len = png_bytes.len();
                        let (offer_id, meta) =
                            host_offer_store_fwd.register_image(width, height, png_bytes);
                        tracing::info!(
                            "host->viewer announcing lazy clipboard image ({width}x{height}, {png_len} bytes, offer={offer_id}; 0 bytes transferred)"
                        );
                        let msg = ControlMessage::ClipboardOfferAnnounce { offer_id, meta };
                        if aether_net::write_control_msg_locked_bounded(
                            &ctrl_tx_clip,
                            &msg,
                            Duration::from_millis(1200),
                            Duration::from_millis(2500),
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    } else {
                        // Legacy `< v0.2.163` Viewer fallback without `CAP_CLIPBOARD_LAZY`.
                        tracing::info!(
                            "host->viewer syncing legacy clipboard image ({width}x{height}, {} bytes)",
                            png_bytes.len()
                        );
                        let my_gen = active_gen.fetch_add(1, Ordering::Relaxed) + 1;
                        let _ = active_transfer.take();
                        let conn_img = conn_clip.clone();
                        let gen_ref = active_gen.clone();
                        active_transfer = Some(tokio::spawn(async move {
                            if let Err(err) = aether_net::send_clipboard_image(
                                &conn_img, width, height, &png_bytes, &gen_ref, my_gen,
                            )
                            .await
                            {
                                tracing::warn!("host->viewer clipboard image send failed: {err:#}");
                            }
                        }));
                    }
                }
                ClipboardItem::Files(paths) => {
                    if !clip_files_allowed {
                        continue;
                    }
                    // NEVER eagerly read or upload copied file bytes on `Ctrl+C`!
                    // Only stat-index metadata and send a ~1 KB `ClipboardOfferAnnounce`.
                    if !clip_lazy_allowed {
                        tracing::debug!(
                            "skipping unsolicited file upload for legacy viewer without CAP_CLIPBOARD_LAZY ({} root(s))",
                            paths.len()
                        );
                        continue;
                    }
                    let store = host_offer_store_fwd.clone();
                    let reg_res = tokio::task::spawn_blocking(move || {
                        store.register_files_from_roots(&paths)
                    })
                    .await;
                    match reg_res {
                        Ok(Ok(Some((offer_id, meta)))) => {
                            tracing::info!(
                                "host->viewer announcing lazy clipboard files (offer={offer_id}; 0 bytes transferred)"
                            );
                            let msg = ControlMessage::ClipboardOfferAnnounce { offer_id, meta };
                            if aether_net::write_control_msg_locked_bounded(
                                &ctrl_tx_clip,
                                &msg,
                                Duration::from_millis(1200),
                                Duration::from_millis(2500),
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Ok(None)) => {}
                        Ok(Err(err)) => {
                            let msg = ControlMessage::HostNotice {
                                text: err.to_string(),
                            };
                            let _ = aether_net::write_control_msg_locked_bounded(
                                &ctrl_tx_clip,
                                &msg,
                                Duration::from_millis(1200),
                                Duration::from_millis(2500),
                            )
                            .await;
                        }
                        Err(err) => {
                            tracing::warn!("lazy clipboard file stat task failed: {err}");
                        }
                    }
                }
            }
        }
        if let Some(prev) = active_transfer {
            prev.abort();
        }
    });

    // 1. Control feedback, Ping/Pong RTT echo & stream reconfiguration loop
    // Set by the encoder thread when its local QUIC queue exceeds the latency budget.
    let sender_backlogged = Arc::new(AtomicBool::new(false));
    let backlog_ctrl = sender_backlogged.clone();
    let cfg_ctrl = shared_cfg.clone();
    let stop_ctrl = stop_flag.clone();
    let ctrl_tx_pong = ctrl_tx.clone();
    let sent_times_ctrl = frame_sent_times.clone();
    let conn_ctrl = conn.clone();
    let udp_fp_ctrl = udp_fastpath.clone();
    let xdp_loss_trip_ctrl = xdp_severe_loss_trip.clone();
    let live_loss_ctrl = live_loss_permille.clone();
    let relay_rate_ctrl = relay_rate_mbps.clone();
    let last_idr_seq_ctrl = last_idr_sent_seq.clone();
    let last_idr_us_ctrl = last_idr_sent_us.clone();
    let keyframe_arbiter_ctrl = keyframe_arbiter.clone();
    let path_arbiter_ctrl = path_arbiter.clone();
    // Set by the encoder when the send path is genuinely congested/saturated so `ctrl_task`
    // skips feeding app-limited idle VBR rates into `AbrController`.
    let link_saturated_hint = Arc::new(AtomicBool::new(false));
    let saturated_ctrl = link_saturated_hint.clone();
    let tx_delivery_ctrl = tx_delivery.clone();
    let wake_ctrl = capture_wake.clone();
    let yuv444_ctrl = hw_yuv444_state.clone();
    let local_ips_ctrl = local_iface_ips.clone();
    let audio_stream_muted = Arc::new(AtomicBool::new(false));
    let audio_muted_ctrl = audio_stream_muted.clone();
    let video_stream_paused = Arc::new(AtomicBool::new(false));
    let video_paused_ctrl = video_stream_paused.clone();
    let video_paused_cap = video_stream_paused.clone();
    let video_paused_enc = video_stream_paused;
    let mut ctrl_rx = session.ctrl_rx;
    let unexpected_transport_drop = Arc::new(AtomicBool::new(false));
    let unexpected_drop_ctrl = unexpected_transport_drop.clone();
    // Dedicated sequential reader for BiStream #0: `HostSession::recv_control` (`read_exact`
    // length prefix + payload) is NOT cancellation-safe and MUST NEVER sit directly inside a
    // 60 FPS `tokio::select!` alongside `fb_dgram_rx.recv()`, or a feedback datagram arriving
    // mid-frame silently drops the 4-byte length prefix and corrupts the control stream framing!
    let (ctrl_msg_tx, mut ctrl_msg_rx) =
        tokio::sync::mpsc::channel::<anyhow::Result<ControlMessage>>(64);
    let stop_ctrl_reader = stop_flag.clone();
    let ctrl_reader_task = tokio::spawn(async move {
        while !stop_ctrl_reader.load(Ordering::Relaxed) {
            let res = HostSession::recv_control(&mut ctrl_rx).await;
            let is_err = res.is_err();
            if ctrl_msg_tx.send(res).await.is_err() || is_err {
                break;
            }
        }
    });
    let view_only_ctrl = view_only_enforced.clone();
    let privacy_ctrl = privacy_shield.clone();
    let ctrl_task = tokio::spawn(async move {
        let mut abr = AbrController::new(15_000, 30);
        let mut prev_tier = NetworkTier::Tier5PublicRelay;
        // 30 s floor of the send->ACK time and the acknowledged-bytes rate (see aether_media::windowed).
        let ack_epoch = Instant::now();
        let mut ack_rtt_floor = WindowedMin::new(Duration::from_secs(30), Duration::from_millis(500));
        let mut delivery = DeliveryRate::new(Duration::from_millis(600));
        let mut last_abr_sample_at: Option<Instant> = None;
        let mut highest_processed_fb_seq: u32 = 0;
        let mut path_arbiter_shadow_last_log_at = Instant::now() - Duration::from_secs(2);
        // Phase 3 A3 ABR companion (05 doc §2.9 point 1): last arbiter epoch this task has
        // already reacted to, so `AbrController::on_carrier_switch`/`ack_rtt_floor.clear()`
        // fire at most once per real carrier hand-off, not once per feedback tick.
        let mut last_arbiter_epoch_for_abr: Option<u64> = None;
        let mut fb_dgram_open = true;
        let mut xdp_severe_loss_since: Option<Instant> = None;
        let mut xdp_severe_loss_samples: u32 = 0;
        let mut last_auto_ir_at = Instant::now() - Duration::from_secs(5);
        let mut last_p2p_punch_at: Option<Instant> = None;
        let privacy_op_sem = Arc::new(tokio::sync::Semaphore::new(1));
        let privacy_pending = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // Phase 1.1 (04-F1): exponential backoff (6 -> 12 -> 24 -> 60s) between two capture
        // re-acquisition actions taken in response to repeated `RequestVideoPipelineRestart`, so
        // a persistently unhealthy capture path still degrades to at most one DXGI rebuild per
        // window instead of thrashing. Owned solely by this task; `0` means "never armed yet".
        let mut pipeline_restart_next_allowed_us: u64 = 0;
        let mut pipeline_restart_backoff_us: u64 = 6_000_000;
        while !stop_ctrl.load(Ordering::Relaxed) {
            // Phase 3 L3 (06-phase3-design doc §3.4 point 1): `fresh_pli_seq` is the max
            // `highest_frame_seq` among only the sub-messages that actually carried
            // `request_keyframe`, kept separate from the batch's merged max ACK sequence. Mixing
            // them (as the old code did by only ever reading the merged `highest_frame_seq`)
            // let a stale PLI riding alongside a newer plain ACK look like "a PLI at the newer
            // sequence", defeating the anti-IDR-storm cooldown below and the keyframe arbiter's
            // proven-loss classification.
            let (msg, fresh_pli_seq): (ControlMessage, Option<u32>) = tokio::select! {
                maybe_res = ctrl_msg_rx.recv() => {
                    match maybe_res {
                        Some(Ok(m)) => {
                            let pli = match &m {
                                ControlMessage::ReceiverFeedback { request_keyframe: true, highest_frame_seq, .. } => {
                                    Some(*highest_frame_seq)
                                }
                                _ => None,
                            };
                            (m, pli)
                        }
                        Some(Err(err)) => {
                            if !stop_ctrl.load(Ordering::Relaxed) {
                                tracing::warn!(
                                    "host control stream interrupted: {err:#} (quic_close={:?})",
                                    conn_ctrl.close_reason()
                                );
                                unexpected_drop_ctrl.store(true, Ordering::Relaxed);
                            }
                            break;
                        }
                        None => {
                            if !stop_ctrl.load(Ordering::Relaxed) {
                                tracing::warn!(
                                    "host control reader ended unexpectedly (quic_close={:?})",
                                    conn_ctrl.close_reason()
                                );
                                unexpected_drop_ctrl.store(true, Ordering::Relaxed);
                            }
                            break;
                        }
                    }
                }
                maybe_fb = fb_dgram_rx.recv(), if fb_dgram_open => {
                    let Some(mut fb) = maybe_fb else {
                        fb_dgram_open = false;
                        continue;
                    };
                    let mut pli_seq = fb.request_keyframe.then_some(fb.highest_frame_seq);
                    while let Ok(more) = fb_dgram_rx.try_recv() {
                        if more.request_keyframe {
                            pli_seq = Some(
                                pli_seq.map_or(more.highest_frame_seq, |p| p.max(more.highest_frame_seq)),
                            );
                        }
                        if more.highest_frame_seq >= fb.highest_frame_seq {
                            fb.highest_frame_seq = more.highest_frame_seq;
                            fb.queuing_delay_us = more.queuing_delay_us;
                        }
                        fb.loss_rate_permille = fb.loss_rate_permille.max(more.loss_rate_permille);
                        fb.request_keyframe |= more.request_keyframe;
                    }
                    (
                        ControlMessage::ReceiverFeedback {
                            highest_frame_seq: fb.highest_frame_seq,
                            loss_rate_permille: fb.loss_rate_permille,
                            queuing_delay_us: fb.queuing_delay_us,
                            request_keyframe: fb.request_keyframe,
                        },
                        pli_seq,
                    )
                }
            };
            match msg {
                ControlMessage::ReceiverFeedback {
                    highest_frame_seq,
                    loss_rate_permille,
                    queuing_delay_us,
                    request_keyframe,
                } => {
                    // Phase 3 A2: age out an in-flight keyframe whose deadline has already
                    // passed before anything else below looks at `self.state`. Without this, a
                    // fully-lost keyframe on an otherwise-silent static desktop would leave every
                    // subsequent stale (Advisory-class) PLI suppressed forever -- `Advisory`'s own
                    // branch intentionally relies on an external `poll_deadline` caller to resolve
                    // this instead of re-checking the deadline itself (see the arbiter's own
                    // `stale_pli_suppressed_until_deadline_then_accepted_once` test). Runs on
                    // every feedback, including ones skipped by the early `continue` below, so a
                    // steady stream of stale feedback can't itself starve the deadline check.
                    keyframe_arbiter_ctrl.lock().poll_deadline(Instant::now());
                    if highest_frame_seq < highest_processed_fb_seq && !request_keyframe {
                        continue;
                    }
                    let seq_advanced = highest_frame_seq > highest_processed_fb_seq;
                    highest_processed_fb_seq = highest_processed_fb_seq.max(highest_frame_seq);
                    // Phase 3 T2: every feedback -- whether or not it carries a PLI -- advances
                    // delivery knowledge for the shadow keyframe arbiter (a plain ACK proves
                    // delivery just as well as a PLI proves loss). `fresh_pli_seq` is the clean,
                    // per-source sequence from the `select!` above, never the batch-merged one.
                    keyframe_arbiter_ctrl
                        .lock()
                        .on_feedback(highest_frame_seq, fresh_pli_seq);
                    let (measured_rtt_us, all_frames_acked, oldest_unacked_age_us) = {
                        let mut times = sent_times_ctrl.lock();
                        let mut rtt = 0u32;
                        let acked_at = Instant::now();
                        while let Some(&(seq, ts, bytes)) = times.front() {
                            if seq <= highest_frame_seq {
                                if seq == highest_frame_seq {
                                    rtt = ts.elapsed().as_micros() as u32;
                                }
                                delivery.on_acked(acked_at, bytes);
                                times.pop_front();
                            } else {
                                break;
                            }
                        }
                        let oldest_age = times
                            .front()
                            .map(|&(_, ts, _)| ts.elapsed().as_micros().min(u128::from(u32::MAX)) as u32)
                            .unwrap_or(0);
                        (rtt, times.is_empty(), oldest_age)
                    };
                    // Prefer unblocked QUIC path RTT on direct/L5 links, and real `3478/udp`
                    // send->ACK RTT when `L4-XDP` carries the video stream (never mask XDP queue
                    // inflation behind an idle `:3340/tcp` QUIC socket!).
                    let path_stats = aether_net::active_path_stats(&conn_ctrl);
                    live_loss_ctrl.store(u32::from(loss_rate_permille), Ordering::Relaxed);
                    let (fp_route, xdp_relay_rtt) = {
                        let g = udp_fp_ctrl.lock();
                        let r = g.as_ref().and_then(|fp| fp.active_route_snapshot());
                        let rtt = g.as_ref().and_then(|fp| {
                            let us = fp.relay_rtt_us();
                            (us > 0).then(|| Duration::from_micros(u64::from(us)))
                        });
                        (r, rtt)
                    };
                    let effective_relay_rtt =
                        xdp_relay_rtt.or_else(|| aether_net::best_relay_path_rtt(&conn_ctrl));
                    let fast_direct = aether_net::should_prefer_quic_direct(
                        path_stats.as_ref(),
                        effective_relay_rtt,
                        u32::from(loss_rate_permille),
                    );
                    // Phase 3 A1/A3 stage 1-3: build the candidate list from the same
                    // already-gathered `path_stats`/`fp_route` the real decision below uses, feed
                    // it to the shared `PathArbiter` (`ctrl_task` is its sole writer), and
                    // remember the result to log after the real decision (further down) so both
                    // can be compared side by side. This same decision is what the negotiator and
                    // encode loop read when `AETHER_PATH_ARBITER=1` (see `path_arbiter_enabled`).
                    // Reads `fp_route.as_ref()` here specifically so the existing `match fp_route`
                    // below (which consumes it by value) is untouched.
                    let shadow_decision = {
                        use aether_net::path_policy::{Carrier, PathKind, PathObservation, Transport};
                        let mut candidates: Vec<PathObservation> = Vec::with_capacity(2);
                        if let Some(stats) = path_stats.as_ref() {
                            let kind = if stats.is_direct {
                                PathKind::from_direct_mode_label(stats.mode_label)
                            } else {
                                PathKind::QuicRelay
                            };
                            candidates.push(PathObservation {
                                carrier: Carrier::new(Transport::Quic, kind),
                                available: true,
                                rtt: stats.rtt,
                            });
                        }
                        if let Some(route) = fp_route.as_ref() {
                            let (kind, rtt_us) = match *route {
                                UdpFastPathRoute::DirectP2p { rtt_us, mode_label, .. } => {
                                    (PathKind::from_direct_mode_label(mode_label), rtt_us)
                                }
                                UdpFastPathRoute::Relay { rtt_us, .. } => (PathKind::XdpRelay, rtt_us),
                            };
                            candidates.push(PathObservation {
                                carrier: Carrier::new(Transport::FastPath, kind),
                                available: true,
                                rtt: Duration::from_micros(u64::from(rtt_us)),
                            });
                        }
                        candidates.first().copied().map(|first| {
                            let now_shadow = Instant::now();
                            let mut guard = path_arbiter_ctrl.lock();
                            let arbiter = guard.get_or_insert_with(|| {
                                aether_net::path_policy::PathArbiter::new(
                                    now_shadow,
                                    first.carrier,
                                    first.rtt,
                                )
                            });
                            let decision =
                                arbiter.decide(now_shadow, &candidates, u32::from(loss_rate_permille));
                            // Phase 3 A3 ABR companion (05 doc §2.9 point 1): the RTT of
                            // whichever candidate the decision actually picked, so a caller can
                            // feed it to `AbrController::on_carrier_switch` without having to
                            // re-derive "which candidate is this" from `path_stats`/`fp_route`
                            // again outside this block.
                            let winner_rtt_us = candidates
                                .iter()
                                .find(|c| c.carrier == decision.carrier)
                                .map(|c| c.rtt.as_micros().min(u128::from(u32::MAX)) as u32)
                                .unwrap_or(0);
                            (decision, winner_rtt_us)
                        })
                    };
                    // Under sustained 10%-35% cross-ISP packet loss, emit periodic gradual
                    // Intra-Refresh waves (~1.2s cadence) so reference drift heals smoothly
                    // without 10x IDR bitrate bursts.
                    if loss_rate_permille >= 100
                        && loss_rate_permille <= 350
                        && (granted_caps & CAP_INTRA_REFRESH) != 0
                        && last_auto_ir_at.elapsed() >= Duration::from_millis(1200)
                    {
                        last_auto_ir_at = Instant::now();
                        cfg_ctrl.lock().pending_intra_refresh.get_or_insert(10);
                    }
                    // Phase 3 A3c (05-phase3-design doc §2.6 A3c), `AETHER_PATH_ARBITER=1` +
                    // `CAP_MEDIA_PATH_V2`, default off: this fallback is computed unconditionally
                    // either way (`fp_route` is consumed exactly once regardless), so the
                    // flag-off path below is byte-for-byte what this match always computed.
                    let is_direct_mode_label_fallback = match fp_route {
                        Some(UdpFastPathRoute::DirectP2p {
                            rtt_us,
                            mode_label,
                            ..
                        }) => (true, mode_label, false, rtt_us),
                        Some(UdpFastPathRoute::Relay { rtt_us, .. }) if !fast_direct => {
                            (false, "Relay", true, rtt_us)
                        }
                        _ => (
                            fast_direct,
                            path_stats
                                .as_ref()
                                .map(|s| s.mode_label)
                                .unwrap_or("Relay"),
                            false,
                            0,
                        ),
                    };
                    // Without this, `is_direct`/`mode_label`/`xdp_active` (and therefore
                    // `NetworkTier` classification, `on_tier_upgrade`/`on_tier_downgrade`
                    // triggering, and the ABR `is_direct` parameter) reflect "is there *any*
                    // direct fast-path connection", independent of which carrier the arbiter
                    // actually picked for real dispatch (A3e) -- the exact mismatch the ABR
                    // companion commit's own commentary flagged as a known, separately tracked
                    // gap. With the flag+cap on, these now reflect the arbiter's real pick
                    // instead, using the same winner RTT the ABR companion logic above already
                    // derived from the same `candidates` list. See `derive_a3c_telemetry_fields`
                    // (`presenter_helpers.rs`) for the derivation itself and why
                    // `fastpath_carries_media` is a separate field from `fp_rtt_us > 0`.
                    let (is_direct, mode_label, xdp_active, fp_rtt_us, fastpath_carries_media) =
                        derive_a3c_telemetry_fields(
                            aether_net::path_policy::path_arbiter_enabled()
                                && media_path_v2_granted,
                            shadow_decision,
                            is_direct_mode_label_fallback,
                        );
                    let quic_rtt_us = path_stats
                        .as_ref()
                        .map(|s| s.rtt.as_micros() as u32)
                        .unwrap_or(0);
                    // Phase 3 A1 shadow mode: log the shadow arbiter's decision next to the real
                    // one so they can be compared by hand later. No computed "agrees" boolean --
                    // with the flag off (the default), the real decision's `is_direct`/
                    // `xdp_active` don't cleanly separate transport from path-kind the way the
                    // new `Carrier` type does, so a same-turn equivalence check would itself need
                    // validating. With the flag+cap on, `real_*` below is now A3c-derived from
                    // this same `sd`, so the two are expected to agree by construction -- logged
                    // side by side anyway as a cheap sanity check that the derivation is sane,
                    // not because a mismatch would be meaningful. 1Hz-throttled.
                    if let Some((sd, sd_winner_rtt_us)) = shadow_decision {
                        if path_arbiter_shadow_last_log_at.elapsed() >= Duration::from_secs(1) {
                            path_arbiter_shadow_last_log_at = Instant::now();
                            tracing::debug!(
                                target: "aether_host::path_arbiter_shadow",
                                shadow_transport = ?sd.carrier.transport,
                                shadow_kind = ?sd.carrier.kind,
                                shadow_epoch = sd.epoch,
                                shadow_reason = ?sd.reason,
                                real_is_direct = is_direct,
                                real_mode_label = mode_label,
                                real_xdp_active = xdp_active,
                                "path arbiter shadow decision"
                            );
                        }
                        // Phase 3 A3 ABR companion (05 doc §2.9 point 1), `AETHER_PATH_ARBITER=1`
                        // + `CAP_MEDIA_PATH_V2`, default off: when the carrier the arbiter is
                        // actually driving real behavior with (negotiator/encode loop/cursor/
                        // audio/NACK, per the prior A3 commits) hands off to a different carrier
                        // -- including a same-PathKind transport-only handoff that would not
                        // otherwise look like a "tier change" to the code below -- reset the ABR
                        // and ack-RTT floors so the new carrier's own baseline is never read as
                        // standing queue against the old carrier's floor (05 doc §1.3 point 3).
                        // `Init` (the session's very first decision) is excluded: there is no
                        // prior carrier for this to be a hand-off *from*, and both floors start
                        // empty anyway.
                        if aether_net::path_policy::path_arbiter_enabled()
                            && media_path_v2_granted
                            && last_arbiter_epoch_for_abr != Some(sd.epoch)
                        {
                            last_arbiter_epoch_for_abr = Some(sd.epoch);
                            if sd.reason != aether_net::path_policy::SwitchReason::Init {
                                abr.on_carrier_switch(sd_winner_rtt_us);
                                ack_rtt_floor.clear();
                            }
                        }
                    }
                    // Phase 3 A3c fix: `fastpath_carries_media` (from `derive_a3c_telemetry_fields`
                    // above) gates preferring `measured_rtt_us` (the real send->ACK round trip,
                    // which can reveal fast-path queue inflation an idle QUIC ping cannot -- see
                    // the comment at `measured_rtt_us`'s own definition above) over a plain
                    // transport-level RTT reading. Must NOT be read from `fp_rtt_us > 0` here:
                    // once `fp_rtt_us` can be the arbiter's *QUIC* winner RTT, a QUIC-only
                    // session with a perfectly real, positive RTT would wrongly look like "fast
                    // path in use" and get its tier RTT read from the wrong source, silently
                    // misclassifying a healthy direct/LAN session down a tier.
                    let transport_rtt_us = if (xdp_active || fastpath_carries_media)
                        && measured_rtt_us > 0
                    {
                        measured_rtt_us
                    } else if fp_rtt_us > 0 {
                        fp_rtt_us
                    } else if quic_rtt_us > 0 {
                        quic_rtt_us
                    } else {
                        measured_rtt_us
                    };
                    let active_tier = NetworkTier::classify_with_rtt(
                        is_direct,
                        mode_label,
                        xdp_active,
                        transport_rtt_us,
                    );
                    // XDP Dead-Link Circuit Breaker: only trip off zero-HoL UDP fast-path when
                    // sustained loss exceeds >=55% for >=4.0s (well above our 25-35% cross-ISP
                    // RS-FEC + multi-round NACK operating envelope) so 25-35% loss NEVER falls
                    // back onto loss-collapsing TCP/QUIC!
                    if active_tier == NetworkTier::Tier4XdpRelay && loss_rate_permille >= 550 {
                        let since = *xdp_severe_loss_since.get_or_insert_with(Instant::now);
                        xdp_severe_loss_samples = xdp_severe_loss_samples.saturating_add(1);
                        if xdp_severe_loss_samples >= 5
                            && since.elapsed() >= Duration::from_secs(4)
                        {
                            xdp_severe_loss_since = None;
                            xdp_severe_loss_samples = 0;
                            if let Some(fp) = udp_fp_ctrl.lock().as_ref() {
                                fp.park_relay_for(Duration::from_secs(25));
                            }
                            xdp_loss_trip_ctrl.store(true, Ordering::Release);
                            cfg_ctrl.lock().force_keyframe = true;
                        }
                    } else if !xdp_active || loss_rate_permille < 350 {
                        xdp_severe_loss_since = None;
                        xdp_severe_loss_samples = 0;
                    }
                    let tier_changed = active_tier != prev_tier;
                    let relay_rate = relay_rate_ctrl.load(Ordering::Relaxed);
                    abr.set_relay_rate_mbps((relay_rate > 0).then_some(relay_rate));
                    if active_tier.rank() > prev_tier.rank() {
                        tracing::info!(
                            "network path upgraded {} -> {}; resetting ABR startup floor",
                            prev_tier.label(),
                            active_tier.label()
                        );
                        abr.on_tier_upgrade(active_tier);
                    } else if prev_tier != NetworkTier::Tier5PublicRelay
                        && active_tier == NetworkTier::Tier5PublicRelay
                    {
                        tracing::warn!(
                            "network path downgraded {} -> {}; clamping ABR to safe TCP relay budget",
                            prev_tier.label(),
                            active_tier.label()
                        );
                        abr.on_tier_downgrade(active_tier);
                    } else {
                        abr.set_network_tier(active_tier);
                    }
                    prev_tier = active_tier;
                    let (relay_idle_resumed, wan_idle_resumed) = {
                        let mut g = cfg_ctrl.lock();
                        (
                            std::mem::take(&mut g.relay_idle_resumed),
                            std::mem::take(&mut g.wan_idle_resumed),
                        )
                    };
                    if relay_idle_resumed && active_tier == NetworkTier::Tier5PublicRelay {
                        abr.on_relay_idle_resume();
                    } else if wan_idle_resumed && active_tier != NetworkTier::Tier1Lan {
                        abr.on_wan_idle_resume();
                    }
                    let had_backlog = backlog_ctrl.swap(false, Ordering::Relaxed);
                    if had_backlog {
                        abr.note_sender_backlog();
                    }
                    // Floor of the send->ACK time over 30 s (a real sliding minimum, so a standing
                    // queue is never absorbed into the baseline) and the excess over it.
                    let (ack_floor_us, mut ack_queue_us) = if measured_rtt_us > 0 {
                        let now_us = ack_epoch.elapsed().as_micros() as u64;
                        let floor = ack_rtt_floor
                            .update(now_us, i64::from(measured_rtt_us))
                            .max(0) as u32;
                        (floor, measured_rtt_us.saturating_sub(floor))
                    } else {
                        (0, 0)
                    };
                    // Live unacked head-of-line age backstop: detects standing queues mid-stall
                    // even when delayed ACKs haven't returned yet (`measured_rtt_us == 0`).
                    // Cap duplicate heartbeat feedback (`!seq_advanced`) so repeated 500ms ticks
                    // with a frozen `highest_frame_seq` never poison `ack_queue_us` past 500ms.
                    if oldest_unacked_age_us > 0 {
                        let base_floor = if ack_floor_us > 0 {
                            ack_floor_us
                        } else {
                            let prev_min = cfg_ctrl.lock().min_ack_rtt_us;
                            if prev_min > 0 { prev_min } else { transport_rtt_us }
                        };
                        if base_floor > 0 {
                            let mut inflight_excess = oldest_unacked_age_us
                                .saturating_sub(base_floor.saturating_add(16_000));
                            if !seq_advanced && measured_rtt_us == 0 {
                                inflight_excess = inflight_excess.min(80_000);
                            }
                            ack_queue_us = ack_queue_us.max(inflight_excess);
                        }
                    }
                    // Feed actual sender-transmitted video rate into `abr.note_sent_rate` and
                    // receiver-ACKed delivery rate into `abr.note_delivery_rate` whenever the path
                    // is loaded or congested so ABR discovers true ECS/ISP bandwidth caps fast.
                    let now_rate = Instant::now();
                    let path_loaded = had_backlog || saturated_ctrl.swap(false, Ordering::Relaxed);
                    let sent_kbps = tx_delivery_ctrl.lock().kbps(now_rate).unwrap_or(0);
                    let observed_kbps = delivery.kbps(now_rate);
                    abr.note_sent_rate(sent_kbps);
                    if let Some(kbps) = observed_kbps {
                        let target_now = cfg_ctrl.lock().decision.target_bitrate_kbps;
                        let congested_now = path_loaded
                            || queuing_delay_us > 15_000
                            || ack_queue_us > 25_000
                            || loss_rate_permille >= 15;
                        if congested_now || kbps >= (target_now * 75 / 100) {
                            abr.note_delivery_rate(kbps);
                        }
                    }
                    // The viewer's one-way estimate is the primary signal; the host-measured ACK
                    // delay is a backstop for a deep queue it might miss.
                    let host_queue_us = if ack_queue_us > HOST_QUEUE_BACKSTOP_US {
                        ack_queue_us
                    } else {
                        0
                    };
                    let should_sample_abr = tier_changed
                        || relay_idle_resumed
                        || wan_idle_resumed
                        || had_backlog
                        || loss_rate_permille >= 20
                        || last_abr_sample_at
                            .is_none_or(|t| t.elapsed() >= Duration::from_millis(100));
                    let new_decision = if should_sample_abr {
                        last_abr_sample_at = Some(Instant::now());
                        Some(abr.on_path_sample(
                            loss_rate_permille,
                            queuing_delay_us.max(host_queue_us),
                            transport_rtt_us,
                            is_direct,
                        ))
                    } else {
                        None
                    };
                    let mut guard = cfg_ctrl.lock();
                    if let Some(decision) = new_decision {
                        guard.decision = decision;
                    }
                    guard.active_tier = active_tier;
                    if measured_rtt_us > 0 {
                        guard.ack_rtt_us = if guard.ack_rtt_us == 0 {
                            measured_rtt_us
                        } else {
                            guard
                                .ack_rtt_us
                                .saturating_mul(7)
                                .saturating_add(measured_rtt_us)
                                / 8
                        };
                        // The credit window is sized from the uncongested round trip (30 s sliding
                        // minimum); sizing it from the inflated RTT lets queueing grow the window,
                        // which queues more frames (positive feedback).
                        guard.min_ack_rtt_us = ack_floor_us;
                        guard.ack_queue_us = ack_queue_us;
                    } else if all_frames_acked {
                        // Clear stale queue-delay estimates once every sent frame has been ACKed
                        // so sporadic typing/dragging never inherits a frozen `draining` state.
                        guard.ack_queue_us = 0;
                    } else if ack_queue_us > 0 {
                        // Propagate mid-stall unacked head age so `enc_handle` enters fast-drain
                        // immediately instead of waiting for delayed ACKs to return.
                        guard.ack_queue_us = guard.ack_queue_us.max(ack_queue_us);
                    }
                    if highest_frame_seq > guard.highest_acked_seq {
                        guard.highest_acked_seq = highest_frame_seq;
                        guard.last_ack_at = Instant::now();
                    }
                    if request_keyframe {
                        // Phase 3 L3 fix: use the clean per-source PLI sequence, not the batch's
                        // merged `highest_frame_seq` (see the `select!` above) -- otherwise a
                        // stale PLI riding alongside a newer plain ACK in the same batch looks
                        // like "a PLI at the newer sequence" and defeats this cooldown exactly
                        // the way 06-phase3-design doc §0 point 2 describes. `fresh_pli_seq` is
                        // always `Some` here by construction (`request_keyframe` is the OR of the
                        // same per-source flags that set it); the batch value is only a
                        // never-taken fallback for that invariant.
                        let pli_seq = fresh_pli_seq.unwrap_or(highest_frame_seq);
                        // Anti-IDR-Storm throttle: ignore duplicate PLIs when a freshly emitted IDR
                        // (`last_idr_seq > pli_seq`) is already in flight within 2x RTT,
                        // preventing cascading 300 KB 4K IDR bursts on lossy Wi-Fi / Relay links.
                        let idr_seq = last_idr_seq_ctrl.load(Ordering::Relaxed);
                        let idr_us = last_idr_us_ctrl.load(Ordering::Relaxed);
                        let now_idr_us = idr_clock_epoch.elapsed().as_micros() as u64;
                        let cooldown_us = u64::from(guard.ack_rtt_us.max(60_000))
                            .saturating_mul(2)
                            .clamp(120_000, 450_000);
                        let idr_already_in_flight = idr_seq > pli_seq
                            && idr_us > 0
                            && now_idr_us.saturating_sub(idr_us) < cooldown_us;
                        // Phase 3 T2/A2: always ask the arbiter what it would have decided for
                        // this same PLI (T2 shadow-mode observation, unconditional since Layer 2).
                        let frame_interval = Duration::from_secs_f64(
                            1.0 / f64::from(guard.decision.max_fps.max(1)),
                        );
                        let arbiter_decision = keyframe_arbiter_ctrl.lock().observe_request(
                            KeyframeReason::Pli,
                            KeyframeRequestParams {
                                now: Instant::now(),
                                pli_seq: Some(pli_seq),
                                frame_interval,
                            },
                        );
                        // Phase 3 A2 (design doc §4 stage C), `AETHER_KF_ARBITER=1`, default off
                        // (see `keyframe_arbiter_enabled`'s doc comment): let the arbiter's
                        // sequence-causality rules actually decide instead of the ad-hoc
                        // RTT-only cooldown above. Both are always computed either way, so
                        // flipping the flag never changes anything except which one gets read
                        // here.
                        let suppress = if keyframe_arbiter_enabled() {
                            arbiter_decision.would_suppress
                        } else {
                            idr_already_in_flight
                        };
                        if !suppress {
                            guard.force_keyframe = true;
                        }
                    }
                }
                ControlMessage::Ping { sent_ts_us } => {
                    let pong = ControlMessage::Pong {
                        echo_ts_us: sent_ts_us,
                    };
                    let tx_ref = ctrl_tx_pong.clone();
                    tokio::spawn(async move {
                        let _ = aether_net::write_control_msg_locked_bounded(
                            &tx_ref,
                            &pong,
                            Duration::from_millis(1200),
                            Duration::from_millis(2500),
                        )
                        .await;
                    });
                }
                ControlMessage::ConfigureAv1 { enabled } => {
                    let mut guard = cfg_ctrl.lock();
                    let allowed_av1 = enabled
                        && !guard.force_openh264
                        && guard.min_locked_tier == CodecTier::Av1Hardware;
                    tracing::info!(
                        "viewer AV1 codec request: enabled={enabled} -> effective_av1={allowed_av1} (floor={:?})",
                        guard.min_locked_tier
                    );
                    if guard.av1 != allowed_av1 {
                        guard.av1 = allowed_av1;
                    }
                    guard.force_keyframe = true;
                }
                ControlMessage::RequestIntraRefresh { wave_frames } => {
                    let mut guard = cfg_ctrl.lock();
                    guard.pending_intra_refresh = Some(wave_frames.clamp(5, 60));
                }
                ControlMessage::ConfigureCodec { hevc } => {
                    let mut guard = cfg_ctrl.lock();
                    let allowed_hevc = hevc
                        && !guard.force_openh264
                        && guard.min_locked_tier <= CodecTier::HevcHardware;
                    tracing::info!(
                        "viewer codec request: hevc={hevc} -> effective_hevc={allowed_hevc} (floor={:?})",
                        guard.min_locked_tier
                    );
                    if guard.hevc != allowed_hevc {
                        guard.hevc = allowed_hevc;
                    }
                    guard.force_keyframe = true;
                }
                ControlMessage::RequestCodecTier { tier, reason } => {
                    let req_tier = CodecTier::from_u8(tier);
                    let mut guard = cfg_ctrl.lock();
                    if req_tier > guard.min_locked_tier {
                        guard.min_locked_tier = req_tier;
                    }
                    let eff_tier = guard.min_locked_tier;
                    guard.av1 = eff_tier.uses_av1();
                    guard.hevc = eff_tier.uses_hevc() || eff_tier.uses_av1();
                    guard.force_openh264 = eff_tier.forces_openh264();
                    if eff_tier.clamps_to_1080p() {
                        guard.max_output = clamp_max_dims_for_tier(
                            guard.max_output.0,
                            guard.max_output.1,
                            eff_tier,
                        );
                    }
                    guard.force_keyframe = true;
                    tracing::warn!(
                        "viewer requested codec tier {:?} ({reason}) -> active floor {:?}, max_output={}x{}",
                        req_tier,
                        eff_tier,
                        guard.max_output.0,
                        guard.max_output.1
                    );
                }
                ControlMessage::ConfigureStream {
                    max_fps,
                    target_bitrate_kbps,
                    yuv444,
                } => {
                    if yuv444 {
                        if let Some(probe) = yuv444_probe.take() {
                            let _ = tokio::time::timeout(Duration::from_secs(3), probe).await;
                        }
                    }
                    let (allow_yuv444, reject_reason) = if yuv444 {
                        let (ok, reason) = {
                            let g = yuv444_ctrl.lock();
                            (g.supported, g.reason.clone())
                        };
                        let tier_ok = cfg_ctrl.lock().min_locked_tier <= CodecTier::HevcHardware;
                        if ok && tier_ok {
                            (true, None)
                        } else {
                            let why = if !tier_ok {
                                "当前会话已降级至 H.264/软编，不支持硬件 4:4:4".to_string()
                            } else if reason.is_empty() {
                                "显卡不支持硬件 4:4:4 编解码".to_string()
                            } else {
                                reason
                            };
                            (false, Some(why))
                        }
                    } else {
                        (false, None)
                    };
                    if let Some(why) = reject_reason {
                        tracing::warn!("rejected viewer YUV 4:4:4 request: {why}");
                        let tx_ref = ctrl_tx_pong.clone();
                        let notify_cap = (granted_caps & CAP_YUV444_NEGOTIATION) != 0;
                        tokio::spawn(async move {
                            if notify_cap {
                                let _ = aether_net::write_control_msg_locked_bounded(
                                    &tx_ref,
                                    &ControlMessage::ReportYuv444Support {
                                        supported: false,
                                        reason: why.clone(),
                                    },
                                    Duration::from_millis(1200),
                                    Duration::from_millis(2500),
                                )
                                .await;
                            }
                            let _ = aether_net::write_control_msg_locked_bounded(
                                &tx_ref,
                                &ControlMessage::HostNotice {
                                    text: format!(
                                        "告警: 无法开启 4:4:4 原画（{why}），已保持硬件加速"
                                    ),
                                },
                                Duration::from_millis(1200),
                                Duration::from_millis(2500),
                            )
                            .await;
                        });
                    }
                    tracing::info!(
                        "viewer configured stream: {target_bitrate_kbps} kbps @ {max_fps} fps (yuv444={allow_yuv444}, requested={yuv444})"
                    );
                    abr.set_user_limits(target_bitrate_kbps, max_fps);
                    let mut guard = cfg_ctrl.lock();
                    guard.decision.target_bitrate_kbps = target_bitrate_kbps;
                    guard.decision.max_fps = max_fps;
                    guard.yuv444 = allow_yuv444;
                    guard.auto_fps = false;
                    guard.auto_bitrate = false;
                    guard.force_keyframe = true;
                }
                ControlMessage::NegotiateStream {
                    auto_fps,
                    auto_bitrate,
                    min_fps,
                    max_fps,
                    min_bitrate_kbps,
                    max_bitrate_kbps,
                } => {
                    tracing::info!(
                        "viewer stream negotiation: auto_fps={auto_fps} ({min_fps}..={max_fps}), auto_bitrate={auto_bitrate} ({min_bitrate_kbps}..={max_bitrate_kbps} kbps)"
                    );
                    abr.set_auto_negotiation(
                        auto_fps,
                        auto_bitrate,
                        min_fps,
                        max_fps,
                        min_bitrate_kbps,
                        max_bitrate_kbps,
                    );
                    let mut guard = cfg_ctrl.lock();
                    guard.decision.max_fps = if auto_fps {
                        60u8.clamp(min_fps, max_fps)
                    } else {
                        max_fps
                    };
                    guard.decision.target_bitrate_kbps = abr.current_bitrate_kbps();
                    guard.auto_fps = auto_fps;
                    guard.auto_bitrate = auto_bitrate;
                    guard.force_keyframe = true;
                }
                ControlMessage::SetDegradePolicy { fluid_motion } => {
                    tracing::info!(
                        "viewer degrade policy: {}",
                        if fluid_motion {
                            "FluidMotion (native resolution & FPS locked, bitrate-only adaptation)"
                        } else {
                            "OfficeSharp (native resolution locked, bitrate + FPS adaptation)"
                        }
                    );
                    abr.set_fluid_motion(fluid_motion);
                    let mut guard = cfg_ctrl.lock();
                    guard.fluid_motion = fluid_motion;
                }
                ControlMessage::SwitchMonitor { monitor_index } => {
                    cfg_ctrl.lock().switch_monitor = Some(monitor_index);
                    wake_ctrl.notify();
                }
                ControlMessage::StreamViewport {
                    max_width,
                    max_height,
                } => {
                    let (cw, ch) = clamp_to_4k_aspect(max_width, max_height);
                    let mut g = cfg_ctrl.lock();
                    let (eff_w, eff_h) = clamp_max_dims_for_tier(cw, ch, g.min_locked_tier);
                    tracing::info!(
                        "viewer requested stream size up to {max_width}x{max_height} (clamped {eff_w}x{eff_h}, tier={:?})",
                        g.min_locked_tier
                    );
                    if g.max_output != (eff_w, eff_h) {
                        g.max_output = (eff_w, eff_h);
                        g.force_keyframe = true;
                    }
                    drop(g);
                    wake_ctrl.notify();
                }
                ControlMessage::SetVirtualDisplayMode {
                    width,
                    height,
                    refresh_hz,
                } => {
                    if !input_enabled
                        || view_only_ctrl.load(Ordering::Acquire)
                        || (granted_caps & CAP_VIRTUAL_DISPLAY) == 0
                    {
                        tracing::warn!("rejected SetVirtualDisplayMode: interactive virtual display permission not granted");
                        continue;
                    }
                    let (cw, ch) = clamp_to_4k_aspect(width, height);
                    let mode = VddResolution::clamped(cw, ch, u32::from(refresh_hz));
                    tracing::info!(
                        "viewer requested virtual display mode {width}x{height}@{refresh_hz}Hz -> {mode}"
                    );
                    cfg_ctrl.lock().pending_vdd_mode = Some(mode);
                    wake_ctrl.notify();
                }
                ControlMessage::SetVirtualDisplayEnabled {
                    enabled,
                    width,
                    height,
                    refresh_hz,
                } => {
                    if !input_enabled
                        || view_only_ctrl.load(Ordering::Acquire)
                        || (granted_caps & CAP_VIRTUAL_DISPLAY) == 0
                    {
                        tracing::warn!("rejected SetVirtualDisplayEnabled: interactive virtual display permission not granted");
                        continue;
                    }
                    let (cw, ch) = clamp_to_4k_aspect(width.max(640), height.max(480));
                    let mode = VddResolution::clamped(cw, ch, u32::from(refresh_hz.max(60)));
                    tracing::info!(
                        "viewer toggled on-demand virtual display: enabled={enabled} mode={mode}"
                    );
                    let mut g = cfg_ctrl.lock();
                    if enabled {
                        g.max_output = clamp_max_dims_for_tier(
                            g.max_output.0.max(cw),
                            g.max_output.1.max(ch),
                            g.min_locked_tier,
                        );
                    }
                    g.pending_vdd_toggle = Some((enabled, mode));
                    drop(g);
                    wake_ctrl.notify();
                }
                ControlMessage::SetVirtualDisplayDpi { dpi_percent } => {
                    if !input_enabled
                        || view_only_ctrl.load(Ordering::Acquire)
                        || (granted_caps & CAP_VIRTUAL_DISPLAY) == 0
                    {
                        tracing::warn!("rejected SetVirtualDisplayDpi: interactive virtual display permission not granted");
                        continue;
                    }
                    tracing::info!("viewer requested virtual display DPI {dpi_percent}%");
                    cfg_ctrl.lock().pending_vdd_dpi = Some(dpi_percent);
                    wake_ctrl.notify();
                }
                ControlMessage::SetClipboardPolicy { enabled } => {
                    tracing::info!("viewer updated clipboard sync policy: enabled={enabled}");
                    clip_sync_ctrl.store(enabled, Ordering::Release);
                    if !enabled {
                        if let Some(bridge) = &clipboard {
                            bridge.clear_remote_lazy_clipboard();
                        }
                    }
                }
                ControlMessage::ClipboardText { text } => {
                    tracing::info!("host<-viewer received clipboard text ({} bytes)", text.len());
                    if clip_sync_ctrl.load(Ordering::Acquire) {
                        if let Some(bridge) = &clipboard {
                            bridge.apply_remote(text);
                        }
                    }
                }
                ControlMessage::ClipboardOfferAnnounce { offer_id, meta } => {
                    tracing::info!(
                        "host<-viewer received lazy clipboard offer (offer={offer_id})"
                    );
                    if clip_sync_ctrl.load(Ordering::Acquire) && clip_media_allowed {
                        if let Some(bridge) = &clipboard {
                            let provider: Arc<dyn LazyClipboardProvider> =
                                Arc::new(HostRemoteLazyProvider {
                                    conn: conn_ctrl.clone(),
                                    rt: tokio::runtime::Handle::current(),
                                    staging_root: host_clip_cache_ctrl.clone(),
                                });
                            match meta {
                                ClipboardOfferMeta::Image { .. } => {
                                    bridge.register_remote_lazy_image(offer_id, provider);
                                }
                                ClipboardOfferMeta::Files { entries, .. } if clip_files_allowed => {
                                    bridge.register_remote_lazy_files(offer_id, entries, provider);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                ControlMessage::SendCtrlAltDel => {
                    if !input_enabled || view_only_ctrl.load(Ordering::Acquire) {
                        let tx_ref = ctrl_tx_pong.clone();
                        tokio::spawn(async move {
                            let _ = aether_net::write_control_msg_locked_bounded(
                                &tx_ref,
                                &ControlMessage::HostNotice {
                                    text: "当前为仅观看或未授予输入控制权限，已拦截 Ctrl+Alt+Del".to_string(),
                                },
                                Duration::from_millis(1200),
                                Duration::from_millis(2500),
                            )
                            .await;
                        });
                        continue;
                    }
                    let ok = aether_input::send_ctrl_alt_del();
                    let notice_txt = if ok {
                        "Dispatched Ctrl+Alt+Del (SAS)".to_string()
                    } else {
                        "Ctrl+Alt+Del requires AetherDesk Service (SYSTEM)".to_string()
                    };
                    let tx_ref = ctrl_tx_pong.clone();
                    tokio::spawn(async move {
                        let _ = aether_net::write_control_msg_locked_bounded(
                            &tx_ref,
                            &ControlMessage::HostNotice { text: notice_txt },
                            Duration::from_millis(1200),
                            Duration::from_millis(2500),
                        )
                        .await;
                    });
                }
                ControlMessage::RequestCursorShape => {
                    force_cursor_ctrl.store(true, Ordering::Relaxed);
                    wake_ctrl.notify();
                }
                ControlMessage::RequestVideoPipelineRestart => {
                    // Viewer reported zero decoded video frames for an extended period despite
                    // being connected. A keyframe request alone cannot help when the capture or
                    // encoder pipeline itself has stopped producing frames -- but the Viewer
                    // cannot tell a truly stuck pipeline apart from a genuinely healthy static
                    // desktop (idle-freeze guard in `presenter_helpers.rs` intentionally stops
                    // encoding once the screen settles). Only the Host knows which one this is,
                    // from the liveness of its two threads: `capture_last_ok_us` /
                    // `capture_consecutive_errors` (updated every `poll_next()`) and
                    // `encoder_heartbeat_us` (updated every encoder loop iteration, whether or
                    // not there was anything to encode). Modeled on RustDesk's
                    // `refresh_video_display` -> `video_service::refresh()` and Sunshine's
                    // capture `reinit` recovery.
                    let now_us = idr_clock_epoch.elapsed().as_micros() as u64;
                    let capture_age_us =
                        now_us.saturating_sub(capture_last_ok_us_ctrl.load(Ordering::Relaxed));
                    let encoder_age_us =
                        now_us.saturating_sub(encoder_heartbeat_us_ctrl.load(Ordering::Relaxed));
                    let capture_errors = capture_consecutive_errors_ctrl.load(Ordering::Relaxed);
                    match classify_pipeline_restart_request(
                        capture_errors,
                        capture_age_us,
                        encoder_age_us,
                    ) {
                        // The Viewer re-asks every ~6 s for as long as the screen stays static, so
                        // this must stay a cheap no-op.
                        PipelineRestartAction::Ignore => {
                            if encoder_age_us >= ENCODER_STALL_LOG_US {
                                tracing::warn!(
                                    encoder_age_ms = encoder_age_us / 1_000,
                                    "video encoder thread is blocked; waiting for it to return"
                                );
                            } else {
                                tracing::debug!(
                                    capture_age_ms = capture_age_us / 1_000,
                                    encoder_age_ms = encoder_age_us / 1_000,
                                    "ignoring RequestVideoPipelineRestart: capture and encoder threads both alive (idle static desktop)"
                                );
                            }
                        }
                        // A capture-side DXGI rebuild cannot recover an encoder thread stuck inside
                        // a driver call, so end the session. Reuses the exact fatal-reason +
                        // stop_flag path `cap_handle`'s own fatal errors already use, so teardown
                        // happens exactly once, in the existing end-of-session sequence.
                        PipelineRestartAction::Disconnect => {
                            tracing::warn!(
                                encoder_age_ms = encoder_age_us / 1_000,
                                capture_age_ms = capture_age_us / 1_000,
                                "video encoder thread appears hung; disconnecting so the Viewer reconnects with a fresh encoder session"
                            );
                            *fatal_disconnect_reason_ctrl.lock() = Some(
                                aether_proto::DISCONNECT_REASON_TRANSPORT_INTERRUPTED.to_string(),
                            );
                            stop_ctrl.store(true, Ordering::Relaxed);
                        }
                        // Rate-limited by exponential backoff so a persistently unhealthy path gets
                        // at most one DXGI rebuild per window.
                        PipelineRestartAction::ReacquireCapture => {
                            let due = pipeline_restart_next_allowed_us == 0
                                || now_us >= pipeline_restart_next_allowed_us;
                            if due {
                                tracing::warn!(
                                    capture_age_ms = capture_age_us / 1_000,
                                    capture_errors,
                                    next_backoff_s = pipeline_restart_backoff_us / 1_000_000,
                                    "Host capture looks unhealthy after a viewer 0-FPS report; forcing encoder soft-reset and capture re-acquisition"
                                );
                                force_capture_reacquire_ctrl.store(true, Ordering::Relaxed);
                                {
                                    let mut g = cfg_ctrl.lock();
                                    g.capture_epoch = g.capture_epoch.wrapping_add(1);
                                    g.force_keyframe = true;
                                    g.last_ack_at = Instant::now();
                                }
                                wake_ctrl.notify();
                                pipeline_restart_next_allowed_us =
                                    now_us + pipeline_restart_backoff_us;
                                pipeline_restart_backoff_us =
                                    (pipeline_restart_backoff_us * 2).min(60_000_000);
                            } else {
                                tracing::debug!(
                                    retry_in_ms = pipeline_restart_next_allowed_us
                                        .saturating_sub(now_us)
                                        / 1_000,
                                    "rate-limiting repeated RequestVideoPipelineRestart (exponential backoff)"
                                );
                            }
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
                    let min_gap = if is_ack_sync {
                        Duration::from_millis(500)
                    } else {
                        Duration::from_secs(2)
                    };
                    let rate_ok = last_p2p_punch_at
                        .is_none_or(|t| t.elapsed() >= min_gap);
                    if p2p_punch_enabled && rate_ok {
                        last_p2p_punch_at = Some(Instant::now());
                        if let Some(fp) = udp_fp_ctrl.lock().clone() {
                            let peer_msg = ControlMessage::P2pUdpCandidates {
                                round,
                                nat_kind,
                                port_delta,
                                candidates,
                                is_ack_sync,
                            };
                            // Phase 3 A3 optional optimization (05-phase3-design doc §3.3,
                            // "加快快速通道直连建立"), `AETHER_PATH_ARBITER=1` +
                            // `CAP_MEDIA_PATH_V2`, default off/`None`: see `direct_path_ip_hint`'s
                            // doc comment for what this is and, just as importantly, what it
                            // deliberately is not (never a replacement for the peer's own
                            // candidates, never treated as "no hint means no good path").
                            let hint_ip = if aether_net::path_policy::path_arbiter_enabled()
                                && media_path_v2_granted
                            {
                                aether_net::active_path_stats(&conn_ctrl)
                                    .and_then(|s| aether_net::direct_path_ip_hint(&s))
                            } else {
                                None
                            };
                            if !is_ack_sync {
                                let ips = local_ips_ctrl.clone();
                                let tx_ref = ctrl_tx_pong.clone();
                                tokio::spawn(async move {
                                    let reply =
                                        fp.gather_p2p_candidates(&ips, round, true).await;
                                    let _ = aether_net::write_control_msg_locked_bounded(
                                        &tx_ref,
                                        &reply,
                                        Duration::from_millis(1200),
                                        Duration::from_millis(2500),
                                    )
                                    .await;
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                    fp.spawn_synchronized_punch(peer_msg, hint_ip);
                                });
                            } else {
                                fp.spawn_synchronized_punch(peer_msg, hint_ip);
                            }
                        }
                    }
                }
                ControlMessage::SetAudioMuted { muted } => {
                    audio_muted_ctrl.store(muted, Ordering::Relaxed);
                    tracing::info!("viewer updated audio stream mute: muted={muted}");
                }
                ControlMessage::SetPrivacyScreen {
                    enabled,
                    block_local_input,
                } => {
                    let privacy_allowed = input_enabled
                        && !view_only_ctrl.load(Ordering::Acquire)
                        && (granted_caps & CAP_PRIVACY_SCREEN) != 0;
                    let tx_ref = ctrl_tx_pong.clone();
                    if !privacy_allowed {
                        tokio::spawn(async move {
                            let _ = aether_net::write_control_msg_locked_bounded(
                                &tx_ref,
                                &ControlMessage::ReportPrivacyState {
                                    privacy_screen: false,
                                    local_input_blocked: false,
                                    supported: false,
                                    reason: "当前会话未授予隐私防窥权限".to_string(),
                                },
                                Duration::from_millis(1200),
                                Duration::from_millis(2500),
                            )
                            .await;
                        });
                    } else if (!enabled && !block_local_input)
                        || privacy_pending.load(Ordering::Acquire) < 4
                    {
                        let shield_ref = privacy_ctrl.clone();
                        let sem_ref = privacy_op_sem.clone();
                        let pending_ref = privacy_pending.clone();
                        pending_ref.fetch_add(1, Ordering::AcqRel);
                        tokio::spawn(async move {
                            let _permit = match sem_ref.acquire_owned().await {
                                Ok(p) => p,
                                Err(_) => {
                                    pending_ref.fetch_sub(1, Ordering::AcqRel);
                                    return;
                                }
                            };
                            let st = tokio::task::spawn_blocking(move || {
                                shield_ref.lock().apply(enabled, block_local_input)
                            })
                            .await
                            .unwrap_or_else(|e| crate::privacy_shield::PrivacyStatus {
                                privacy_screen: false,
                                local_input_blocked: false,
                                supported: false,
                                reason: format!("隐私防窥调度失败: {e}"),
                            });
                            pending_ref.fetch_sub(1, Ordering::AcqRel);
                            tracing::info!(
                                "host privacy shield updated: curtain={} lock_input={} supported={} reason={:?}",
                                st.privacy_screen,
                                st.local_input_blocked,
                                st.supported,
                                st.reason
                            );
                            let _ = aether_net::write_control_msg_locked_bounded(
                                &tx_ref,
                                &ControlMessage::ReportPrivacyState {
                                    privacy_screen: st.privacy_screen,
                                    local_input_blocked: st.local_input_blocked,
                                    supported: st.supported,
                                    reason: st.reason,
                                },
                                Duration::from_millis(1200),
                                Duration::from_millis(2500),
                            )
                            .await;
                        });
                    }
                }
                ControlMessage::SetViewOnlyMode { enabled } => {
                    if (granted_caps & CAP_VIEW_ONLY_CONTROL) == 0 {
                        tracing::warn!("rejected SetViewOnlyMode: CAP_VIEW_ONLY_CONTROL not granted");
                        continue;
                    }
                    view_only_ctrl.store(enabled, Ordering::Release);
                    tracing::info!("viewer updated view-only mode: enabled={enabled}");
                }
                ControlMessage::SetVideoPaused { paused } => {
                    let prev = video_paused_ctrl.swap(paused, Ordering::AcqRel);
                    if prev != paused {
                        tracing::info!("viewer updated video stream pause: paused={paused}");
                        if !paused {
                            let mut g = cfg_ctrl.lock();
                            g.force_keyframe = true;
                            g.last_ack_at = Instant::now();
                        }
                        wake_ctrl.notify();
                    }
                }
                ControlMessage::Disconnect { .. } => break,
                _ => {}
            }
        }
        stop_ctrl.store(true, Ordering::Relaxed);
    });

    // 2. Dual-path peripheral input: sequenced frames arrive on the viewer's UniStream and, for
    //    button/key edges, also as urgent datagrams. Both readers feed a dedicated OS thread running
    //    `InputInjector` so `SendInput` never runs on Tokio worker threads, while `input_stream_task`
    //    loops across `accept_uni` to heal cleanly if the Viewer ever reopens its input stream.
    if !input_enabled {
        tracing::warn!("input control capability not granted for this session");
    }

    let stop_input_stream = stop_flag.clone();
    let conn_input = conn.clone();
    let stream_frame_tx = input_frame_tx.clone();
    let input_stream_task = tokio::spawn(async move {
        if !input_enabled {
            return;
        }
        let mut current_reader: Option<tokio::task::JoinHandle<()>> = None;
        while !stop_input_stream.load(Ordering::Relaxed) && conn_input.close_reason().is_none() {
            let Ok(mut input_rx) = conn_input.accept_uni().await else {
                break;
            };
            if let Some(prev) = current_reader.take() {
                prev.abort();
            }
            let stop_inner = stop_input_stream.clone();
            let tx_inner = stream_frame_tx.clone();
            current_reader = Some(tokio::spawn(async move {
                while !stop_inner.load(Ordering::Relaxed) {
                    match HostSession::recv_sequenced_input(&mut input_rx).await {
                        Ok(frame) => {
                            if matches!(
                                tx_inner.try_send((frame, false)),
                                Err(std::sync::mpsc::TrySendError::Disconnected(_))
                            ) {
                                return;
                            }
                        }
                        Err(err) => {
                            tracing::debug!("viewer input stream closed: {err:#}");
                            break;
                        }
                    }
                }
            }));
        }
        if let Some(prev) = current_reader {
            prev.abort();
        }
    });

    let conn_urgent = conn.clone();
    let urgent_frame_tx = input_frame_tx;
    let dgram_fb_tx = fb_dgram_tx;
    let nack_cache_rx = retransmit_cache.clone();
    let udp_fp_nack = udp_fastpath.clone();
    let path_arbiter_nack = path_arbiter.clone();
    let live_loss_nack = live_loss_permille.clone();
    let input_dgram_task = tokio::spawn(async move {
        loop {
            match ViewerSession::next_datagram(&conn_urgent).await {
                Ok(IncomingDatagram::UrgentInput(frame)) if input_enabled => {
                    if matches!(
                        urgent_frame_tx.try_send((frame, true)),
                        Err(std::sync::mpsc::TrySendError::Disconnected(_))
                    ) {
                        break;
                    }
                }
                Ok(IncomingDatagram::VideoNack(nack)) => {
                    let shards = nack_cache_rx.lock().take_retransmits(&nack);
                    if !shards.is_empty() {
                        let nack_path = aether_net::active_path_stats(&conn_urgent);
                        let fp_candidate = udp_fp_nack
                            .lock()
                            .as_ref()
                            // Phase 3 L1: `can_send_now()`, not `is_ready()` -- see the pacer
                            // filter's comment above for why a send-decision must use the short
                            // adaptive threshold, not the longer display/health window.
                            .filter(|fp| fp.can_send_now())
                            .cloned();
                        let effective_relay_rtt = fp_candidate
                            .as_ref()
                            .and_then(|fp| {
                                let us = fp.relay_rtt_us();
                                (us > 0).then(|| Duration::from_micros(u64::from(us)))
                            })
                            .or_else(|| aether_net::best_relay_path_rtt(&conn_urgent));
                        let fast_direct_now_rtt_based = aether_net::should_prefer_quic_direct(
                            nack_path.as_ref(),
                            effective_relay_rtt,
                            live_loss_nack.load(Ordering::Relaxed),
                        );
                        // Phase 3 A3 stage 1-3 continuation, `AETHER_PATH_ARBITER=1` (default
                        // off): own independent read of the shared `path_arbiter`, mirroring the
                        // encode loop's `fast_direct_path` (same meaning, same fallback when the
                        // arbiter has no decision yet) without sharing any state with it -- NACK
                        // retransmission runs in its own task, decoupled from the video pacer.
                        let fast_direct_now = if aether_net::path_policy::path_arbiter_enabled()
                            && media_path_v2_granted
                        {
                            path_arbiter_nack
                                .lock()
                                .as_ref()
                                .map(|a| {
                                    a.current().transport
                                        == aether_net::path_policy::Transport::Quic
                                })
                                .unwrap_or(fast_direct_now_rtt_based)
                        } else {
                            fast_direct_now_rtt_based
                        };
                        let fp_opt =
                            fp_candidate.filter(|fp| fp.is_direct_active() || !fast_direct_now);
                        for shard in shards {
                            let sent_fp = fp_opt
                                .as_ref()
                                .is_some_and(|fp| fp.try_send_datagram(&shard));
                            if !sent_fp {
                                let _ = conn_urgent.send_datagram(shard);
                            }
                        }
                    }
                }
                Ok(IncomingDatagram::ReceiverFeedback(fb)) => {
                    let _ = dgram_fb_tx.try_send(fb);
                }
                Ok(_) => {}
                Err(err) => {
                    if conn_urgent.close_reason().is_some() {
                        break;
                    }
                    // A single malformed datagram must not stop the reader.
                    tracing::debug!("ignored malformed viewer datagram: {err:#}");
                }
            }
        }
    });

    let session_input_epoch = Instant::now();
    let last_user_input_ms = Arc::new(AtomicU64::new(0));
    let last_input_inj = last_user_input_ms.clone();
    let wake_on_input = capture_wake.clone();

    let stop_input = stop_flag.clone();
    let mon_input = active_monitor.clone();
    let rect_input = active_monitor_rect.clone();
    let notice_input = on_notice.clone();
    let ctrl_tx_input_notice = ctrl_tx.clone();
    let view_only_input = view_only_enforced.clone();
    let rt_input = tokio::runtime::Handle::current();
    let input_handle = std::thread::spawn(move || {
        if !input_enabled {
            return;
        }
        let Ok(mut injector) = InputInjector::new() else {
            tracing::warn!("failed to initialize InputInjector");
            return;
        };
        tracing::info!("Host input injector ready (dedicated OS thread, full datagram + UniStream)");
        #[cfg(target_os = "macos")]
        {
            let (ax_ok, post_ok) = aether_input::macos_input_permission_state();
            if !ax_ok || !post_ok {
                let _ = aether_input::is_macos_accessibility_trusted(true);
                let msg = format!(
                    "告警: macOS 被控端未授予「辅助功能/输入控制」权限（AX={ax_ok}, PostEvent={post_ok}），远程键鼠暂不可用：请在 Mac「系统设置 → 安全性与隐私 → 辅助功能」勾选 AetherDesk（升级后若已勾选，请先点「-」移除再重新添加勾选）"
                );
                tracing::warn!("{msg}");
                let _ = notice_input.send(msg.clone());
                let tx_ref = ctrl_tx_input_notice.clone();
                rt_input.spawn(async move {
                    let notice_msg = ControlMessage::HostNotice { text: msg };
                    let _ = aether_net::write_control_msg_locked_bounded(
                        &tx_ref,
                        &notice_msg,
                        Duration::from_millis(1200),
                        Duration::from_millis(2500),
                    )
                    .await;
                });
            }
        }
        let mut orderer = InputOrderer::new();
        let mut last_inject_warn = Instant::now() - Duration::from_secs(10);
        // Ghost-key & stuck-button safety tracker: auto-releases any held keys/mouse buttons
        // if the session disconnects or goes silent for >= 1.8 s while a key/button is held.
        let mut pressed_keys: std::collections::HashSet<(u16, bool)> =
            std::collections::HashSet::new();
        let mut pressed_buttons: Vec<(aether_proto::MouseButtonKind, u16, u16)> = Vec::new();
        let mut last_input_at = Instant::now();
        // During an active mouse-button drag (`!pressed_buttons.is_empty()`), coalesce injected
        // `WM_MOUSEMOVE` events to ~144 Hz (7 ms) so high-rate mouse floods never starve Win32's
        // modal window-drag `MoveSize` / lower-priority `WM_PAINT` repaint loop.
        let mut pending_drag_move: Option<InputEvent> = None;
        let mut last_drag_move_at = Instant::now() - Duration::from_millis(20);
        // Tracks a bare Win key press (`0x5B`/`0x5C`) with no chord key so coalesced network
        // bursts never inject Win Down + Win Up 2 us apart (which Win11 Start Menu ignores).
        let mut lone_win_press: Option<(u16, Instant)> = None;
        const DRAG_MOVE_COALESCE_INTERVAL: Duration = Duration::from_millis(4);
        const STUCK_INPUT_RELEASE_TIMEOUT: Duration = Duration::from_millis(1800);

        let release_all_held = |injector: &mut InputInjector,
                                keys: &mut std::collections::HashSet<(u16, bool)>,
                                buttons: &mut Vec<(aether_proto::MouseButtonKind, u16, u16)>,
                                reason: &str| {
            if keys.is_empty() && buttons.is_empty() {
                return;
            }
            tracing::info!(
                "auto-releasing {} held key(s) and {} mouse button(s) ({reason})",
                keys.len(),
                buttons.len()
            );
            for (scan_code, extended) in keys.drain() {
                let _ = injector.inject(&InputEvent::KeyScanCode {
                    scan_code,
                    extended,
                    pressed: false,
                });
            }
            for (button, norm_x, norm_y) in buttons.drain(..) {
                let _ = injector.inject(&InputEvent::MouseButton {
                    button,
                    pressed: false,
                    norm_x,
                    norm_y,
                });
            }
        };

        let inject_checked = |ev: &InputEvent,
                              injector: &mut InputInjector,
                              last_warn: &mut Instant| {
            if let Err(err) = injector.inject(ev) {
                if last_warn.elapsed() >= Duration::from_secs(4) {
                    *last_warn = Instant::now();
                    let msg = format!("{err}");
                    tracing::warn!("SendInput failed: {msg}");
                    let _ = notice_input.send(msg.clone());
                    let tx_ref = ctrl_tx_input_notice.clone();
                    rt_input.spawn(async move {
                        let notice_msg = ControlMessage::HostNotice { text: msg };
                        let _ = aether_net::write_control_msg_locked_bounded(
                            &tx_ref,
                            &notice_msg,
                            Duration::from_millis(1200),
                            Duration::from_millis(2500),
                        )
                        .await;
                    });
                }
            }
        };

        let dispatch_events = |events: Vec<InputEvent>,
                               injector: &mut InputInjector,
                               keys: &mut std::collections::HashSet<(u16, bool)>,
                               buttons: &mut Vec<(aether_proto::MouseButtonKind, u16, u16)>,
                               pending_drag: &mut Option<InputEvent>,
                               last_drag_at: &mut Instant,
                               lone_win: &mut Option<(u16, Instant)>,
                               last_warn: &mut Instant| {
            if events.is_empty() {
                return;
            }
            if view_only_input.load(Ordering::Acquire) {
                release_all_held(injector, keys, buttons, "view-only mode active");
                *pending_drag = None;
                *lone_win = None;
                return;
            }
            injector.set_monitor_index(mon_input.load(Ordering::Relaxed));
            injector.set_monitor_rect(*rect_input.lock());
            for ev in events {
                if matches!(ev, InputEvent::MouseMove { .. }) && !buttons.is_empty() {
                    if last_drag_at.elapsed() >= DRAG_MOVE_COALESCE_INTERVAL {
                        *pending_drag = None;
                        *last_drag_at = Instant::now();
                        inject_checked(&ev, injector, last_warn);
                    } else {
                        *pending_drag = Some(ev);
                    }
                    continue;
                }
                if !matches!(ev, InputEvent::MouseMove { .. }) {
                    if let Some(flushed_mv) = pending_drag.take() {
                        *last_drag_at = Instant::now();
                        inject_checked(&flushed_mv, injector, last_warn);
                    }
                }
                match ev {
                    InputEvent::KeyScanCode {
                        scan_code,
                        extended,
                        pressed: true,
                    } => {
                        keys.insert((scan_code, extended));
                        if extended && matches!(scan_code, 0x5B | 0x5C) {
                            *lone_win = Some((scan_code, Instant::now()));
                        } else {
                            *lone_win = None;
                        }
                    }
                    InputEvent::KeyScanCode {
                        scan_code,
                        extended,
                        pressed: false,
                    } => {
                        keys.remove(&(scan_code, extended));
                        if extended && matches!(scan_code, 0x5B | 0x5C) {
                            if let Some((down_sc, down_at)) = lone_win.take() {
                                if down_sc == scan_code {
                                    if let Some(rem) =
                                        Duration::from_millis(24).checked_sub(down_at.elapsed())
                                    {
                                        std::thread::sleep(rem);
                                    }
                                }
                            }
                        }
                    }
                    InputEvent::MouseButton {
                        button,
                        pressed: true,
                        norm_x,
                        norm_y,
                    } => {
                        *lone_win = None;
                        if let Some(slot) = buttons.iter_mut().find(|(b, _, _)| *b == button) {
                            slot.1 = norm_x;
                            slot.2 = norm_y;
                        } else {
                            buttons.push((button, norm_x, norm_y));
                        }
                    }
                    InputEvent::MouseButton {
                        button,
                        pressed: false,
                        ..
                    } => {
                        buttons.retain(|(b, _, _)| *b != button);
                    }
                    InputEvent::MouseMove { .. } => {
                        *last_drag_at = Instant::now();
                    }
                    _ => {}
                }
                // Only nudge clipboard recheck after copy/cut/screenshot key releases (C/X/Ins/PrtScr/S),
                // never on ordinary mouse clicks (which previously fired 3x rechecks on every left-up!).
                let trigger_clip_recheck = clip_sync_input.load(Ordering::Acquire)
                    && matches!(
                        ev,
                        InputEvent::KeyScanCode {
                            scan_code,
                            pressed: false,
                            ..
                        } if matches!(scan_code & 0xFF, 0x2E | 0x2D | 0x52 | 0x37 | 0x1F)
                    );
                inject_checked(&ev, injector, last_warn);
                if trigger_clip_recheck {
                    if let Some(ref cb) = clipboard_for_input {
                        let cb_recheck = cb.clone();
                        rt_input.spawn(async move {
                            tokio::time::sleep(Duration::from_millis(90)).await;
                            cb_recheck.recheck_now();
                        });
                    }
                }
            }
        };

        loop {
            if stop_input.load(Ordering::Relaxed) {
                break;
            }
            let wait_timeout = if pending_drag_move.is_some() {
                DRAG_MOVE_COALESCE_INTERVAL
                    .saturating_sub(last_drag_move_at.elapsed())
                    .max(Duration::from_millis(1))
            } else {
                Duration::from_millis(50)
            };
            let (mut item, mut via_dgram) = match input_frame_rx.recv_timeout(wait_timeout)
            {
                Ok(pair) => {
                    last_input_at = Instant::now();
                    last_input_inj.store(
                        (session_input_epoch.elapsed().as_millis() as u64).max(1),
                        Ordering::Relaxed,
                    );
                    wake_on_input.notify();
                    pair
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let expired = orderer.flush_expired(Instant::now());
                    dispatch_events(
                        expired,
                        &mut injector,
                        &mut pressed_keys,
                        &mut pressed_buttons,
                        &mut pending_drag_move,
                        &mut last_drag_move_at,
                        &mut lone_win_press,
                        &mut last_inject_warn,
                    );
                    if pending_drag_move.is_some()
                        && last_drag_move_at.elapsed() >= DRAG_MOVE_COALESCE_INTERVAL
                    {
                        if let Some(flushed_mv) = pending_drag_move.take() {
                            injector.set_monitor_index(mon_input.load(Ordering::Relaxed));
                            injector.set_monitor_rect(*rect_input.lock());
                            last_drag_move_at = Instant::now();
                            inject_checked(&flushed_mv, &mut injector, &mut last_inject_warn);
                        }
                    }
                    if (!pressed_keys.is_empty() || !pressed_buttons.is_empty())
                        && last_input_at.elapsed() >= STUCK_INPUT_RELEASE_TIMEOUT
                    {
                        pending_drag_move = None;
                        release_all_held(
                            &mut injector,
                            &mut pressed_keys,
                            &mut pressed_buttons,
                            "1.8s input silence watchdog",
                        );
                    }
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };

            // Coalesce consecutive queued MouseMove frames across both datagrams and stream so a burst
            // of intermediate moves never lags behind the latest cursor position, while strictly
            // flushing before any click, keystroke, or scroll event.
            if matches!(item.event, InputEvent::MouseMove { .. } | InputEvent::MouseMoveRelative { .. }) {
                while let Ok((next, next_dgram)) = input_frame_rx.try_recv() {
                    if matches!(next.event, InputEvent::MouseMove { .. } | InputEvent::MouseMoveRelative { .. }) {
                        if next.seq >= item.seq || item.seq == 0 {
                            item = next;
                            via_dgram = next_dgram;
                        }
                    } else {
                        let ready = orderer.push(item, via_dgram, Instant::now());
                        dispatch_events(
                            ready,
                            &mut injector,
                            &mut pressed_keys,
                            &mut pressed_buttons,
                            &mut pending_drag_move,
                            &mut last_drag_move_at,
                            &mut lone_win_press,
                            &mut last_inject_warn,
                        );
                        item = next;
                        via_dgram = next_dgram;
                        if !matches!(item.event, InputEvent::MouseMove { .. } | InputEvent::MouseMoveRelative { .. }) {
                            break;
                        }
                    }
                }
            }

            let ready = orderer.push(item, via_dgram, Instant::now());
            dispatch_events(
                ready,
                &mut injector,
                &mut pressed_keys,
                &mut pressed_buttons,
                &mut pending_drag_move,
                &mut last_drag_move_at,
                &mut lone_win_press,
                &mut last_inject_warn,
            );
        }
        release_all_held(
            &mut injector,
            &mut pressed_keys,
            &mut pressed_buttons,
            "session ended",
        );
    });

    // 2b. Incoming dynamic BiStreams: explicit file transfers (saved under Downloads\AetherDesk),
    //     remote file browser/pull requests, and Viewer->Host rich clipboard images & files.
    let conn_files = conn.clone();
    let notice_files = on_notice.clone();
    let mon_files = active_monitor.clone();
    let rect_files = active_monitor_rect.clone();
    let files_allowed = (granted_caps & CAP_FILE_TRANSFER) != 0;
    let drag_drop_allowed = files_allowed && (granted_caps & CAP_DRAG_DROP_FILES) != 0;
    let file_resume_allowed = files_allowed && (granted_caps & CAP_FILE_RESUME) != 0;
    let terminal_cap = input_enabled && (granted_caps & CAP_REMOTE_TERMINAL) != 0;
    let view_only_files = view_only_enforced.clone();
    let file_accept_task = tokio::spawn(async move {
        let dest_dir = received_files_dir();
        let terminal_sem = Arc::new(tokio::sync::Semaphore::new(8));
        while let Ok((tx, rx)) = conn_files.accept_bi().await {
            let dir = dest_dir.clone();
            let cache_dir = host_clip_cache.clone();
            let notice = notice_files.clone();
            let cb = clipboard_for_bi.clone();
            let mon = mon_files.clone();
            let rect = rect_files.clone();
            let term_sem = terminal_sem.clone();
            let offer_store_req = host_offer_store_bi.clone();
            let clip_sync_req = clip_sync_bi.clone();
            let view_only_now = view_only_files.load(Ordering::Acquire);
            let interactive_now = input_enabled && !view_only_now;
            let clip_enabled_now = clip_sync_req.load(Ordering::Acquire);
            let policy = aether_net::PeerStreamPolicy {
                files_allowed,
                clipboard_allowed: clip_media_allowed && clip_enabled_now,
                allow_browse_pull: true,
                allow_terminal: terminal_cap && !view_only_now,
                drag_drop_allowed,
                file_resume_allowed,
                input_enabled: interactive_now,
            };
            tokio::spawn(async move {
                match aether_net::handle_peer_bistream_with_policy(
                    tx,
                    rx,
                    &dir,
                    &cache_dir,
                    policy,
                )
                .await
                {
                    Ok(aether_net::PeerBiStreamDispatch::ClipboardPullImage {
                        tx,
                        rx,
                        offer_id,
                    }) => {
                        let allowed = clip_media_allowed && clip_sync_req.load(Ordering::Acquire);
                        if let Err(err) = serve_clipboard_pull_image(
                            tx,
                            rx,
                            &offer_store_req,
                            offer_id,
                            allowed,
                        )
                        .await
                        {
                            tracing::debug!("host serve_clipboard_pull_image ended: {err:#}");
                        }
                    }
                    Ok(aether_net::PeerBiStreamDispatch::ClipboardPullFiles {
                        tx,
                        rx,
                        offer_id,
                    }) => {
                        let allowed = clip_files_allowed && clip_sync_req.load(Ordering::Acquire);
                        if let Err(err) = serve_clipboard_pull_files(
                            tx,
                            rx,
                            &offer_store_req,
                            offer_id,
                            allowed,
                        )
                        .await
                        {
                            tracing::debug!("host serve_clipboard_pull_files ended: {err:#}");
                        }
                    }
                    Ok(aether_net::PeerBiStreamDispatch::ClipboardPullFileRange {
                        tx,
                        rx,
                        offer_id,
                        entry_index,
                        offset,
                        len,
                    }) => {
                        let allowed = clip_files_allowed && clip_sync_req.load(Ordering::Acquire);
                        if let Err(err) = serve_clipboard_pull_file_range(
                            tx,
                            rx,
                            &offer_store_req,
                            offer_id,
                            entry_index,
                            offset,
                            len,
                            allowed,
                        )
                        .await
                        {
                            tracing::debug!("host serve_clipboard_pull_file_range ended: {err:#}");
                        }
                    }
                    Ok(aether_net::PeerBiStreamDispatch::Terminal {
                        mut tx,
                        rx,
                        shell,
                        cols,
                        rows,
                    }) => {
                        match term_sem.try_acquire_owned() {
                            Ok(_term_permit) => {
                                serve_host_remote_terminal(tx, rx, shell, cols, rows).await;
                            }
                            Err(_) => {
                                tracing::warn!("Host rejected remote terminal open: per-session limit (8) reached");
                                let _ = aether_net::write_file_frame(
                                    &mut tx,
                                    &FileTransferFrame::TerminalOpened {
                                        ok: false,
                                        active_shell: String::new(),
                                        available_shells: Vec::new(),
                                        os_name: String::new(),
                                        elevated_tag: None,
                                        error: Some("已达单会话并发远程终端上限 (8)".into()),
                                    },
                                )
                                .await;
                                let _ = tx.finish();
                            }
                        }
                    }
                    Ok(aether_net::PeerBiStreamDispatch::TerminalListShells { tx }) => {
                        serve_host_list_terminal_shells(tx).await;
                    }
                    Ok(aether_net::PeerBiStreamDispatch::Transfer(
                        aether_net::IncomingTransferOutcome::SavedFile(received),
                    )) => {
                        let name = received
                            .saved_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        tracing::info!(
                            "received file {} ({} bytes)",
                            received.saved_path.display(),
                            received.bytes
                        );
                        let _ =
                            notice.send(format!("Received file {name} (Downloads\\AetherDesk)"));
                    }
                    Ok(aether_net::PeerBiStreamDispatch::Transfer(
                        aether_net::IncomingTransferOutcome::ClipboardImage {
                            width,
                            height,
                            png_bytes,
                        },
                    )) => {
                        if clip_sync_req.load(Ordering::Acquire) {
                            tracing::info!(
                                "received remote clipboard image ({width}x{height}, {} bytes)",
                                png_bytes.len()
                            );
                            if let Some(bridge) = cb {
                                let _ = tokio::task::spawn_blocking(move || {
                                    bridge.apply_remote_image_png(png_bytes);
                                })
                                .await;
                            }
                        }
                    }
                    Ok(aether_net::PeerBiStreamDispatch::Transfer(
                        aether_net::IncomingTransferOutcome::ClipboardFiles {
                            top_level_paths,
                            total_bytes,
                        },
                    )) => {
                        if clip_sync_req.load(Ordering::Acquire) {
                            tracing::info!(
                                "received remote clipboard files ({} top-level item(s), {total_bytes} bytes)",
                                top_level_paths.len()
                            );
                            if let Some(bridge) = cb {
                                let _ = tokio::task::spawn_blocking(move || {
                                    bridge.apply_remote_files(top_level_paths);
                                })
                                .await;
                            }
                        }
                    }
                    Ok(aether_net::PeerBiStreamDispatch::Transfer(
                        aether_net::IncomingTransferOutcome::DroppedFiles {
                            top_level_paths,
                            total_bytes,
                            remote_norm_pos,
                            saved_to_target_dir,
                        },
                    )) => {
                        let count = top_level_paths.len();
                        if let Some(target_dir) = saved_to_target_dir {
                            tracing::info!(
                                "received {count} dropped item(s) ({total_bytes} bytes) directly into {}",
                                target_dir.display()
                            );
                            let _ = notice.send(format!(
                                "已接收拖拽文件 ({count} 项) 至 {}",
                                target_dir.display()
                            ));
                        } else if interactive_now {
                            let mon_idx = mon.load(Ordering::Relaxed);
                            let mon_rect = *rect.lock();
                            let target_lbl = tokio::task::spawn_blocking(move || {
                                aether_input::deliver_dropped_files_to_remote_window(
                                    &top_level_paths,
                                    remote_norm_pos,
                                    mon_idx,
                                    mon_rect,
                                    cb.as_ref(),
                                )
                            })
                            .await
                            .unwrap_or_else(|_| "目标窗口".to_string());
                            tracing::info!(
                                "delivered {count} dropped item(s) ({total_bytes} bytes) to {target_lbl}"
                            );
                            let _ = notice.send(format!(
                                "已接收拖拽文件 ({count} 项) 并复制到{target_lbl}"
                            ));
                        } else {
                            if let Some(bridge) = cb {
                                let _ = tokio::task::spawn_blocking(move || {
                                    bridge.apply_remote_files(top_level_paths);
                                })
                                .await;
                            }
                            let _ = notice.send(
                                "已接收拖拽文件至剪贴板 (当前为仅观看模式)".to_string(),
                            );
                        }
                    }
                    Ok(aether_net::PeerBiStreamDispatch::Transfer(
                        aether_net::IncomingTransferOutcome::ServedBrowseOrPull,
                    )) => {}
                    Err(err) if aether_net::is_superseded_clipboard_reset(&err) => {
                        tracing::debug!("superseded clipboard stream reset cleanly");
                    }
                    Err(err) => {
                        tracing::warn!("file/clipboard/terminal stream failed: {err:#}");
                        let _ = notice.send(format!("File/clipboard stream failed: {err}"));
                    }
                }
            });
        }
    });

    // 3a. Dedicated DXGI Capture + Hardware Cursor Thread (writes pixels to capacity-1 overwrite slot)
    let (cursor_ctrl_tx, mut cursor_ctrl_rx) =
        tokio::sync::mpsc::unbounded_channel::<ControlMessage>();
    let ctrl_tx_cursor_writer = ctrl_tx.clone();
    let cursor_ctrl_task = tokio::spawn(async move {
        while let Some(msg) = cursor_ctrl_rx.recv().await {
            if aether_net::write_control_msg_locked_bounded(
                &ctrl_tx_cursor_writer,
                &msg,
                Duration::from_millis(1200),
                Duration::from_millis(2500),
            )
            .await
            .is_err()
            {
                break;
            }
        }
    });

    let frame_slot = Arc::new(LatestFrameSlot::new());
    let slot_producer = frame_slot.clone();
    let stop_cap = stop_flag.clone();
    let cfg_cap = shared_cfg.clone();
    let mon_cap = active_monitor.clone();
    let rect_cap = active_monitor_rect.clone();
    let conn_cap = conn.clone();
    let udp_fp_cap = udp_fastpath.clone();
    let path_arbiter_cap = path_arbiter.clone();
    let last_input_cap = last_user_input_ms.clone();
    let wake_cap = capture_wake.clone();
    let fatal_cap = fatal_disconnect_reason.clone();

    let cap_handle = std::thread::spawn(move || -> Option<SessionDisplay> {
        let _mmcss = MmcssGuard::games();
        // Bind the capture thread to the live Windows input desktop (`Default` or `Winlogon` when
        // connecting while the Host is locked) BEFORE pulsing display wake or activating MttVDD so
        // `SendInput` wake pulses and `SetDisplayConfig` / `ChangeDisplaySettingsExW` succeed on Lock Screen.
        let _ = aether_capture::rebind_input_desktop();
        // Wake DPMS-sleeping Windows displays immediately on connect and hold DisplayRequired +
        // SystemRequired for the duration of the session so Windows never blanks mid-control.
        let _display_wake_guard = aether_capture::DisplayWakeGuard::activate();
        let vdd_ctrl = VddController::new();
        let force_vdd = std::env::var("AETHER_VDD_FORCE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let pending_hint = cfg_cap.lock().pending_vdd_mode.take();
        let init_mode = aether_vdd::host::resolve_preferred_virtual_profile(pending_hint)
            .resolution();
        let mut session_display: Option<SessionDisplay> = None;
        let mut preferred_dev_name: Option<String> = None;
        let mut initial_monitor_idx: u32 = 0;

        // Always plan against GDI owner classification (`Physical`, `ThirdPartyVirtual(GameViewer)`,
        // `Mtt`): peacefully borrow any active physical or UU Remote screen read-only, create an
        // owned `MttVDD` display automatically only on true 0-display headless hosts (or `force_vdd`),
        // and allow on-demand second virtual screen (`[VDD]`) at any time during the session.
        match vdd_ctrl.acquire_session_display(force_vdd, init_mode) {
            Ok(sess) => {
                if let Some(ref dev_name) = sess.device_name {
                    preferred_dev_name = Some(dev_name.clone());
                    if let Some(idx) =
                        DesktopCapturer::find_monitor_index_by_device_name(dev_name)
                    {
                        initial_monitor_idx = idx;
                    }
                }
                if sess.has_owned_vdd() {
                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                        text: format!("已自动启用虚拟显示器 ({init_mode})"),
                    });
                } else {
                    let _ = aether_vdd::host::capture_and_save_host_display_profile();
                    tracing::info!("sharing existing display {:?} (plan={:?})", sess.device_name, sess.plan);
                }
                session_display = Some(sess);
            }
            Err(err) => {
                if DesktopCapturer::physical_monitor_count() == 0 || force_vdd {
                    tracing::warn!("failed to bring up Virtual-Display-Driver: {err}");
                    let msg = if cfg!(target_os = "windows") {
                        match aether_vdd::pnp::query_vdd_device_state() {
                            aether_vdd::VddDeviceState::NotInstalled => {
                                "告警: 被控端显示器已关闭/无信号且未安装虚拟屏驱动，请在被控端「设置 → 虚拟显示器驱动」一键离线安装后重试".to_string()
                            }
                            aether_vdd::VddDeviceState::InstalledDisabled
                            | aether_vdd::VddDeviceState::InstalledEnabled => {
                                if !aether_input::is_process_elevated() {
                                    format!(
                                        "告警: 被控端显示器已关闭/无信号，虚拟屏驱动已安装但唤醒需要管理员权限或后台服务（{err}）"
                                    )
                                } else if let Some(code) = aether_vdd::pnp::query_vdd_problem_code() {
                                    format!(
                                        "告警: 被控端虚拟屏驱动已安装但设备异常 (Code {code})，请在被控端设置中点击「重新安装 / 修复」（{err}）"
                                    )
                                } else {
                                    format!(
                                        "告警: 被控端虚拟屏驱动已安装但本次唤醒失败，请重试连接（{err}）"
                                    )
                                }
                            }
                        }
                    } else if cfg!(target_os = "linux") {
                        format!(
                            "告警: Linux 被控端显示器已关闭/无信号，自动虚拟屏接管失败（{err}）"
                        )
                    } else {
                        format!("告警: 无显示器虚拟屏启动失败（{err}）")
                    };
                    *fatal_cap.lock() = Some(msg.clone());
                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice { text: msg });
                }
            }
        }

        let mut capturer = None;
        for attempt in 0..25 {
            if stop_cap.load(Ordering::Relaxed) {
                return session_display;
            }
            let open_res = if let Some(ref dev_name) = preferred_dev_name {
                DesktopCapturer::open_device(dev_name)
                    .or_else(|_| DesktopCapturer::open_monitor(initial_monitor_idx))
            } else {
                DesktopCapturer::open_monitor(initial_monitor_idx)
            };
            match open_res {
                Ok(cap) => {
                    capturer = Some(cap);
                    break;
                }
                Err(err) => {
                    if attempt == 24
                        || (cfg!(target_os = "linux")
                            && attempt >= 4
                            && DesktopCapturer::physical_monitor_count() == 0
                            && session_display.is_none())
                    {
                        tracing::error!(
                            "failed to open monitor capture after retries: {err:#}"
                        );
                        let notice = if cfg!(target_os = "windows")
                            && DesktopCapturer::physical_monitor_count() == 0
                        {
                            match aether_vdd::pnp::query_vdd_device_state() {
                                aether_vdd::VddDeviceState::NotInstalled => {
                                    "告警: 被控端当前无可用显示输出（显示器可能已关闭），请在被控端「设置 → 虚拟显示器驱动」一键离线安装后重试".to_string()
                                }
                                aether_vdd::VddDeviceState::InstalledDisabled
                                | aether_vdd::VddDeviceState::InstalledEnabled => {
                                    if !aether_input::is_process_elevated() {
                                        format!(
                                            "告警: 被控端显示器已关闭，虚拟屏驱动已安装但需要管理员权限或后台服务才能唤醒（{err:#}）"
                                        )
                                    } else {
                                        format!(
                                            "告警: 被控端虚拟屏驱动已安装但屏幕采集初始化超时，请重试连接（{err:#}）"
                                        )
                                    }
                                }
                            }
                        } else if cfg!(target_os = "linux")
                            && DesktopCapturer::physical_monitor_count() == 0
                        {
                            "告警: 被控端当前无可用显示输出（物理屏已关闭），请亮屏后在被控端「设置 → 后台服务」点击「一键配置」以启用关屏免密硬件虚拟屏".to_string()
                        } else {
                            format!("告警: 被控端屏幕采集启动失败（{err}）")
                        };
                        let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                            text: notice.clone(),
                        });
                        {
                            let mut fg = fatal_cap.lock();
                            if fg.is_none() {
                                *fg = Some(notice);
                            }
                        }
                        // Allow the async control writer to flush `HostNotice` before teardown.
                        std::thread::sleep(Duration::from_millis(120));
                        stop_cap.store(true, Ordering::Relaxed);
                        return session_display;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let Some(mut capturer) = capturer else {
            stop_cap.store(true, Ordering::Relaxed);
            return session_display;
        };
        let resolved_init_idx = capturer.monitor_index();
        mon_cap.store(resolved_init_idx, Ordering::Relaxed);
        let mut last_applied_vdd_mode: Option<VddResolution> = None;
        let mut last_notified_cap_mode: Option<(u32, u32)> = None;
        let mut last_reacquire_gen = capturer.reacquire_generation();
        let mut last_desktop_switch_gen = capturer.desktop_switch_generation();
        let mut last_reacquire_dims = capturer.dimensions();
        let mut reacquire_settle_until: Option<Instant> = None;
        let mut last_pixel_store_at = Instant::now() - Duration::from_secs(1);
        let mut last_published_rect = capturer.desktop_rect();
        *rect_cap.lock() = Some(last_published_rect);
        let mut last_topology_mon_count = DesktopCapturer::monitor_count().max(1);
        let mut last_topology_check_at = Instant::now();
        let mut phys_return_streak: u8 = 0;
        let fake_online_awake_streak = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let fake_online_probe_inflight = Arc::new(AtomicBool::new(false));
        let mut last_fake_online_probe_at = Instant::now();
        let mon_count_probe_inflight = Arc::new(AtomicBool::new(false));
        let mon_count_probe_result = Arc::new(std::sync::atomic::AtomicU8::new(last_topology_mon_count));

        let publish_topology = |cap: &DesktopCapturer, sess: &Option<SessionDisplay>| {
            let has_sec_vdd = sess.as_ref().is_some_and(SessionDisplay::has_second_vdd);
            // Guarantee `monitor_count >= 2` whenever the extended second virtual screen is active
            // so Screen 1 (`屏幕 1`) and Screen 2 (`虚拟屏`) ALWAYS coexist in the Viewer top bar!
            let raw_total = DesktopCapturer::monitor_count().max(1);
            let total = if has_sec_vdd { raw_total.max(2) } else { raw_total };
            let active_is_sec_vdd = sess
                .as_ref()
                .is_some_and(|s| s.is_device_second_vdd(cap.device_name()));
            let raw_idx = cap.monitor_index().min(u32::from(total.saturating_sub(1))) as u8;
            let idx = if active_is_sec_vdd && total >= 2 && raw_idx == 0 {
                total - 1
            } else {
                raw_idx
            };
            let (aw, ah) = cap.dimensions();
            let _ = cursor_ctrl_tx.send(ControlMessage::DisplayTopologyChanged {
                monitor_count: total,
                active_monitor: idx,
                active_width: aw,
                active_height: ah,
                vdd_enabled: has_sec_vdd,
                active_is_owned_vdd: active_is_sec_vdd,
            });
        };
        publish_topology(&capturer, &session_display);
        let mut cursor_pos_seq: u32 = 0;
        let mut last_cursor_pos: Option<(i32, i32, bool)> = None;
        let mut last_cursor_dgram_at = Instant::now() - Duration::from_secs(1);
        let mut last_shape_hash = [0u8; 32];
        let mut known_shapes: VecDeque<[u8; 32]> = VecDeque::with_capacity(CURSOR_SHAPE_CACHE_CAPACITY);

        let mut consecutive_poll_errors: u32 = 0;
        let mut last_capture_max_dims: (u32, u32) = (0, 0);
        let mut auto_vdd_fallback_attempted = false;
        let mut last_seen_input_ms: u64 = 0;
        let mut secure_desktop_notified = false;

        let mut stage_timer = StageTimer::new(Instant::now());
        while !stop_cap.load(Ordering::Relaxed) && conn_cap.close_reason().is_none() {
            if let Some((total, stage, spent)) = stage_timer.restart(Instant::now(), STALL_REPORT) {
                tracing::warn!(
                    "video capture loop iteration took {} ms, {} ms of it in {stage}{}",
                    total.as_millis(),
                    spent.as_millis(),
                    crate::host_power::pressure_note()
                );
            }
            let (switch_mon, req_vdd_toggle, req_vdd_mode, req_vdd_dpi, viewer_max_w, viewer_max_h) = {
                let mut g = cfg_cap.lock();
                (
                    g.switch_monitor.take(),
                    g.pending_vdd_toggle.take(),
                    g.pending_vdd_mode.take(),
                    g.pending_vdd_dpi.take(),
                    g.max_output.0,
                    g.max_output.1,
                )
            };
            if (viewer_max_w, viewer_max_h) != last_capture_max_dims
                && viewer_max_w >= 320
                && viewer_max_h >= 240
            {
                last_capture_max_dims = (viewer_max_w, viewer_max_h);
                capturer.set_capture_max_dimensions(viewer_max_w, viewer_max_h);
            }
            if let Some((enable_vdd, toggle_mode)) = req_vdd_toggle {
                if session_display.is_none() {
                    match vdd_ctrl.acquire_session_display(false, toggle_mode) {
                        Ok(sess) => session_display = Some(sess),
                        Err(err) => {
                            tracing::warn!("acquire_session_display failed before VDD toggle: {err}");
                            let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                text: format!("新建虚拟第二屏失败: {err}"),
                            });
                        }
                    }
                }
                if let Some(ref mut sess) = session_display {
                    if enable_vdd {
                        match sess.enable_second_display(toggle_mode) {
                            Ok(vdd_info) => {
                                let owned_new_vdd =
                                    sess.is_device_owned_vdd(Some(&vdd_info.device_name));
                                let applied = VddResolution::clamped(
                                    vdd_info.width,
                                    vdd_info.height,
                                    vdd_info.refresh_hz,
                                );
                                last_applied_vdd_mode = Some(applied);
                                let client_w = if viewer_max_w > 0 && viewer_max_w < 3840 {
                                    viewer_max_w.max(1920)
                                } else {
                                    1920
                                };
                                let auto_dpi = aether_vdd::dpi::compute_auto_dpi_percent(
                                    vdd_info.width,
                                    client_w,
                                );
                                // Only adjust DPI/wait for multi-screen arrival on AetherDesk-owned
                                // virtual displays; never alter a borrowed third-party virtual screen.
                                if owned_new_vdd {
                                    let _ = sess.set_dpi_on_device(
                                        Some(&vdd_info.device_name),
                                        auto_dpi,
                                    );
                                    for _ in 0..20 {
                                        if DesktopCapturer::find_monitor_index_by_device_name(
                                            &vdd_info.device_name,
                                        )
                                        .is_some()
                                            && DesktopCapturer::monitor_count() >= 2
                                        {
                                            break;
                                        }
                                        std::thread::sleep(Duration::from_millis(100));
                                    }
                                } else {
                                    for _ in 0..8 {
                                        if DesktopCapturer::find_monitor_index_by_device_name(
                                            &vdd_info.device_name,
                                        )
                                        .is_some()
                                        {
                                            break;
                                        }
                                        std::thread::sleep(Duration::from_millis(80));
                                    }
                                }
                                let mut switch_err = None;
                                for retry in 0..6 {
                                    match capturer.switch_device(&vdd_info.device_name) {
                                        Ok(()) => {
                                            switch_err = None;
                                            break;
                                        }
                                        Err(e) => {
                                            switch_err = Some(e);
                                            if retry < 5 {
                                                std::thread::sleep(Duration::from_millis(120));
                                            }
                                        }
                                    }
                                }
                                if let Some(err) = switch_err {
                                    tracing::warn!(
                                        "open DXGI on second virtual display {} failed: {err:#}",
                                        vdd_info.device_name
                                    );
                                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                        text: format!("虚拟第二屏已创建，但切换抓屏失败: {err}"),
                                    });
                                } else {
                                    slot_producer.clear();
                                    let idx = capturer.monitor_index();
                                    mon_cap.store(idx, Ordering::Relaxed);
                                    let rect = capturer.desktop_rect();
                                    last_published_rect = rect;
                                    *rect_cap.lock() = Some(rect);
                                    aether_input::warp_cursor_to_rect_center(rect);
                                    capturer.notify_cursor_warped();
                                    {
                                        let mut g = cfg_cap.lock();
                                        g.capture_epoch = g.capture_epoch.wrapping_add(1);
                                        g.force_keyframe = true;
                                    }
                                    last_cursor_pos = None;
                                    last_shape_hash = [0u8; 32];
                                    capturer.request_cursor_shape_refresh();
                                    let (mut w, mut h) = capturer.dimensions();
                                    // If DXGI opened before WDDM flushed Screen 2's new mode
                                    // (e.g. transiently reporting 1280x720), re-open once after a
                                    // short settle so the capture surface matches Screen 2's real size.
                                    if (w != vdd_info.width || h != vdd_info.height)
                                        && vdd_info.width >= 640
                                        && vdd_info.height >= 480
                                    {
                                        std::thread::sleep(Duration::from_millis(200));
                                        if capturer.switch_device(&vdd_info.device_name).is_ok() {
                                            slot_producer.clear();
                                            let idx2 = capturer.monitor_index();
                                            mon_cap.store(idx2, Ordering::Relaxed);
                                            let rect2 = capturer.desktop_rect();
                                            last_published_rect = rect2;
                                            *rect_cap.lock() = Some(rect2);
                                            aether_input::warp_cursor_to_rect_center(rect2);
                                            capturer.notify_cursor_warped();
                                            let mut g = cfg_cap.lock();
                                            g.capture_epoch = g.capture_epoch.wrapping_add(1);
                                            g.force_keyframe = true;
                                            (w, h) = capturer.dimensions();
                                        }
                                    }
                                    let notice_text = if owned_new_vdd {
                                        format!(
                                            "已新建虚拟第二屏 ({w}x{h} @ {auto_dpi}% DPI)，屏幕 1 已保留"
                                        )
                                    } else {
                                        let label = if vdd_info.device_string.trim().is_empty() {
                                            vdd_info.device_name.as_str()
                                        } else {
                                            vdd_info.device_string.as_str()
                                        };
                                        format!(
                                            "检测到现成虚拟屏 ({label} · {w}x{h})，已直接复用，未新建冲突虚拟屏"
                                        )
                                    };
                                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                        text: notice_text,
                                    });
                                }
                            }
                            Err(err) => {
                                tracing::warn!("enable on-demand virtual display failed: {err}");
                                let hint = if cfg!(target_os = "windows")
                                    && !aether_input::is_process_elevated()
                                {
                                    format!("新建虚拟第二屏需要被控端管理员权限 ({err})")
                                } else {
                                    format!("新建虚拟第二屏失败: {err}")
                                };
                                let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice { text: hint });
                            }
                        }
                    } else if !sess.has_second_vdd() {
                        let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                            text: "当前未创建虚拟第二屏（屏幕 1 不可删除）".into(),
                        });
                    } else {
                        // Release any open `IDXGIOutputDuplication` handle on Screen 2 back to
                        // Screen 1 BEFORE unplugging Screen 2 so WDDM detaches cleanly with 0 ghost refs.
                        if sess.is_device_second_vdd(capturer.device_name()) {
                            if let Some(pri_dev) = sess.primary_borrowed_device_name() {
                                let _ = capturer
                                    .switch_device(pri_dev)
                                    .or_else(|_| capturer.switch_monitor(0));
                            } else {
                                let _ = capturer.switch_monitor(0);
                            }
                        }
                        match sess.disable_second_display() {
                            Ok(fallback_dev) => {
                                last_applied_vdd_mode = None;
                                for _ in 0..12 {
                                    if DesktopCapturer::monitor_count() <= 1
                                        || fallback_dev.as_deref().is_some_and(|d| {
                                            DesktopCapturer::find_monitor_index_by_device_name(d)
                                                == Some(0)
                                        })
                                    {
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_millis(100));
                                }
                                let reopen_res = if let Some(ref dev) = fallback_dev {
                                    capturer
                                        .switch_device(dev)
                                        .or_else(|_| capturer.switch_monitor(0))
                                } else {
                                    capturer.switch_monitor(0)
                                };
                                if let Err(err) = reopen_res {
                                    tracing::warn!(
                                        "reopen primary display after VDD disable failed: {err:#}"
                                    );
                                } else {
                                    slot_producer.clear();
                                    let idx = capturer.monitor_index();
                                    mon_cap.store(idx, Ordering::Relaxed);
                                    let rect = capturer.desktop_rect();
                                    last_published_rect = rect;
                                    *rect_cap.lock() = Some(rect);
                                    aether_input::warp_cursor_to_rect_center(rect);
                                    capturer.notify_cursor_warped();
                                    {
                                        let mut g = cfg_cap.lock();
                                        g.capture_epoch = g.capture_epoch.wrapping_add(1);
                                        g.force_keyframe = true;
                                    }
                                    last_cursor_pos = None;
                                    last_shape_hash = [0u8; 32];
                                    capturer.request_cursor_shape_refresh();
                                    let (w, h) = capturer.dimensions();
                                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                        text: format!("已删除虚拟第二屏，已切回屏幕 1 ({w}x{h})"),
                                    });
                                }
                            }
                            Err(err) => {
                                tracing::warn!("disable on-demand virtual display failed: {err}");
                                let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                    text: format!("删除虚拟第二屏失败: {err}"),
                                });
                            }
                        }
                    }
                }
                publish_topology(&capturer, &session_display);
            }
            if let Some(mode) = req_vdd_mode {
                let cur_dims = capturer.dimensions();
                // Resize STRICTLY the extended second virtual screen (never Screen 1, even if
                // Screen 1 is a borrowed/adopted MttVDD, physical monitor, or UU Remote display!).
                // Only true 0-monitor headless sessions (`HostDisplayPlan::CreateMtt`) allow
                // resizing their single headless primary virtual display.
                let target_vdd_dev = session_display.as_ref().and_then(|s| {
                    s.second_vdd_device_name()
                        .map(str::to_string)
                        .or_else(|| {
                            s.is_headless_single_vdd()
                                .then(|| s.owned_vdd_device_name().map(str::to_string))
                                .flatten()
                        })
                });
                let viewing_target_vdd = match (target_vdd_dev.as_deref(), capturer.device_name()) {
                    (Some(t), Some(c)) => t.eq_ignore_ascii_case(c),
                    _ => false,
                };
                if let Some(target_dev) = target_vdd_dev {
                    // Check the target device's ACTUAL live mode (never trust a stale cache if
                    // Windows defaulted Screen 2 to 1280x720 earlier!).
                    let live_target_dims = aether_vdd::display::current_mode(&target_dev)
                        .map(|(w, h, _)| (w, h));
                    let needs_apply = match live_target_dims {
                        Some((lw, lh)) => lw != mode.width || lh != mode.height,
                        None => {
                            last_applied_vdd_mode != Some(mode)
                                && (!viewing_target_vdd
                                    || cur_dims.0 != mode.width
                                    || cur_dims.1 != mode.height)
                        }
                    };
                    if needs_apply {
                        let res = session_display
                            .as_ref()
                            .map(|sess| sess.set_mode_on_device(Some(&target_dev), mode));
                        if let Some(res) = res {
                            match res {
                                Ok((dev_name, applied_mode)) => {
                                    last_applied_vdd_mode = Some(applied_mode);
                                    if let Some(ref sess) = session_display {
                                        let client_w = if viewer_max_w > 0 && viewer_max_w < 3840 {
                                            viewer_max_w.max(1920)
                                        } else {
                                            1920
                                        };
                                        let auto_dpi = aether_vdd::dpi::compute_auto_dpi_percent(
                                            applied_mode.width,
                                            client_w,
                                        );
                                        let _ =
                                            sess.set_dpi_on_device(Some(&dev_name), auto_dpi);
                                    }
                                    if viewing_target_vdd {
                                        for retry in 0..4 {
                                            std::thread::sleep(Duration::from_millis(if retry == 0 {
                                                200
                                            } else {
                                                140
                                            }));
                                            match capturer.switch_device(&dev_name) {
                                                Ok(()) => {
                                                    let (cw, ch) = capturer.dimensions();
                                                    if cw == applied_mode.width
                                                        && ch == applied_mode.height
                                                        || retry == 3
                                                    {
                                                        slot_producer.clear();
                                                        let target_idx = capturer.monitor_index();
                                                        mon_cap.store(target_idx, Ordering::Relaxed);
                                                        let rect = capturer.desktop_rect();
                                                        last_published_rect = rect;
                                                        *rect_cap.lock() = Some(rect);
                                                        aether_input::warp_cursor_to_rect_center(
                                                            rect,
                                                        );
                                                        capturer.notify_cursor_warped();
                                                        {
                                                            let mut g = cfg_cap.lock();
                                                            g.capture_epoch =
                                                                g.capture_epoch.wrapping_add(1);
                                                            g.force_keyframe = true;
                                                        }
                                                        last_cursor_pos = None;
                                                        last_shape_hash = [0u8; 32];
                                                        capturer.request_cursor_shape_refresh();
                                                        break;
                                                    }
                                                }
                                                Err(err) => {
                                                    if retry == 3 {
                                                        tracing::warn!(
                                                            "reopen DXGI after VDD resize failed: {err:#}"
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    publish_topology(&capturer, &session_display);
                                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                        text: format!("虚拟第二屏分辨率已切换至 {applied_mode}"),
                                    });
                                }
                                Err(err) => {
                                    tracing::warn!("VDD resolution change to {mode} failed: {err}");
                                }
                            }
                        }
                    }
                } else if (mode.width > cur_dims.0 || mode.height > cur_dims.1)
                    && last_notified_cap_mode != Some((mode.width, mode.height))
                {
                    last_notified_cap_mode = Some((mode.width, mode.height));
                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                        text: format!(
                            "当前屏幕为 {}x{} — 点击 [+ 虚拟屏] 可新建 {}x{} 扩展第二屏",
                            cur_dims.0, cur_dims.1, mode.width, mode.height
                        ),
                    });
                }
            }
            if let Some(dpi_req) = req_vdd_dpi {
                let target_vdd_dev = session_display.as_ref().and_then(|s| {
                    s.second_vdd_device_name()
                        .map(str::to_string)
                        .or_else(|| {
                            s.is_headless_single_vdd()
                                .then(|| s.owned_vdd_device_name().map(str::to_string))
                                .flatten()
                        })
                });
                if let Some(target_dev) = target_vdd_dev {
                    let target_pct = if dpi_req == 0 {
                        let host_w = aether_vdd::display::current_mode(&target_dev)
                            .map(|(w, _, _)| w)
                            .unwrap_or_else(|| capturer.dimensions().0);
                        let client_w = if viewer_max_w < 65_535 { viewer_max_w } else { host_w };
                        aether_vdd::dpi::compute_auto_dpi_percent(host_w, client_w)
                    } else {
                        aether_vdd::dpi::snap_dpi_percent(u32::from(dpi_req))
                    };
                    if let Some(ref sess) = session_display {
                        match sess.set_dpi_on_device(Some(&target_dev), target_pct) {
                            Ok(applied) => {
                                let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                    text: format!("虚拟第二屏 DPI 已设置为 {applied}%"),
                                });
                            }
                            Err(err) => {
                                tracing::warn!("VDD DPI change to {target_pct}% failed: {err}");
                            }
                        }
                    }
                }
            }
            if let Some(mon_idx) = switch_mon {
                let total = DesktopCapturer::monitor_count().max(1);
                let target = mon_idx % total;
                match capturer.switch_monitor(u32::from(target)) {
                    Ok(()) => {
                        slot_producer.clear();
                        let resolved_idx = capturer.monitor_index();
                        mon_cap.store(resolved_idx, Ordering::Relaxed);
                        let rect = capturer.desktop_rect();
                        last_published_rect = rect;
                        *rect_cap.lock() = Some(rect);
                        aether_input::warp_cursor_to_rect_center(rect);
                        capturer.notify_cursor_warped();
                        {
                            let mut g = cfg_cap.lock();
                            g.capture_epoch = g.capture_epoch.wrapping_add(1);
                            g.force_keyframe = true;
                        }
                        last_cursor_pos = None;
                        last_shape_hash = [0u8; 32];
                        capturer.request_cursor_shape_refresh();
                        publish_topology(&capturer, &session_display);
                        let (w, h) = capturer.dimensions();
                        let is_vdd = session_display
                            .as_ref()
                            .is_some_and(|s| s.is_device_second_vdd(capturer.device_name()));
                        let tag = if is_vdd { " [VDD]" } else { "" };
                        let text = format!("Monitor {}/{total}{tag} ({w}x{h})", target + 1);
                        let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice { text });
                    }
                    Err(err) => {
                        tracing::warn!("failed to switch to monitor {target}: {err:#}");
                        let text = format!("Monitor switch failed: {err}");
                        let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice { text });
                    }
                }
            }

            // Pause desktop capture while the Viewer is minimized, on an inactive background tab,
            // or covered by a full-window embedded terminal so Host GPU & bandwidth drop to 0%.
            if video_paused_cap.load(Ordering::Acquire) {
                wake_cap.wait_timeout(Duration::from_millis(80));
                continue;
            }

            // Coalesce intermediate 120Hz/240Hz DWM window-drag frames in DXGI hardware while the
            // encoder is still consuming the previous frame (<8 ms old): prevents `CopyResource` +
            // overflow `CreateTexture2D` calls from contending with `VideoProcessorBlt` / `oneVPL`
            // on the shared `ID3D11Device` & Intel UMA memory bus (`csc=15.8ms hw_submit=71.1ms`),
            // while NEVER dropping final resting frames because capture resumes immediately as soon
            // as `slot_producer` is consumed!
            if slot_producer.is_occupied()
                && last_pixel_store_at.elapsed() < Duration::from_millis(2)
            {
                wake_cap.wait_timeout(Duration::from_millis(1));
                continue;
            }

            // Non-blocking `AcquireNextFrame(0)` (`timeout_ms = 0`, Sunshine `display_base.cpp:320`):
            // DXGI holds an unfair critical-section lock on the `ID3D11Device` for the entire
            // duration of `AcquireNextFrame(timeout > 0)`. Because `DxgiCapturer`, `D3d11VideoConverter`,
            // and `AmfEncoder`/`VplEncoder`/`NvencEncoder` share one `ID3D11Device`, blocking 8 ms
            // inside DXGI held the lock 95-99% of the time during sporadic typing or window drags
            // (starving GPU CSC + hardware encode for 110-366 ms -> <10 FPS), whereas fast 60 Hz
            // video returned immediately! Polling with `0` and sleeping in user space keeps device
            // lock duty cycle below 0.3%.
            let cur_input_ms = last_input_cap.load(Ordering::Relaxed);
            if cur_input_ms > last_seen_input_ms {
                last_seen_input_ms = cur_input_ms;
                capturer.note_remote_input();
            }

            if force_cursor_cap.swap(false, Ordering::Relaxed) {
                known_shapes.clear();
                last_shape_hash = [0u8; 32];
                capturer.request_cursor_shape_refresh();
            }

            if force_capture_reacquire_cap.swap(false, Ordering::Relaxed) {
                // Re-acquire DXGI output duplication in-place on the SAME monitor index (the
                // exact code path used by a manual monitor switch): unconditionally drops and
                // recreates `IDXGIOutputDuplication` without any same-index short-circuit, and
                // resets all capture-side bookkeeping, while leaving the shared `ID3D11Device`
                // and the hardware encoder session untouched ("zero encoder teardown").
                #[cfg(target_os = "windows")]
                {
                    let cur_idx = capturer.monitor_index();
                    match capturer.switch_monitor(cur_idx) {
                        Ok(()) => tracing::info!(
                            "forced DXGI capture re-acquisition after viewer reported 0 decoded frames"
                        ),
                        Err(err) => tracing::warn!(
                            "forced DXGI capture re-acquisition after viewer 0-FPS report failed: {err:#}"
                        ),
                    }
                }
            }

            let wake_gen_before_poll = wake_cap.generation();
            // Windows DXGI uses non-blocking `timeout_ms = 0` so `AcquireNextFrame` never holds
            // the shared `ID3D11Device` critical section; macOS `SCStream` uses an event-driven
            // `Condvar` with zero encoder lock contention, so waiting up to 8 ms inside `poll_next`
            // delivers incoming frames in <0.1 ms instead of falling into an 8 ms blind poll sleep.
            let poll_timeout_ms: u32 = if cfg!(target_os = "macos") { 8 } else { 0 };
            stage_timer.enter("poll capture", Instant::now());
            let mut tick = match capturer.poll_next(poll_timeout_ms) {
                Ok(tick) => {
                    consecutive_poll_errors = 0;
                    capture_consecutive_errors_cap.store(0, Ordering::Relaxed);
                    capture_last_ok_us_cap.store(
                        idr_clock_epoch.elapsed().as_micros() as u64,
                        Ordering::Relaxed,
                    );
                    tick
                }
                Err(err) => {
                    if capturer.display_appears_powered_off() && !auto_vdd_fallback_attempted {
                        tracing::warn!(
                            "capture stream stopped ({err:#}); falling through to monitor-off virtual display takeover"
                        );
                        aether_capture::CaptureTick {
                            frame: None,
                            cursor: None,
                        }
                    } else {
                        consecutive_poll_errors = consecutive_poll_errors.saturating_add(1);
                        capture_consecutive_errors_cap
                            .store(consecutive_poll_errors, Ordering::Relaxed);
                        tracing::warn!(
                            "capture poll_next error ({consecutive_poll_errors}/25): {err:#}"
                        );
                        if consecutive_poll_errors >= 25 {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                }
            };
            if tick.frame.is_none() && tick.cursor.is_some() {
                // Drain up to 4 queued cursor-only ticks immediately so a ready DWM window-drag
                // desktop frame sitting behind a burst of mouse moves is captured on this tick.
                for _ in 0..4 {
                    let Ok(mut next_tick) = capturer.poll_next(0) else {
                        break;
                    };
                    if next_tick.frame.is_none() && next_tick.cursor.is_none() {
                        break;
                    }
                    if let Some(mut next_cur) = next_tick.cursor.take() {
                        if next_cur.shape.is_none() {
                            if let Some(prev_cur) = tick.cursor.as_mut() {
                                next_cur.shape = prev_cur.shape.take();
                            }
                        }
                        tick.cursor = Some(next_cur);
                    }
                    if next_tick.frame.is_some() {
                        tick.frame = next_tick.frame;
                        break;
                    }
                }
            }
            stage_timer.enter("other", Instant::now());

            if capturer.is_secure_desktop_blocked() {
                if !secure_desktop_notified {
                    secure_desktop_notified = true;
                    tracing::warn!(
                        "Windows capture blocked by Lock Screen / UAC Secure Desktop (non-SYSTEM host)"
                    );
                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                        text: "告警: 被控端处于 Windows 锁屏或 UAC 安全桌面，当前未以系统服务运行，无法采集或操作锁屏界面；请在被控端「设置」中启用开机自启/系统服务，或本地解锁后自动恢复".into(),
                    });
                }
            } else if secure_desktop_notified {
                secure_desktop_notified = false;
                let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                    text: "被控端已离开安全桌面，画面与操控已恢复".into(),
                });
            }

            if capturer.display_appears_powered_off() && !auto_vdd_fallback_attempted {
                auto_vdd_fallback_attempted = true;
                capturer.clear_display_powered_off_flag();
                let already_owned_vdd = session_display
                    .as_ref()
                    .is_some_and(|s| s.is_device_owned_vdd(capturer.device_name()));
                if !already_owned_vdd {
                    tracing::warn!(
                        "Captured display appears powered off or disconnected; attempting dynamic virtual display takeover"
                    );
                    let viewer_hint = (viewer_max_w >= 1280
                        && viewer_max_w <= 3840
                        && viewer_max_h >= 720
                        && viewer_max_h <= 2160)
                        .then(|| VddResolution::clamped(viewer_max_w, viewer_max_h, 60));
                    let fallback_profile =
                        aether_vdd::host::resolve_preferred_virtual_profile(viewer_hint.or(Some(init_mode)));
                    let fallback_mode = fallback_profile.resolution();
                    let takeover_res = if let Some(ref mut sess) = session_display {
                        sess.enable_headless_fallback_display(fallback_mode)
                    } else if let Some(existing) = aether_vdd::display::find_existing_virtual_display(
                        &aether_vdd::display::list_displays(),
                        capturer.device_name(),
                    )
                    .filter(|d| {
                        capturer
                            .device_name()
                            .is_none_or(|cur| !d.device_name.eq_ignore_ascii_case(cur))
                    }) {
                        Ok(existing.to_vdd_info())
                    } else if let Some(reused) =
                        aether_vdd::display::activate_existing_third_party_virtual_in_ccd(false)
                    {
                        Ok(reused)
                    } else {
                        match vdd_ctrl.acquire_session_display(true, fallback_mode) {
                            Ok(sess) => {
                                let dev = sess.device_name.clone().unwrap_or_default();
                                let (w, h, hz) = aether_vdd::display::current_mode(&dev)
                                    .unwrap_or((
                                        fallback_mode.width,
                                        fallback_mode.height,
                                        fallback_mode.refresh_hz,
                                    ));
                                session_display = Some(sess);
                                Ok(aether_vdd::VddDisplayInfo {
                                    device_name: dev,
                                    device_string: "Virtual Display Driver".into(),
                                    width: w,
                                    height: h,
                                    refresh_hz: hz.max(60),
                                    is_primary: true,
                                })
                            }
                            Err(err) => Err(err),
                        }
                    };
                    match takeover_res {
                        Ok(vdd_info) => {
                            let applied = VddResolution::clamped(
                                vdd_info.width,
                                vdd_info.height,
                                vdd_info.refresh_hz,
                            );
                            last_applied_vdd_mode = Some(applied);
                            for _ in 0..25 {
                                if DesktopCapturer::find_monitor_index_by_device_name(
                                    &vdd_info.device_name,
                                )
                                .is_some()
                                {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(100));
                            }
                            let mut switch_err = None;
                            for retry in 0..6 {
                                match capturer.switch_device(&vdd_info.device_name) {
                                    Ok(()) => {
                                        switch_err = None;
                                        break;
                                    }
                                    Err(e) => {
                                        switch_err = Some(e);
                                        if retry < 5 {
                                            std::thread::sleep(Duration::from_millis(120));
                                        }
                                    }
                                }
                            }
                            if let Some(err) = switch_err {
                                tracing::warn!(
                                    "dynamic VDD takeover created {} but DXGI switch failed: {err:#}",
                                    vdd_info.device_name
                                );
                                let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                    text: format!("告警: 已创建关屏虚拟屏但切换抓屏失败（{err}）"),
                                });
                            } else {
                                slot_producer.clear();
                                let idx = capturer.monitor_index();
                                mon_cap.store(idx, Ordering::Relaxed);
                                let rect = capturer.desktop_rect();
                                last_published_rect = rect;
                                *rect_cap.lock() = Some(rect);
                                aether_input::warp_cursor_to_rect_center(rect);
                                capturer.notify_cursor_warped();
                                {
                                    let mut g = cfg_cap.lock();
                                    g.capture_epoch = g.capture_epoch.wrapping_add(1);
                                    g.force_keyframe = true;
                                }
                                last_cursor_pos = None;
                                last_shape_hash = [0u8; 32];
                                capturer.request_cursor_shape_refresh();
                                let (mut w, mut h) = capturer.dimensions();
                                // If DXGI opened before WDDM flushed the new virtual display's
                                // verified 2K/4K mode (transiently reporting 640x480 / 800x600),
                                // re-open once after a brief settle so the stream matches full size.
                                if (w != vdd_info.width || h != vdd_info.height)
                                    && vdd_info.width >= 1024
                                    && vdd_info.height >= 720
                                {
                                    std::thread::sleep(Duration::from_millis(240));
                                    if capturer.switch_device(&vdd_info.device_name).is_ok() {
                                        slot_producer.clear();
                                        let idx2 = capturer.monitor_index();
                                        mon_cap.store(idx2, Ordering::Relaxed);
                                        let rect2 = capturer.desktop_rect();
                                        last_published_rect = rect2;
                                        *rect_cap.lock() = Some(rect2);
                                        aether_input::warp_cursor_to_rect_center(rect2);
                                        capturer.notify_cursor_warped();
                                        let mut g = cfg_cap.lock();
                                        g.capture_epoch = g.capture_epoch.wrapping_add(1);
                                        g.force_keyframe = true;
                                        (w, h) = capturer.dimensions();
                                    }
                                }
                                publish_topology(&capturer, &session_display);
                                let reused_existing = !session_display
                                    .as_ref()
                                    .is_some_and(|s| s.is_device_owned_vdd(Some(&vdd_info.device_name)));
                                if reused_existing {
                                    let label = if vdd_info.device_string.trim().is_empty() {
                                        vdd_info.device_name.as_str()
                                    } else {
                                        vdd_info.device_string.as_str()
                                    };
                                    tracing::info!(
                                        "Dynamic monitor-off fallback reused existing virtual display {} ({label}, {w}x{h})",
                                        vdd_info.device_name
                                    );
                                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                        text: format!(
                                            "检测到物理显示器已关闭，已直接复用现成虚拟屏 ({label} · {w}x{h})"
                                        ),
                                    });
                                } else {
                                    tracing::info!(
                                        "Dynamic monitor-off virtual display takeover succeeded on {} ({w}x{h} @ {}% DPI)",
                                        vdd_info.device_name,
                                        fallback_profile.dpi_percent
                                    );
                                    let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                        text: format!(
                                            "检测到被控端物理显示器已关闭，已自动切换至虚拟屏 ({w}x{h} · {}% 缩放)，断开后自动禁用还原",
                                            fallback_profile.dpi_percent
                                        ),
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "dynamic monitor-off virtual display takeover unavailable: {err}"
                            );
                            let msg = if cfg!(target_os = "windows") {
                                match aether_vdd::pnp::query_vdd_device_state() {
                                    aether_vdd::VddDeviceState::NotInstalled => {
                                        "告警: 被控端显示器已关闭/无信号且未安装虚拟屏驱动，请在被控端「设置 → 虚拟显示器驱动」一键离线安装后重试".to_string()
                                    }
                                    aether_vdd::VddDeviceState::InstalledDisabled
                                    | aether_vdd::VddDeviceState::InstalledEnabled => {
                                        if !aether_input::is_process_elevated() {
                                            "告警: 被控端显示器已关闭/无信号，虚拟屏驱动已安装但自动唤醒需要管理员权限或后台服务（请在被控端设置中启用系统服务）".to_string()
                                        } else if let Some(code) = aether_vdd::pnp::query_vdd_problem_code() {
                                            format!(
                                                "告警: 被控端虚拟屏驱动已安装但设备异常 (Code {code})，请在被控端设置中点击「重新安装 / 修复」（{err}）"
                                            )
                                        } else {
                                            format!(
                                                "告警: 被控端虚拟屏驱动已安装但自动接管失败，请重试连接（{err}）"
                                            )
                                        }
                                    }
                                }
                            } else {
                                format!("告警: 被控端显示器已关闭/无信号，自动虚拟屏接管失败（{err}）")
                            };
                            let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice { text: msg });
                        }
                    }
                }
            }

            let cur_reacquire_gen = capturer.reacquire_generation();
            if cur_reacquire_gen != last_reacquire_gen {
                last_reacquire_gen = cur_reacquire_gen;
                let cur_desk_gen = capturer.desktop_switch_generation();
                let desk_switched = cur_desk_gen != last_desktop_switch_gen;
                if desk_switched {
                    last_desktop_switch_gen = cur_desk_gen;
                }
                let new_dims = capturer.dimensions();
                // Force a fresh IDR keyframe when output dimensions changed OR Windows switched
                // desktops (`Default <-> Winlogon` UAC / Lock Screen at identical resolution),
                // while skipping IDR spikes on periodic 5s same-desktop virtual-display refreshes.
                if new_dims != last_reacquire_dims || desk_switched {
                    let dims_changed = new_dims != last_reacquire_dims;
                    last_reacquire_dims = new_dims;
                    cfg_cap.lock().force_keyframe = true;
                    reacquire_settle_until = Some(Instant::now() + Duration::from_millis(80));
                    if dims_changed {
                        publish_topology(&capturer, &session_display);
                    }
                }
            }
            let cur_rect = capturer.desktop_rect();
            if cur_rect != last_published_rect {
                last_published_rect = cur_rect;
                *rect_cap.lock() = Some(cur_rect);
                cfg_cap.lock().force_keyframe = true;
                publish_topology(&capturer, &session_display);
                last_topology_mon_count = DesktopCapturer::monitor_count().max(1);
            }
            if last_topology_check_at.elapsed() >= Duration::from_secs(1) {
                last_topology_check_at = Instant::now();
                let should_relinquish = session_display
                    .as_ref()
                    .is_some_and(SessionDisplay::should_relinquish_headless_vdd_to_physical);
                // When monitor-off MttVDD replaced a pre-existing "fake-online" HDMI physical
                // monitor (stayed `attached=true` while powered off), GDI attachment doesn't
                // change when the user presses its power button. Probe its DXGI scanout out-of-band
                // every 2.2s (isolated thread, zero capture/encoder lock contention) so powering on
                // a fake-online physical monitor STILL unloads MttVDD and restores Primary Screen 1!
                if !should_relinquish
                    && last_fake_online_probe_at.elapsed() >= Duration::from_millis(2200)
                {
                    let baseline_phys: Vec<String> = session_display
                        .as_ref()
                        .filter(|s| s.is_headless_single_vdd() && s.headless_takeover_settled())
                        .map(|s| s.baseline_attached_physical_devices().to_vec())
                        .unwrap_or_default();
                    if !baseline_phys.is_empty()
                        && !fake_online_probe_inflight.swap(true, Ordering::AcqRel)
                    {
                        last_fake_online_probe_at = Instant::now();
                        let inflight = fake_online_probe_inflight.clone();
                        let streak = fake_online_awake_streak.clone();
                        std::thread::spawn(move || {
                            let any_awake = baseline_phys.iter().any(|dev| {
                                aether_capture::probe_output_is_actively_presenting(dev)
                            });
                            if any_awake {
                                streak.fetch_add(1, Ordering::AcqRel);
                            } else {
                                streak.store(0, Ordering::Release);
                            }
                            inflight.store(false, Ordering::Release);
                        });
                    }
                }
                let fake_online_returned = session_display
                    .as_ref()
                    .is_some_and(|s| s.is_headless_single_vdd() && s.headless_takeover_settled())
                    && fake_online_awake_streak.load(Ordering::Acquire) >= 2;

                if should_relinquish {
                    phys_return_streak = phys_return_streak.saturating_add(1);
                } else {
                    phys_return_streak = 0;
                }

                if phys_return_streak >= 2 || fake_online_returned {
                    phys_return_streak = 0;
                    fake_online_awake_streak.store(0, Ordering::Release);
                    // Phase 1: Locate the live physical monitor FIRST (avoiding CCD contention
                    // while DXGI still holds MttVDD), switch capture onto it so all WDDM/DXGI
                    // handles on MttVDD are released, THEN disable MttVDD and promote the physical
                    // monitor strictly to Primary `(0, 0)` (Screen 1)!
                    let phys_dev_opt = aether_vdd::display::list_displays()
                        .into_iter()
                        .find(|d| {
                            d.attached
                                && d.width > 0
                                && d.height > 0
                                && d.owner == aether_vdd::DisplayOwner::Physical
                        })
                        .map(|d| d.device_name)
                        .or_else(aether_vdd::display::ensure_physical_display_active_and_primary);
                    if let Some(phys_dev) = phys_dev_opt {
                        for _ in 0..15 {
                            if DesktopCapturer::find_monitor_index_by_device_name(&phys_dev)
                                .is_some()
                            {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        let _ = capturer
                            .switch_device(&phys_dev)
                            .or_else(|_| capturer.switch_monitor(0));
                        slot_producer.clear();
                        // Give the encoder thread a brief moment to drop its last MttVDD VRAM texture.
                        std::thread::sleep(Duration::from_millis(180));
                        let relinquish_err = if let Some(ref mut sess) = session_display {
                            sess.finish_relinquish_headless_vdd(&phys_dev).err()
                        } else {
                            None
                        };
                        if let Some(ref err) = relinquish_err {
                            tracing::warn!(
                                "failed to unload monitor-off MttVDD after physical display {} returned: {err}",
                                phys_dev
                            );
                            let _ = aether_vdd::display::ensure_physical_primary_if_present();
                        }
                        // Phase 2: Re-verify the physical monitor is active & Primary `(0, 0)` now
                        // that MttVDD has been disabled/unloaded, then re-bind capture cleanly.
                        let final_phys =
                            aether_vdd::display::ensure_physical_display_active_and_primary()
                                .unwrap_or_else(|| phys_dev.clone());
                        for _ in 0..15 {
                            if DesktopCapturer::find_monitor_index_by_device_name(&final_phys)
                                .is_some()
                            {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        let _ = capturer
                            .switch_device(&final_phys)
                            .or_else(|_| capturer.switch_monitor(0));
                        slot_producer.clear();
                        last_applied_vdd_mode = None;
                        auto_vdd_fallback_attempted = false;
                        let idx = capturer.monitor_index();
                        mon_cap.store(idx, Ordering::Relaxed);
                        let rect = capturer.desktop_rect();
                        last_published_rect = rect;
                        *rect_cap.lock() = Some(rect);
                        aether_input::warp_cursor_to_rect_center(rect);
                        capturer.notify_cursor_warped();
                        {
                            let mut g = cfg_cap.lock();
                            g.capture_epoch = g.capture_epoch.wrapping_add(1);
                            g.force_keyframe = true;
                        }
                        last_cursor_pos = None;
                        last_shape_hash = [0u8; 32];
                        capturer.request_cursor_shape_refresh();
                        last_topology_mon_count = DesktopCapturer::monitor_count().max(1);
                        publish_topology(&capturer, &session_display);
                        let (w, h) = capturer.dimensions();
                        if let Some(err) = relinquish_err {
                            let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                text: format!(
                                    "检测到物理显示器已开启并已切回主屏 ({w}x{h})，但卸载虚拟屏失败（{err}）"
                                ),
                            });
                        } else {
                            tracing::info!(
                                "physical monitor {} turned ON; unloaded monitor-off virtual display and restored physical display as Screen 1 ({w}x{h})",
                                final_phys
                            );
                            let _ = cursor_ctrl_tx.send(ControlMessage::HostNotice {
                                text: format!(
                                    "检测到被控端物理显示器已开启，已自动卸载虚拟屏并切回物理显示器 ({w}x{h})"
                                ),
                            });
                        }
                    }
                } else {
                    if session_display.as_ref().is_some_and(SessionDisplay::has_second_vdd) {
                        let _ = aether_vdd::display::ensure_physical_primary_if_present();
                    }
                    // Run `DesktopCapturer::monitor_count()` off the capture thread so synchronous
                    // OS/compositor probes (e.g. Linux Niri `niri msg` subprocess or Wayland
                    // roundtrips) never stall live video capture.
                    if !mon_count_probe_inflight.swap(true, Ordering::AcqRel) {
                        let inflight = mon_count_probe_inflight.clone();
                        let out_cnt = mon_count_probe_result.clone();
                        std::thread::spawn(move || {
                            let cnt = DesktopCapturer::monitor_count().max(1);
                            out_cnt.store(cnt, Ordering::Release);
                            inflight.store(false, Ordering::Release);
                        });
                    }
                    let live_mon_count = mon_count_probe_result.load(Ordering::Acquire).max(1);
                    if live_mon_count != last_topology_mon_count {
                        last_topology_mon_count = live_mon_count;
                        publish_topology(&capturer, &session_display);
                    }
                }
            }

            let has_cursor_tick = tick.cursor.is_some();
            if let Some(cur) = tick.cursor {
                let (mon_w, mon_h) = capturer.dimensions();
                let nx = i32::from(normalize_cursor_coord(cur.x, mon_w));
                let ny = i32::from(normalize_cursor_coord(cur.y, mon_h));
                let force_hidden_refresh =
                    !cur.visible && last_cursor_dgram_at.elapsed() >= Duration::from_millis(240);
                if last_cursor_pos != Some((nx, ny, cur.visible)) || force_hidden_refresh {
                    last_cursor_pos = Some((nx, ny, cur.visible));
                    last_cursor_dgram_at = Instant::now();
                    cursor_pos_seq = cursor_pos_seq.wrapping_add(1).max(1);
                    let dgram = CursorPosDatagram {
                        seq: cursor_pos_seq,
                        x: nx,
                        y: ny,
                        visible: cur.visible,
                    }
                    .to_bytes();
                    // Phase 3 A3 stage 1-3 continuation, `AETHER_PATH_ARBITER=1` (default off):
                    // cursor is its own independent decision, deliberately not sharing any state
                    // with the video pacer's `fast_direct_path` (which lives in a different task
                    // entirely and is irrelevant here) -- it only reads the same shared
                    // `path_arbiter` snapshot through its own lock, same as before this flag
                    // existed, when the choice was purely "is fast path healthy right now",
                    // independent of whatever the video encode loop was doing. With the flag off,
                    // or before the arbiter has any decision yet, this is unchanged: always
                    // prefer fast path when it can send, fall back to QUIC otherwise.
                    let prefer_fastpath_cursor = !(aether_net::path_policy::path_arbiter_enabled()
                        && media_path_v2_granted)
                        || path_arbiter_cap.lock().as_ref().is_none_or(|a| {
                            a.current().transport == aether_net::path_policy::Transport::FastPath
                        });
                    stage_timer.enter("send cursor", Instant::now());
                    let sent_fp = prefer_fastpath_cursor
                        && udp_fp_cap
                            .lock()
                            .as_ref()
                            .is_some_and(|fp| fp.can_send_now() && fp.try_send_datagram(&dgram));
                    if !sent_fp {
                        let _ = conn_cap.send_datagram(dgram);
                    }
                    stage_timer.enter("other", Instant::now());
                }

                if let Some(shape) = cur.shape {
                    if shape.shape_hash != last_shape_hash {
                        last_shape_hash = shape.shape_hash;
                        if let Some(pos) = known_shapes.iter().position(|h| *h == shape.shape_hash)
                        {
                            known_shapes.remove(pos);
                            known_shapes.push_back(shape.shape_hash);
                            let _ = cursor_ctrl_tx.send(ControlMessage::CursorShapeSelect {
                                shape_hash: shape.shape_hash,
                            });
                        } else {
                            if known_shapes.len() >= CURSOR_SHAPE_CACHE_CAPACITY {
                                known_shapes.pop_front();
                            }
                            known_shapes.push_back(shape.shape_hash);
                            let _ = cursor_ctrl_tx.send(ControlMessage::CursorShape {
                                shape_hash: shape.shape_hash,
                                hotspot_x: shape.hotspot_x,
                                hotspot_y: shape.hotspot_y,
                                width: shape.width,
                                height: shape.height,
                                rgba_pixels: shape.rgba_pixels,
                            });
                        }
                    }
                }
            }

            if let Some(desktop) = tick.frame {
                // Skip transient 640x480 safe-mode frames during VDD mode-switch settle period
                // so the encoder does not thrash/corrupt while the virtual display stabilizes.
                let is_transient_vga = desktop.width == 640
                    && desktop.height == 480
                    && last_applied_vdd_mode.is_some_and(|m| m.width >= 1024);
                let settling = reacquire_settle_until
                    .is_some_and(|until| Instant::now() < until);
                if is_transient_vga && settling {
                    continue;
                }
                if !settling {
                    reacquire_settle_until = None;
                }
                last_pixel_store_at = Instant::now();
                stage_timer.enter("store frame", Instant::now());
                slot_producer.store(desktop);
                stage_timer.enter("other", Instant::now());
            } else if cfg!(target_os = "windows") {
                // Sleep completely outside DXGI `AcquireNextFrame` with ZERO `ID3D11Device` lock held:
                // 1 ms during active interaction, or 8 ms low-power wait when idle that wakes in
                // <15 us via `wake_cap` the instant a remote click, keystroke, or drag arrives!
                // Passing `wake_gen_before_poll` prevents losing notifications fired during `poll_next`.
                let last_in = last_input_cap.load(Ordering::Relaxed);
                let now_ms = session_input_epoch.elapsed().as_millis() as u64;
                let input_active = last_in > 0 && now_ms.saturating_sub(last_in) <= 1_500;
                // Phase 2.1 (01-W1): a 60 Hz video/animation/scroll frame arriving with no input
                // at all (watching playback, a passive screen-share) used to always fall into the
                // 8 ms low-power branch below -- unsynchronized with the ~16.6 ms frame cadence,
                // so the DXGI-ready-to-discovered delay averaged ~+4-4.5 ms (p99 ~+8-9 ms) on top
                // of whatever DWM/VBlank already costs. `last_pixel_store_at` (already tracked for
                // the backpressure check above) doubles as "motion is actively ongoing": within
                // ~300 ms of the last real stored frame, keep the tight 1 ms poll even without
                // input, and only fall back to the lazy 8 ms wait once the desktop has genuinely
                // settled.
                let recently_moving = last_pixel_store_at.elapsed() < Duration::from_millis(300);
                wake_cap.wait_since_timeout(
                    wake_gen_before_poll,
                    Duration::from_millis(if input_active || has_cursor_tick || recently_moving {
                        1
                    } else {
                        8
                    }),
                );
            }
        }
        stop_cap.store(true, Ordering::Relaxed);
        // Explicitly release DXGI OutputDuplication + any queued GPU texture BEFORE returning
        // `session_display` so `serve_host_session` can disable MttVDD AFTER `enc_handle` exits
        // with zero open WDDM/D3D11 handles (preventing pnputil exit code 3010 reboot-required).
        slot_producer.clear();
        drop(capturer);
        session_display
    });

    // 3b. Decoupled Stage-2 (Pure GPU CSC + Hardware Encode) -> Stage-3 (RS-FEC + Micro-Paced
    //     Network Sender). Moving CPU Reed-Solomon GF(2^8) packetization and UDP chunk pacing off
    //     the GPU encoder thread keeps VCN/NVENC/oneVPL continuously fed (~85-95%+ Video Encode
    //     utilization at 4K 30/60 FPS) instead of idling 15-35 ms per frame during network sleeps!
    struct EncodedSendJob {
        seq: u32,
        encoded: aether_codec::EncodedVideoFrame,
        fec_ratio: f32,
        ts_us: u32,
        is_synthetic: bool,
        min_interval: Duration,
        target_bitrate_kbps: u32,
        active_tier: NetworkTier,
        highest_acked_seq: u32,
        low_rtt_direct: bool,
        fast_direct_path: bool,
        path_rtt: Duration,
    }

    let (pacer_tx, pacer_rx) = std::sync::mpsc::sync_channel::<EncodedSendJob>(2);
    let pacer_queued = Arc::new(AtomicU32::new(0));
    let pacer_pending_bytes = Arc::new(AtomicU64::new(0));
    let pacer_dropped = Arc::new(AtomicBool::new(false));
    let pacer_drop_count = Arc::new(AtomicU64::new(0));

    let stop_pacer = stop_flag.clone();
    let conn_pacer = conn.clone();
    let udp_fp_pacer = udp_fastpath.clone();
    let nack_cache_pacer = retransmit_cache.clone();
    let tx_delivery_pacer = tx_delivery;
    let sent_times_pacer = frame_sent_times.clone();
    let sent_times_enc = frame_sent_times;
    let last_idr_seq_pacer = last_idr_sent_seq.clone();
    let last_idr_us_pacer = last_idr_sent_us.clone();
    let keyframe_arbiter_pacer = keyframe_arbiter.clone();
    // Phase 3 T3: `Instant` is `Copy`, so this is an independent copy, not a shared handle -- fine
    // here since we only ever read elapsed time from it.
    let accept_at_pacer = accept_at;
    let pacer_queued_rx = pacer_queued.clone();
    let pacer_pending_bytes_rx = pacer_pending_bytes.clone();
    let pacer_dropped_rx = pacer_dropped.clone();
    let pacer_drop_count_rx = pacer_drop_count.clone();
    let pacer_handle = std::thread::Builder::new()
        .name("aether-video-pacer".into())
        .spawn(move || {
            let _mmcss = MmcssGuard::games();
            let pacer_waiter = PreciseWaiter::new();
            let mut host_dump = aether_codec::dump::BitstreamDump::from_env("host");
            let mut last_drop_warn = Instant::now() - Duration::from_secs(10);
            // Phase 3 T3: logged once, the first time this session actually sends a keyframe.
            let mut first_idr_sent_logged = false;

            loop {
                if stop_pacer.load(Ordering::Relaxed) || conn_pacer.close_reason().is_some() {
                    break;
                }
                let job = match pacer_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(j) => j,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                };
                let job_payload_bytes = job.encoded.payload.len() as u64;

                let mut frame_dropped = false;
                let is_relay_tier = matches!(
                    job.active_tier,
                    NetworkTier::Tier4XdpRelay | NetworkTier::Tier5PublicRelay
                );
                let eff_fec_ratio = compute_effective_fec_ratio(
                    job.fec_ratio,
                    job.encoded.is_keyframe,
                    job.low_rtt_direct,
                    job.fast_direct_path,
                    job.path_rtt,
                    job.active_tier,
                );
                let high_loss_mode = eff_fec_ratio >= 0.35 && !job.low_rtt_direct;
                let active_udp_fp = udp_fp_pacer
                    .lock()
                    .as_ref()
                    // Phase 3 L1 (05-phase3-design doc §3.3 "新障碍1" / task 2-0): `can_send_now()`
                    // mirrors the batch-send path's own short adaptive-silence threshold, unlike
                    // `is_ready()`'s longer display/health window -- see its doc comment on
                    // `UdpFastPath`. Using `is_ready()` here let `active_udp_fp` stay `Some` for
                    // up to ~500ms in pure-direct mode after the direct route had already gone too
                    // stale for `try_send_datagrams_batch` to find a target, during which
                    // `send_frame` below would exhaust its retries and drop the whole frame
                    // instead of falling back to QUIC.
                    .filter(|fp| fp.can_send_now() && (!job.fast_direct_path || fp.is_direct_active()))
                    .cloned();
                // UdpFastPath's route size (1400B LAN / 1340B IPv4 / 1180B IPv6-VPN) has no path
                // MTU discovery, so never exceed what QUIC has validated (as v0.2.165 did):
                // tunnels and mobile links below ~1450B would fragment or drop it.
                let quic_mtu = conn_pacer.max_datagram_size().unwrap_or(1200);
                let raw_mtu = match active_udp_fp {
                    Some(ref fp) => fp.recommended_max_payload().min(quic_mtu),
                    None => quic_mtu,
                };
                // Under heavy cross-ISP packet loss, cap datagram MTU at 1050 B to avoid PPPoE /
                // GRE / IPv6 path-MTU fragmentation drops while keeping RS shard counts tight.
                let max_dgram = if high_loss_mode {
                    raw_mtu.min(1050)
                } else {
                    raw_mtu
                };
                if let Some(dump) = host_dump.as_mut() {
                    dump.write_packet(&job.encoded.payload);
                }
                if let Ok(datagrams) = packetize_frame_with_fec(
                    &job.encoded.payload,
                    1,
                    job.seq,
                    job.ts_us,
                    job.encoded.is_keyframe,
                    job.encoded.is_yuv444,
                    job.is_synthetic,
                    max_dgram,
                    eff_fec_ratio,
                ) {
                    nack_cache_pacer.lock().insert(job.seq, &datagrams);
                    let total_dgram_bytes: usize = datagrams.iter().map(|d| d.len()).sum();

                    const CURSOR_INPUT_DGRAM_RESERVE_BYTES: usize = 128 * 1024;
                    let send_frame = |dgrams: &[bytes::Bytes]| -> bool {
                        let mut remaining = dgrams;
                        if let Some(ref fp) = active_udp_fp {
                            let mut retries = 0u32;
                            while !remaining.is_empty() {
                                let n = fp.try_send_datagrams_batch(remaining);
                                if n > 0 {
                                    remaining = &remaining[n..];
                                    retries = 0;
                                } else {
                                    retries += 1;
                                    if retries >= 3 {
                                        // Phase 3 L1 (05-phase3-design doc §3.3 task 2-0): give up
                                        // on the fast path for this frame's remaining shards and
                                        // fall back to QUIC below instead of silently dropping the
                                        // whole frame. Reaching this despite the `can_send_now()`
                                        // filter above means the route went silent in the
                                        // microseconds since that filter ran, or hit a transient
                                        // OS-level send failure unrelated to route staleness.
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_micros(150));
                                }
                            }
                            if remaining.is_empty() {
                                return true;
                            }
                        }
                        for dgram in remaining {
                            if conn_pacer.datagram_send_buffer_space()
                                < dgram.len().saturating_add(CURSOR_INPUT_DGRAM_RESERVE_BYTES)
                            {
                                return false;
                            }
                            if let Err(err) = conn_pacer.send_datagram(dgram.clone()) {
                                tracing::debug!("video datagram send failed: {err:#}");
                                return false;
                            }
                        }
                        true
                    };

                    let wan_chunk = if high_loss_mode {
                        // Micro-burst pacing (2-4 packets/burst) spreads shards smoothly across
                        // the frame interval so Gilbert-Elliott burst drops & ISP token-bucket
                        // policers cannot wipe out large consecutive runs of a single frame.
                        ((u64::from(job.target_bitrate_kbps) * 125 / 1_000) / 1_050)
                            .clamp(2, 4) as usize
                    } else {
                        ((u64::from(job.target_bitrate_kbps) * 125 / 1_000) / 1_150)
                            .clamp(2, 12) as usize
                    };
                    // A frame this large is a full-screen refresh: spread it at the target bitrate, or
                    // it outruns the relay's or ISP's queue and loses shards.
                    let big_frame = !job.encoded.is_keyframe && total_dgram_bytes > 512 * 1024;
                    let pace_params =
                        if big_frame && !job.low_rtt_direct {
                            Some((wan_chunk.min(12), Duration::from_millis(120)))
                        } else if job.encoded.is_keyframe && !job.low_rtt_direct && datagrams.len() > 8 {
                            if high_loss_mode {
                                Some((wan_chunk, Duration::from_millis(75)))
                            } else if active_udp_fp.is_some() {
                                Some((wan_chunk.min(12), Duration::from_millis(55)))
                            } else {
                                Some((wan_chunk.min(8), Duration::from_millis(85)))
                            }
                        } else if high_loss_mode && datagrams.len() > 6 {
                            let max_p_pace = (job.min_interval * 7 / 10)
                                .clamp(Duration::from_millis(5), Duration::from_millis(18));
                            Some((wan_chunk, max_p_pace))
                        } else if active_udp_fp.is_some()
                            && !job.low_rtt_direct
                            && datagrams.len() > 18
                        {
                            let max_p_pace = (job.min_interval * 3 / 4)
                                .clamp(Duration::from_millis(3), Duration::from_millis(12));
                            Some((wan_chunk.min(10), max_p_pace))
                        } else if active_udp_fp.is_none()
                            && !job.low_rtt_direct
                            && datagrams.len() > 14
                        {
                            let max_p_pace = (job.min_interval * 3 / 4)
                                .clamp(Duration::from_millis(4), Duration::from_millis(16));
                            Some((wan_chunk.min(8), max_p_pace))
                        } else if job.low_rtt_direct
                            && job.encoded.is_keyframe
                            && total_dgram_bytes > 131_072
                        {
                            Some((16usize, Duration::from_millis(8)))
                        } else {
                            None
                        };

                    let quic_buf_blocked = active_udp_fp.is_none()
                        && conn_pacer.datagram_send_buffer_space()
                            < total_dgram_bytes.saturating_add(CURSOR_INPUT_DGRAM_RESERVE_BYTES);
                    if quic_buf_blocked {
                        frame_dropped = true;
                    } else if let Some((chunk_size, max_pace)) = pace_params {
                        let bitrate_bps = u64::from(job.target_bitrate_kbps) * 1_000;
                        let eff_rate_bps = if job.encoded.is_keyframe {
                            if job.active_tier == NetworkTier::Tier5PublicRelay {
                                if job.highest_acked_seq == 0 {
                                    bitrate_bps.min(6_000_000).max(1_800_000)
                                } else {
                                    bitrate_bps.max(1_800_000)
                                }
                            } else if is_relay_tier {
                                if job.highest_acked_seq == 0 {
                                    bitrate_bps.min(24_000_000).max(6_000_000)
                                } else {
                                    bitrate_bps.max(4_000_000)
                                }
                            } else {
                                (bitrate_bps.saturating_mul(5) / 4).max(3_000_000)
                            }
                        } else if job.low_rtt_direct {
                            (bitrate_bps.saturating_mul(5) / 4).max(3_000_000)
                        } else {
                            (bitrate_bps.saturating_mul(21) / 20).max(2_500_000)
                        };
                        let raw_udp_floor = if active_udp_fp.is_some() {
                            let chunks_est = datagrams.len().div_ceil(chunk_size) as u64;
                            Duration::from_micros(chunks_est.saturating_mul(160))
                        } else {
                            Duration::ZERO
                        };
                        let raw_window = Duration::from_secs_f64(
                            (total_dgram_bytes as f64 * 8.0) / (eff_rate_bps as f64),
                        )
                        .max(raw_udp_floor);
                        let pace_window = if job.encoded.is_keyframe || big_frame {
                            raw_window.min(max_pace)
                        } else {
                            raw_window.min(job.min_interval).min(max_pace)
                        };
                        let num_chunks = datagrams.len().div_ceil(chunk_size).max(1) as u32;
                        let step = pace_window / num_chunks;
                        let burst_start = Instant::now();
                        for (idx, chunk) in datagrams.chunks(chunk_size).enumerate() {
                            if idx > 0 && !step.is_zero() {
                                let target_at = burst_start + step * (idx as u32);
                                pacer_waiter.sleep_until(target_at);
                            }
                            if !send_frame(chunk) {
                                frame_dropped = true;
                                break;
                            }
                        }
                    } else if !send_frame(&datagrams) {
                        frame_dropped = true;
                    }
                } else {
                    frame_dropped = true;
                }

                if !frame_dropped {
                    let sent_now = Instant::now();
                    if job.encoded.is_keyframe {
                        last_idr_seq_pacer.store(job.seq, Ordering::Relaxed);
                        last_idr_us_pacer.store(
                            idr_clock_epoch.elapsed().as_micros() as u64,
                            Ordering::Relaxed,
                        );
                        if !first_idr_sent_logged {
                            first_idr_sent_logged = true;
                            tracing::info!(
                                target: "aether_host::handshake_timing",
                                accept_to_first_idr_sent_ms =
                                    accept_at_pacer.elapsed().as_millis() as u64,
                                bytes = job.encoded.payload.len() as u32,
                                "handshake timing: first video keyframe sent"
                            );
                        }
                        // Phase 3 T2: deadline formula from 06-phase3-design doc §3.2, using
                        // this job's own measured path RTT and send-side delivery rate (the
                        // pacer thread has no access to `ctrl_task`'s ACK-confirmed estimate;
                        // falling back to the live target bitrate when the send-rate estimate
                        // has no samples yet matches the design doc's own fallback rule).
                        let delivery_bytes_per_sec = tx_delivery_pacer
                            .lock()
                            .kbps(sent_now)
                            .unwrap_or(job.target_bitrate_kbps)
                            as u64
                            * 125;
                        keyframe_arbiter_pacer.lock().on_keyframe_sent(
                            sent_now,
                            job.seq,
                            job.path_rtt,
                            delivery_bytes_per_sec,
                            job.path_rtt.saturating_mul(2),
                        );
                    }
                    let payload_bytes = job.encoded.payload.len() as u32;
                    tx_delivery_pacer.lock().on_acked(sent_now, payload_bytes);
                    let mut times = sent_times_pacer.lock();
                    if times.len() >= 64 {
                        times.pop_front();
                    }
                    times.push_back((job.seq, sent_now, payload_bytes));
                } else {
                    let drops = pacer_drop_count_rx.fetch_add(1, Ordering::Relaxed) + 1;
                    pacer_dropped_rx.store(true, Ordering::Release);
                    if last_drop_warn.elapsed() >= Duration::from_secs(2) {
                        last_drop_warn = Instant::now();
                        tracing::warn!(
                            "dropped {drops} video frame(s): send buffer full; flushed async P-frames & forced IDR"
                        );
                    }
                }
                pacer_queued_rx.fetch_sub(1, Ordering::Release);
                pacer_pending_bytes_rx.fetch_sub(job_payload_bytes, Ordering::Release);
            }
        })
        .expect("spawn aether-video-pacer thread");

    let stop_enc = stop_flag.clone();
    let sender_backlog = sender_backlogged.clone();
    let saturated_enc = link_saturated_hint;
    let ctrl_tx_fallback = ctrl_tx.clone();
    let conn_enc = conn.clone();
    let udp_fp_enc = udp_fastpath.clone();
    let live_loss_enc = live_loss_permille.clone();
    let rt_enc = tokio::runtime::Handle::current();
    let notice_enc = on_notice.clone();
    let hw_yuv444_enc = hw_yuv444_state.clone();
    let keyframe_arbiter_enc = keyframe_arbiter.clone();
    let path_arbiter_enc = path_arbiter.clone();
    let path_switch_count_enc = path_switch_count.clone();
    let path_switch_triggered_idr_count_enc = path_switch_triggered_idr_count.clone();
    let last_path_switch_us_enc = last_path_switch_us.clone();
    let privacy_enc = privacy_shield.clone();
    let _ = last_user_input_ms;
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();

    let enc_handle = std::thread::spawn(move || {
        let _mmcss = MmcssGuard::games();
        let result = (|| -> anyhow::Result<()> {
            let (init_w, init_h) = DesktopCapturer::primary_screen_dimensions();
            let mut encoder = ScreenEncoder::new(init_w, init_h, false);
            let mut reported_backend = String::new();
            let mut frame_seq = 1u32;
            let mut last_frame_sent = Instant::now();
            // Absolute-deadline frame pacing. Measuring the interval from the previous encode
            // completion accumulates capture+encode time into the period, so a 60fps target
            // actually ran at ~46-51fps and DXGI frames were repeatedly overwritten.
            let mut next_due = Instant::now();
            let mut last_desktop_frame: Option<CapturedDesktopFrame> = None;
            let mut applied_av1 = false;
            let mut applied_hevc = false;
            let mut applied_force_openh264 = false;
            let mut applied_max_output: (u32, u32) = (0, 0);
            let mut pending_static_idr_companion = false;
            let mut last_reported_codec_tier: Option<CodecTier> = None;
            let mut motion_burst_frames: u32 = 0;
            let mut had_motion_burst = false;
            let mut last_motion_at = Instant::now();
            let mut last_ts_us: u32 = 0;
            // Phase 3 L4: rate-limits the "IR unsupported -> full IDR" fallback below, separate
            // from (and much longer than) the PLI path's own RTT-based anti-storm cooldown.
            let mut last_ir_fallback_idr_at = Instant::now() - Duration::from_secs(5);
            let enc_epoch = Instant::now();
            let mut encode_latency_ewma_us: u32 = 0;
            let mut encoded_count: u32 = 0;
            let mut total_encoded_frames: u64 = 0;
            let mut live_encode_calls: u64 = 0;
            let mut last_telemetry_at = Instant::now();
            let mut backlog_active = false;
            let mut backlog_events: u32 = 0;
            // When the local queue first went over budget in the current episode, and when it
            // last stayed comfortably below half-budget (prevents sawtooth 1ms clear resets).
            let mut backlog_since: Option<Instant> = None;
            let mut backlog_clear_since: Option<Instant> = None;
            let mut last_pacer_drop_idr_at: Option<Instant> = None;
            // Standing-queue drain mode (see DRAIN_ENTER_US).
            let mut draining = false;
            // While set and in the future, the encoder's QP ceiling is released so it can obey a
            // reduced bitrate on a congested link.
            let mut qp_cap_released_until: Option<Instant> = None;
            let mut host_pipeline_ewma_us: u32 = 0;
            let mut pending_capture_ts: VecDeque<Instant> = VecDeque::with_capacity(4);
            let mut udp_fp_was_active = false;
            let mut hw_fps_cap: u8 = 60;
            let mut last_hw_fps_step_at = Instant::now();
            let mut held_async_encoded: Option<aether_codec::EncodedVideoFrame> = None;
            let enc_waiter = PreciseWaiter::new();
            let mut cached_enc_path_stats: Option<aether_net::ActivePathStats> = None;
            let mut cached_enc_relay_rtt: Option<Duration> = None;
            let mut last_enc_path_stats_at: Option<Instant> = None;
            let mut last_encoded_epoch: u32 = 1;
            let mut was_video_paused = false;
            #[cfg(target_os = "windows")]
            let mut checked_yuv444_dev_gen: u64 = 0;
            #[cfg(target_os = "windows")]
            let mut last_encoded_device_gen: u64 = 0;

            // Live values for the HUD label (plain atomics: this closure is called from places where
            // the shared-state lock may already be held).
            let hud_target_kbps = AtomicU32::new(0);
            let hud_queue_ms = AtomicU32::new(0);
            let hud_qp_released = AtomicBool::new(false);
            let last_frame_sent_ms = std::sync::atomic::AtomicU64::new(0);
            let telemetry_inflight = Arc::new(AtomicBool::new(false));

            let maybe_send_telemetry = |last_telemetry_at: &mut Instant,
                                        encoded_count: &mut u32,
                                        encode_latency_ewma_us: u32,
                                        local_drop_count: u64,
                                        backlog_events: u32,
                                        host_pipeline_ewma_us: u32,
                                        reported_backend: &str| {
                if last_telemetry_at.elapsed() < Duration::from_secs(1) {
                    return;
                }
                let now_ms = (enc_epoch.elapsed().as_millis() as u64).max(1);
                let prev_sent_ms = last_frame_sent_ms.load(Ordering::Relaxed);
                let idle_stalled = *encoded_count == 0
                    && (prev_sent_ms == 0 || now_ms.saturating_sub(prev_sent_ms) >= 3_000);
                // The HUD shows the live ABR target and the host-measured queue on the path in front of
                // the encoder name (the window title is cut off at the end), so a slow or bloated link
                // is visible without log access.
                let status = format!(
                    "cap {:.1}M q{}ms",
                    f64::from(hud_target_kbps.load(Ordering::Relaxed)) / 1000.0,
                    hud_queue_ms.load(Ordering::Relaxed)
                );
                let encoder_label = if reported_backend.is_empty() {
                    status
                } else {
                    format!("{status} | {reported_backend}")
                };
                let enc_lat_us = if idle_stalled { 0 } else { encode_latency_ewma_us };
                let enc_fps_u16 = (*encoded_count).min(u32::from(u16::MAX)) as u16;
                crate::diagnostics::update_host_telemetry(&encoder_label, enc_lat_us, enc_fps_u16, "");
                // Phase-0 observability: surface the already-computed per-second encode latency,
                // capture->encode-submit pipeline latency, target bitrate, and queue depth into
                // the log file (previously only visible in the in-process `DiagnosticTelemetry`
                // cell, lost once the session ends). Note `host_pipeline_us` is measured from
                // `captured_at` (after `AcquireNextFrame` returns on Windows), so it does NOT yet
                // include the capture-side idle-poll wait; see investigation 01-capture-encode.md
                // finding W1 for the separate `capture_wait_us` metric still to be added.
                //
                // Phase 3 T1/T2: session-level path-switch counters (05-phase3-design doc §2.10
                // stage 1-0, simplified per the declaration comment above) and the shadow
                // keyframe arbiter's counters (06-phase3-design doc §4 stage A) ride along on
                // this same 1Hz line instead of a separate log target, since both are cheap,
                // low-cardinality summaries meant to be eyeballed next to the existing pipeline
                // numbers rather than queried independently.
                let last_switch_us = last_path_switch_us_enc.load(Ordering::Relaxed);
                let dwell_since_switch_ms = if last_switch_us == 0 {
                    None
                } else {
                    Some((idr_clock_epoch.elapsed().as_micros() as u64).saturating_sub(last_switch_us) / 1000)
                };
                let kf_counters = keyframe_arbiter_enc.lock().counters();
                tracing::info!(
                    target: "aether_host::telemetry",
                    encode_latency_us = enc_lat_us,
                    encoded_fps = enc_fps_u16,
                    host_pipeline_us = if idle_stalled { 0 } else { host_pipeline_ewma_us },
                    target_kbps = hud_target_kbps.load(Ordering::Relaxed),
                    queue_ms = hud_queue_ms.load(Ordering::Relaxed),
                    loss_permille = live_loss_enc.load(Ordering::Relaxed),
                    qp_released = hud_qp_released.load(Ordering::Relaxed),
                    local_drops = local_drop_count,
                    backlog_events,
                    encoder = %reported_backend,
                    path_switch_count = path_switch_count_enc.load(Ordering::Relaxed),
                    path_switch_triggered_idr_count =
                        path_switch_triggered_idr_count_enc.load(Ordering::Relaxed),
                    dwell_since_last_switch_ms = ?dwell_since_switch_ms,
                    kf_emitted_total = kf_counters.emitted_total,
                    kf_emitted_bytes_total = kf_counters.emitted_bytes_total,
                    kf_requests_by_reason = ?kf_counters.requests_by_reason,
                    kf_suppressed_by_reason = ?kf_counters.suppressed_by_reason,
                    kf_resolutions = ?kf_counters.resolutions,
                    kf_arbiter_enabled = keyframe_arbiter_enabled(),
                    "host pipeline telemetry"
                );
                if privacy_enc.lock().take_emergency_unlocked() {
                    let tx_unlock = ctrl_tx_fallback.clone();
                    rt_enc.spawn(async move {
                        let _ = aether_net::write_control_msg_locked_bounded(
                            &tx_unlock,
                            &ControlMessage::ReportPrivacyState {
                                privacy_screen: false,
                                local_input_blocked: false,
                                supported: true,
                                reason: "被控端本地触发紧急解锁（Ctrl+Alt+Shift+End），已恢复显示与输入"
                                    .to_string(),
                            },
                            Duration::from_millis(1200),
                            Duration::from_millis(2500),
                        )
                        .await;
                    });
                }
                let msg = ControlMessage::HostTelemetry {
                    encode_latency_us: enc_lat_us,
                    encoded_fps: enc_fps_u16,
                    local_drops: (local_drop_count + u64::from(backlog_events))
                        .min(u64::from(u32::MAX)) as u32,
                    host_pipeline_us: if idle_stalled { 0 } else { host_pipeline_ewma_us },
                    encoder_label,
                };
                *encoded_count = 0;
                *last_telemetry_at = Instant::now();
                // Non-blocking async dispatch: NEVER call `rt_enc.block_on` on the real-time GPU
                // encoder OS thread, or a single TCP :3340 stall freezes video encoding for seconds!
                if !telemetry_inflight.swap(true, Ordering::AcqRel) {
                    let tx = ctrl_tx_fallback.clone();
                    let inflight = telemetry_inflight.clone();
                    rt_enc.spawn(async move {
                        if let Ok(mut guard) = tx.try_lock() {
                            let _ = aether_net::write_control_msg_bounded(
                                &mut guard,
                                &msg,
                                Duration::from_millis(2500),
                            )
                            .await;
                        }
                        inflight.store(false, Ordering::Release);
                    });
                }
            };

            let mut stage_timer = StageTimer::new(Instant::now());
            while !stop_enc.load(Ordering::Relaxed) && conn_enc.close_reason().is_none() {
                // Liveness for `RequestVideoPipelineRestart`. Must stay ahead of every `continue`
                // below so an idle, paused or backpressured encoder never looks hung.
                encoder_heartbeat_us_enc.store(
                    idr_clock_epoch.elapsed().as_micros() as u64,
                    Ordering::Relaxed,
                );
                if let Some((total, stage, spent)) =
                    stage_timer.restart(Instant::now(), STALL_REPORT)
                {
                    tracing::warn!(
                        "video encoder loop iteration took {} ms, {} ms of it in {stage}{}",
                        total.as_millis(),
                        spent.as_millis(),
                        crate::host_power::pressure_note()
                    );
                }
                if video_paused_enc.load(Ordering::Acquire) {
                    was_video_paused = true;
                    held_async_encoded = None;
                    pending_capture_ts.clear();
                    maybe_send_telemetry(
                        &mut last_telemetry_at,
                        &mut encoded_count,
                        encode_latency_ewma_us,
                        pacer_drop_count.load(Ordering::Relaxed),
                        backlog_events,
                        host_pipeline_ewma_us,
                        &reported_backend,
                    );
                    stage_timer.enter("sleep", Instant::now());
                    std::thread::sleep(Duration::from_millis(40));
                    next_due = Instant::now();
                    last_frame_sent = Instant::now();
                    continue;
                }
                if was_video_paused {
                    was_video_paused = false;
                    let mut g = shared_cfg.lock();
                    g.force_keyframe = true;
                    g.last_ack_at = Instant::now();
                    next_due = Instant::now();
                    last_frame_sent = Instant::now();
                }
                if pacer_dropped.swap(false, Ordering::Acquire) {
                    held_async_encoded = None;
                    pending_capture_ts.clear();
                    encoder.on_frame_dropped();
                    sender_backlog.store(true, Ordering::Relaxed);
                    qp_cap_released_until = Some(Instant::now() + Duration::from_millis(1200));
                    if last_pacer_drop_idr_at
                        .is_none_or(|t| t.elapsed() >= Duration::from_millis(250))
                    {
                        last_pacer_drop_idr_at = Some(Instant::now());
                        shared_cfg.lock().force_keyframe = true;
                    }
                }
                let local_drop_count = pacer_drop_count.load(Ordering::Relaxed);
                let state_snap = *shared_cfg.lock();
                let (active_enc_w, _active_enc_h) = {
                    let (ew, eh) = encoder.encoded_dims();
                    if ew > 0 && eh > 0 {
                        (ew, eh)
                    } else {
                        (
                            init_w.min(state_snap.max_output.0),
                            init_h.min(state_snap.max_output.1),
                        )
                    }
                };
                // Single-pipe Intel UHD / Iris Xe PAK CABAC throughput stalls near 100 Mbps, whereas
                // 45 Mbps finishes cleanly in <13 ms with visually lossless screen text across all
                // resolutions (discrete dual-engine Intel Arc A/B dGPUs are unrestricted up to 100M).
                let effective_target_kbps = if state_snap.auto_bitrate
                    && !state_snap.yuv444
                    && encoder.is_single_pipe_intel_igpu()
                {
                    state_snap.decision.target_bitrate_kbps.min(45_000)
                } else {
                    state_snap.decision.target_bitrate_kbps
                };
                hud_target_kbps.store(effective_target_kbps, Ordering::Relaxed);
                hud_queue_ms.store(state_snap.ack_queue_us / 1000, Ordering::Relaxed);

                // Schmitt-trigger 3-step hardware FPS governor (`60 <-> 45 <-> 30`) calibrated for
                // 2-deep pipelined 4K GPU encoding (separating pure GPU encode time from network pacing).
                let step_elapsed = last_hw_fps_step_at.elapsed();
                let slow_45_enter_us = 29_000;
                match hw_fps_cap {
                    60 => {
                        if encode_latency_ewma_us > 42_000
                            && step_elapsed >= Duration::from_millis(400)
                        {
                            hw_fps_cap = 30;
                            last_hw_fps_step_at = Instant::now();
                        } else if encode_latency_ewma_us > slow_45_enter_us
                            && step_elapsed >= Duration::from_millis(400)
                        {
                            hw_fps_cap = 45;
                            last_hw_fps_step_at = Instant::now();
                        }
                    }
                    45 => {
                        if encode_latency_ewma_us > 42_000
                            && step_elapsed >= Duration::from_millis(400)
                        {
                            hw_fps_cap = 30;
                            last_hw_fps_step_at = Instant::now();
                        } else if encode_latency_ewma_us > 0
                            && encode_latency_ewma_us < 21_000
                            && step_elapsed >= Duration::from_millis(700)
                        {
                            hw_fps_cap = 60;
                            last_hw_fps_step_at = Instant::now();
                        }
                    }
                    _ => {
                        if encode_latency_ewma_us > 0
                            && encode_latency_ewma_us < 30_000
                            && step_elapsed >= Duration::from_millis(700)
                        {
                            hw_fps_cap = 45;
                            last_hw_fps_step_at = Instant::now();
                        }
                    }
                }
                let effective_fps = if !state_snap.auto_fps {
                    state_snap.decision.max_fps
                } else {
                    state_snap.decision.max_fps.min(hw_fps_cap)
                };
                let min_interval = Duration::from_micros(
                    1_000_000 / u64::from(effective_fps.max(15)),
                );
                // Always check for already-encoded async hardware output BEFORE sleeping on
                // `next_due`, and preserve it across `in_flight` / `queue_budget` waits so an
                // already-encoded P-frame is never silently discarded on `continue`.
                if held_async_encoded.is_none() {
                    stage_timer.enter("poll encoder output", Instant::now());
                    held_async_encoded = encoder.poll_pending_encoded().ok().flatten();
                    stage_timer.enter("other", Instant::now());
                }
                if held_async_encoded.is_none() && frame_seq > 1 {
                    let now = Instant::now();
                    // Allow a 1/8-frame early margin so a DXGI frame that arrives slightly ahead
                    // of the deadline is not pushed a whole interval later.
                    let gate = next_due
                        .checked_sub(min_interval / 8)
                        .unwrap_or(next_due);
                    if now < gate {
                        maybe_send_telemetry(
                            &mut last_telemetry_at,
                            &mut encoded_count,
                            encode_latency_ewma_us,
                            local_drop_count,
                            backlog_events,
                            host_pipeline_ewma_us,
                            &reported_backend,
                        );
                        stage_timer.enter("pacing sleep", Instant::now());
                        // An async encoder (AMF, VideoToolbox) finishes mid-interval; wake every
                        // 2 ms to send its output instead of holding it until the next frame is due.
                        let wake = if encoder.has_pending_hw_output() {
                            gate.min(now + Duration::from_millis(2))
                        } else {
                            gate
                        };
                        enc_waiter.sleep_until(wake);
                        continue;
                    }
                }

                // BDP-derived in-flight cap, sized from the *minimum* send->decode-ACK round trip
                // (uncongested loop delay incl. reassembly + hardware decode). Using the smoothed
                // RTT let queueing grow the window, which queued more frames (positive feedback,
                // seen as ~2s latency at relay session start). Keep a 4-frame floor for LAN jitter.
                if last_enc_path_stats_at
                    .is_none_or(|t| t.elapsed() >= Duration::from_millis(250))
                {
                    cached_enc_path_stats = aether_net::active_path_stats(&conn_enc);
                    cached_enc_relay_rtt = aether_net::best_relay_path_rtt(&conn_enc);
                    last_enc_path_stats_at = Some(Instant::now());
                }
                let ack_rtt_us = if state_snap.min_ack_rtt_us > 0 {
                    state_snap.min_ack_rtt_us
                } else {
                    cached_enc_path_stats
                        .as_ref()
                        .map(|s| s.rtt.as_micros() as u32)
                        .unwrap_or(20_000)
                };
                let rtt_secs = (ack_rtt_us as f32 / 1_000_000.0).clamp(0.004, 0.5);
                // Standing queue on the path (either reported by the newest ACK or measured live
                // directly from the oldest unacknowledged frame on the sender): hold new frames back
                // immediately so latency never snowballs into multi-second stalls even when ACKs
                // themselves are delayed behind ISP/relay bufferbloat.
                let mut state_snap = state_snap;
                let oldest_unacked_age = sent_times_enc
                    .lock()
                    .iter()
                    .find(|&&(s, _, _)| s > state_snap.highest_acked_seq)
                    .map(|&(_, sent_at, _)| sent_at.elapsed());
                let live_unacked_excess_us = oldest_unacked_age
                    .map(|age| {
                        (age.as_micros().min(u128::from(u32::MAX)) as u32)
                            .saturating_sub(ack_rtt_us)
                    })
                    .unwrap_or(0);
                let effective_queue_us = if live_unacked_excess_us > 45_000 {
                    state_snap.ack_queue_us.max(live_unacked_excess_us)
                } else {
                    state_snap.ack_queue_us
                };
                if draining {
                    if effective_queue_us < DRAIN_EXIT_US {
                        draining = false;
                    }
                } else if effective_queue_us > DRAIN_ENTER_US {
                    draining = true;
                }
                let loss_pm_enc = live_loss_enc.load(Ordering::Relaxed);
                let tier_cap = state_snap.active_tier.max_inflight_frames();
                // Under 10%-30% cross-ISP packet loss without queuing bloat, widen ACK credit
                // headroom by +3 frames so a dropped feedback datagram never stalls 60 FPS capture.
                let effective_tier_cap = if loss_pm_enc >= 100 && !draining {
                    tier_cap.saturating_add(3)
                } else {
                    tier_cap
                };
                let bdp_margin = if loss_pm_enc >= 100 { 3 } else { 2 };
                let bdp_window = ((f32::from(effective_fps.max(24)) * rtt_secs).ceil() as u32
                    + bdp_margin)
                    .clamp(4, effective_tier_cap);
                let max_in_flight = if draining {
                    // Gradual drain curve: trim credit smoothly instead of slamming 5 -> 1 on a
                    // normal 25-40 ms VBR scroll/drag P-frame (eliminates sawtooth drag stutters).
                    if effective_queue_us > 75_000 {
                        1
                    } else if effective_queue_us > 52_000 {
                        2.min(bdp_window)
                    } else {
                        bdp_window.saturating_sub(1).max(3).min(bdp_window)
                    }
                } else {
                    bdp_window
                };
                // Unified top-of-loop stall recovery: runs BEFORE BOTH `in_flight >= max_in_flight`
                // AND `queued_bytes > queue_budget` so losing shards on 1..3 large 4K frames can
                // NEVER deadlock the encoder at 0 FPS waiting for a frozen `highest_acked_seq`.
                // Scale with RTT + NACK round-trip margin so 50-80ms WAN/XDP links never falsely
                // trigger QP-cap release on a single tail-packet retransmit.
                let stall_timeout =
                    Duration::from_micros(u64::from(ack_rtt_us.max(6_000)) * 4 + 90_000)
                        .clamp(Duration::from_millis(240), Duration::from_millis(480));
                let sustained_backlog_thresh = Duration::from_micros(
                    u64::from(ack_rtt_us.max(6_000)).saturating_mul(2) + 45_000,
                )
                .clamp(aether_media::SUSTAINED_BACKLOG, Duration::from_millis(240));
                let sent_seq = frame_seq.saturating_sub(1);
                let mut in_flight = sent_seq.saturating_sub(state_snap.highest_acked_seq);
                if should_trigger_inflight_stall_recovery(
                    in_flight,
                    oldest_unacked_age,
                    pacer_queued.load(Ordering::Acquire),
                    last_frame_sent.elapsed(),
                    state_snap.last_ack_at.elapsed(),
                    stall_timeout,
                ) {
                    let was_congested_before_stall = draining || state_snap.ack_queue_us > 25_000;
                    let pruned_seq = {
                        let mut times = sent_times_enc.lock();
                        let mut max_pruned = state_snap.highest_acked_seq;
                        while let Some(&(s, sent_at, _)) = times.front() {
                            if s <= state_snap.highest_acked_seq || sent_at.elapsed() >= stall_timeout {
                                max_pruned = max_pruned.max(s);
                                times.pop_front();
                            } else {
                                break;
                            }
                        }
                        max_pruned
                    };
                    let next_acked = pruned_seq
                        .max(state_snap.highest_acked_seq.saturating_add(1))
                        .min(sent_seq);
                    {
                        let mut g = shared_cfg.lock();
                        g.highest_acked_seq = g.highest_acked_seq.max(next_acked);
                        g.last_ack_at = Instant::now();
                        g.ack_queue_us = 0;
                        // Unconditionally emit a compact recovery IDR so Viewer immediately exits
                        // `awaiting_recovery_keyframe` instead of dropping all P-frames at 0 FPS.
                        g.force_keyframe = true;
                        state_snap = *g;
                    }
                    if was_congested_before_stall {
                        sender_backlog.store(true, Ordering::Relaxed);
                        qp_cap_released_until =
                            Some(Instant::now() + Duration::from_millis(1000));
                    }
                    backlog_since = None;
                    backlog_clear_since = None;
                    backlog_active = false;
                    in_flight = sent_seq.saturating_sub(state_snap.highest_acked_seq);
                }
                if in_flight > 0 && in_flight >= max_in_flight {
                    let queue_growing = draining || state_snap.ack_queue_us > 28_000;
                    if queue_growing {
                        saturated_enc.store(true, Ordering::Relaxed);
                        backlog_clear_since = None;
                        let since = *backlog_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= sustained_backlog_thresh {
                            sender_backlog.store(true, Ordering::Relaxed);
                            qp_cap_released_until =
                                Some(Instant::now() + Duration::from_millis(900));
                        }
                    }
                    maybe_send_telemetry(
                        &mut last_telemetry_at,
                        &mut encoded_count,
                        encode_latency_ewma_us,
                        local_drop_count,
                        backlog_events,
                        host_pipeline_ewma_us,
                        &reported_backend,
                    );
                    stage_timer.enter("backpressure sleep", Instant::now());
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }

                let path_stats = cached_enc_path_stats.as_ref();
                let is_lan_path = path_stats
                    .is_some_and(|s| s.is_direct && s.mode_label == "LAN");
                let quic_path_rtt = path_stats.map(|s| s.rtt).unwrap_or_default();
                let (udp_fp_route, xdp_relay_rtt) = {
                    let g = udp_fp_enc.lock();
                    let r = g.as_ref().and_then(|fp| fp.active_route_snapshot());
                    let rtt = g.as_ref().and_then(|fp| {
                        let us = fp.relay_rtt_us();
                        (us > 0).then(|| Duration::from_micros(u64::from(us)))
                    });
                    (r, rtt)
                };
                // Prefer direct UdpFastPath RTT over QUIC relay RTT when UdpFastPath direct P2P is
                // carrying live video so LAN (<5 ms) zero-loss FEC & pacing see the real link RTT.
                let path_rtt = match &udp_fp_route {
                    Some(UdpFastPathRoute::DirectP2p { rtt_us, .. }) if *rtt_us > 0 => {
                        Duration::from_micros(u64::from(*rtt_us))
                    }
                    _ => quic_path_rtt,
                };
                let effective_relay_rtt = xdp_relay_rtt.or(cached_enc_relay_rtt);
                let fast_direct_path_rtt_based = aether_net::should_prefer_quic_direct(
                    path_stats,
                    effective_relay_rtt,
                    loss_pm_enc,
                );
                // Phase 3 A3 stage 1-3, `AETHER_PATH_ARBITER=1` (default off): once the fast path
                // actually exists (see the negotiator's matching override above it in this same
                // file), this is the one place that decides which carrier serves *this* frame --
                // the pacer's `active_udp_fp` filter below reads `job.fast_direct_path` for
                // exactly that. `fast_direct_path` keeps its original meaning ("QUIC is currently
                // the preferred carrier") for every downstream consumer (`low_rtt_direct`,
                // `udp_fp_ready_now`, the pacer filter); only its source changes here. Falls back
                // to the RTT-based reading if the shared arbiter has not been initialized yet
                // (e.g. the very first tick, before `ctrl_task` has processed any feedback).
                let fast_direct_path = if aether_net::path_policy::path_arbiter_enabled()
                    && media_path_v2_granted
                {
                    path_arbiter_enc
                        .lock()
                        .as_ref()
                        .map(|a| a.current().transport == aether_net::path_policy::Transport::Quic)
                        .unwrap_or(fast_direct_path_rtt_based)
                } else {
                    fast_direct_path_rtt_based
                };
                let udp_fp_direct_low_rtt = matches!(
                    udp_fp_route,
                    Some(UdpFastPathRoute::DirectP2p {
                        rtt_us,
                        mode_label,
                        ..
                    }) if (mode_label == "LAN" && rtt_us < 25_000) || (rtt_us > 0 && rtt_us < 8_000)
                );
                // Keep RFC1918 `LAN` connections (<25 ms, e.g. across Wi-Fi PSM wakeup) on the
                // full LAN fast-path (384 KiB burst headroom, zero 2-packet WAN keyframe drip-pacing)!
                let low_rtt_direct = udp_fp_direct_low_rtt
                    || (fast_direct_path
                        && ((path_rtt > Duration::ZERO && path_rtt < Duration::from_millis(8))
                            || (is_lan_path && path_rtt < Duration::from_millis(25))));
                let udp_fp_ready_now = udp_fp_route
                    .as_ref()
                    .is_some_and(|r| matches!(r, UdpFastPathRoute::DirectP2p { .. }) || !fast_direct_path);
                if udp_fp_ready_now && !udp_fp_was_active {
                    udp_fp_was_active = true;
                    // Phase 3 T1/T2: this is the one point that both switches the media carrier
                    // onto the fast path AND forces the IDR that switch requires (05-phase3-design
                    // doc §3.2 A3e). Count both, and ask the shadow arbiter's own opinion of this
                    // same request (classified `FastPathReady`, one of the design doc's "C2
                    // recovery" sources).
                    path_switch_count_enc.fetch_add(1, Ordering::Relaxed);
                    path_switch_triggered_idr_count_enc.fetch_add(1, Ordering::Relaxed);
                    last_path_switch_us_enc.store(
                        idr_clock_epoch.elapsed().as_micros() as u64,
                        Ordering::Relaxed,
                    );
                    let arbiter_decision = keyframe_arbiter_enc.lock().observe_request(
                        KeyframeReason::FastPathReady,
                        KeyframeRequestParams {
                            now: Instant::now(),
                            pli_seq: None,
                            frame_interval: min_interval,
                        },
                    );
                    // Phase 3 A2 stage D (06-phase3-design doc §4), `AETHER_KF_ARBITER=1`,
                    // default off (see `keyframe_arbiter_enabled`'s doc comment): unlike stage C's
                    // PLI gate, there is no pre-existing real cooldown here to fall back on when
                    // the flag is off -- this edge has always forced a fresh IDR unconditionally.
                    // So the flag-off path is simply "always force", byte-for-byte what this edge
                    // already did; only the flag-on path lets the arbiter withhold it (e.g. when
                    // another keyframe is already in flight for an unrelated reason).
                    if !keyframe_arbiter_enabled() || !arbiter_decision.would_suppress {
                        shared_cfg.lock().force_keyframe = true;
                    }
                } else if !udp_fp_ready_now {
                    if udp_fp_was_active {
                        // Phase 3 T1: symmetric counterpart of the edge-trigger above. This (not
                        // the negotiator's own fp lifecycle, which tears down *after* this flag
                        // has already flipped) is the single reliable place that reflects what
                        // the pacer actually used per frame (`fast_direct_path`/`job.fast_direct_path`
                        // feed straight into its routing decision below).
                        path_switch_count_enc.fetch_add(1, Ordering::Relaxed);
                        last_path_switch_us_enc.store(
                            idr_clock_epoch.elapsed().as_micros() as u64,
                            Ordering::Relaxed,
                        );
                    }
                    udp_fp_was_active = false;
                }

                // Latency-bounded local queue (Sunshine-style frame skipping). Whatever sits unsent
                // in quinn's buffer OR unacknowledged beyond wire BDP on UdpFastPath is stale video,
                // so skip capturing/encoding a new frame before encoding (keeping the P-frame
                // reference chain intact while `frame_slot` coalesces the newest desktop image).
                let queued_bytes = if udp_fp_ready_now {
                    let unacked_wire: u64 = sent_times_enc
                        .lock()
                        .iter()
                        .filter(|&&(s, _, _)| s > state_snap.highest_acked_seq)
                        .map(|&(_, _, b)| u64::from(b))
                        .sum();
                    let total_unacked = unacked_wire
                        .saturating_add(pacer_pending_bytes.load(Ordering::Acquire))
                        as usize;
                    let wire_bdp_bytes = ((u64::from(effective_target_kbps) * 1_000 / 8)
                        .saturating_mul(u64::from(ack_rtt_us))
                        / 1_000_000) as usize;
                    total_unacked.saturating_sub(wire_bdp_bytes)
                } else {
                    aether_net::DATAGRAM_SEND_BUFFER_BYTES
                        .saturating_sub(conn_enc.datagram_send_buffer_space())
                };
                let base_budget = aether_media::send_queue_budget_bytes(
                    effective_target_kbps,
                    effective_fps,
                );
                let res_burst_floor = if active_enc_w >= 3200 {
                    144 * 1024
                } else if active_enc_w >= 2200 {
                    108 * 1024
                } else {
                    72 * 1024
                };
                // Give 2K/4K VBR window-drag and scroll bursts generous headroom on clean links
                // (384 KiB LAN floor; 2x base / 72-144 KiB floor on clean WAN/XDP) while clamping
                // tightly to 1.5x base once congestion or draining starts.
                let queue_budget = if low_rtt_direct {
                    base_budget.saturating_mul(2).max(384 * 1024)
                } else if !draining && !state_snap.decision.release_qp_cap {
                    base_budget
                        .saturating_mul(2)
                        .max(res_burst_floor)
                        .min(768 * 1024)
                } else {
                    (base_budget.saturating_mul(3) / 2).max(res_burst_floor)
                };
                if queued_bytes >= queue_budget / 2 {
                    saturated_enc.store(true, Ordering::Relaxed);
                }
                if queued_bytes > queue_budget {
                    // A burst in flight over a 50-80ms WAN/XDP RTT only skips/coalesces capture to
                    // keep latency tight. Only escalate to ABR backoff & MaxQP release when the
                    // backlog persists past the RTT-scaled threshold AND either the local pacer or
                    // the receiver's one-way queue delay confirms real link saturation.
                    backlog_clear_since = None;
                    let since = *backlog_since.get_or_insert_with(Instant::now);
                    let pacer_saturated =
                        (pacer_pending_bytes.load(Ordering::Acquire) as usize) > queue_budget;
                    let path_queue_elevated =
                        !udp_fp_ready_now || draining || state_snap.ack_queue_us > 22_000 || pacer_saturated;
                    if path_queue_elevated && since.elapsed() >= sustained_backlog_thresh {
                        sender_backlog.store(true, Ordering::Relaxed);
                        qp_cap_released_until = Some(Instant::now() + Duration::from_millis(900));
                        if !backlog_active {
                            backlog_active = true;
                            backlog_events = backlog_events.saturating_add(1);
                        }
                    }
                    maybe_send_telemetry(
                        &mut last_telemetry_at,
                        &mut encoded_count,
                        encode_latency_ewma_us,
                        local_drop_count,
                        backlog_events,
                        host_pipeline_ewma_us,
                        &reported_backend,
                    );
                    stage_timer.enter("backpressure sleep", Instant::now());
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                if queued_bytes <= queue_budget / 2 {
                    let clear_since = *backlog_clear_since.get_or_insert_with(Instant::now);
                    if clear_since.elapsed() >= Duration::from_millis(80) {
                        backlog_since = None;
                        backlog_active = false;
                    }
                } else {
                    backlog_clear_since = None;
                }

                // Pipeline up to 2 encoded frames to the dedicated FEC/pacer thread so GPU encode
                // of frame N+1 overlaps in parallel with network drip-pacing of frame N.
                if pacer_queued.load(Ordering::Acquire) >= 2 {
                    maybe_send_telemetry(
                        &mut last_telemetry_at,
                        &mut encoded_count,
                        encode_latency_ewma_us,
                        local_drop_count,
                        backlog_events,
                        host_pipeline_ewma_us,
                        &reported_backend,
                    );
                    stage_timer.enter("backpressure sleep", Instant::now());
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }

                // Pure event-driven desktop capture wait (`LatestFrameSlot::store` wakes the
                // Condvar in <10 us the instant a frame arrives). Keep 2 ms polling ONLY while
                // draining in-flight async HW encoder output; 8 ms during active settle/motion;
                // 50 ms (20 Hz vs 500 Hz = 25x fewer wakeups) when genuinely idle.
                let slot_wait = if encoder.has_pending_hw_output() {
                    Duration::from_millis(2)
                } else if pending_static_idr_companion
                    || had_motion_burst
                    || state_snap.force_keyframe
                    || last_frame_sent.elapsed() < Duration::from_millis(250)
                {
                    Duration::from_millis(8)
                } else {
                    Duration::from_millis(50)
                };

                let epoch_switched = state_snap.capture_epoch != last_encoded_epoch;
                if epoch_switched {
                    held_async_encoded = None;
                    pending_capture_ts.clear();
                    last_desktop_frame = None;
                    encoder.request_keyframe();
                    shared_cfg.lock().force_keyframe = true;
                }
                let want_av1 = state_snap.av1 && !state_snap.force_openh264 && !state_snap.yuv444;
                let want_hevc = state_snap.hevc && !state_snap.force_openh264;
                let output_size_changed = applied_max_output != (0, 0)
                    && state_snap.max_output != applied_max_output;
                if epoch_switched || output_size_changed {
                    encode_latency_ewma_us = 0;
                    host_pipeline_ewma_us = 0;
                    live_encode_calls = 0;
                    hw_fps_cap = 60;
                    draining = false;
                }
                let codec_switch_pending = want_av1 != applied_av1
                    || want_hevc != applied_hevc
                    || state_snap.force_openh264 != applied_force_openh264
                    || output_size_changed;
                if output_size_changed {
                    shared_cfg.lock().force_keyframe = true;
                }
                if codec_switch_pending {
                    held_async_encoded = None;
                    pending_capture_ts.clear();
                    encode_latency_ewma_us = 0;
                    host_pipeline_ewma_us = 0;
                    live_encode_calls = 0;
                }
                let mut frame_is_synthetic = false;
                let mut frame_captured_at: Option<Instant> = None;
                let mut pre_encoded = held_async_encoded.take();
                let drained_async_output = pre_encoded.is_some();
                stage_timer.enter("frame wait", Instant::now());
                let frame_to_encode = if pre_encoded.is_some() {
                    None
                } else if let Some(desktop) = frame_slot.take_wait(slot_wait) {
                    last_encoded_epoch = state_snap.capture_epoch;
                    #[cfg(target_os = "macos")]
                    {
                        // Never pin a ScreenCaptureKit IOSurface inside `last_desktop_frame`:
                        // doing so starves SCStream's finite IOSurface pool on Intel Macs.
                        // Static re-encodes use `ScreenEncoder`'s standalone detached buffer.
                        if desktop.mac_pixel_buffer.is_none() {
                            last_desktop_frame = Some(desktop.clone());
                        }
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        last_desktop_frame = Some(desktop.clone());
                    }
                    let now = Instant::now();
                    if is_motion_burst_frame(desktop.dirty_area_permille) {
                        if now.saturating_duration_since(last_motion_at) <= Duration::from_millis(150) {
                            motion_burst_frames = motion_burst_frames.saturating_add(1);
                        } else {
                            motion_burst_frames = 1;
                        }
                        if motion_burst_frames >= MOTION_BURST_MIN_FRAMES {
                            had_motion_burst = true;
                        }
                        last_motion_at = now;
                    }
                    let _ = IDLE_TAIL_FLUSH_FRAMES;
                    encoder.set_sharpness_boost(false);
                    Some(desktop)
                } else if !epoch_switched && shared_cfg.lock().force_keyframe {
                    if (state_snap.yuv444 || codec_switch_pending) && last_desktop_frame.is_some() {
                        // On a completely static desktop where DXGI emits 0 new frames, a mid-session
                        // codec tier downgrade (`HEVC -> H.264 HW -> OpenH264 1080p`) tears down the
                        // old hardware encoder, so `reencode_last_frame()` has no initialized backend
                        // yet. Re-feeding `last_desktop_frame` through the live encode path immediately
                        // initializes the new codec tier and delivers a fresh IDR in <10ms!
                        if let Some(cached) = last_desktop_frame.clone() {
                            had_motion_burst = false;
                            motion_burst_frames = 0;
                            frame_is_synthetic = true;
                            Some(cached)
                        } else {
                            maybe_send_telemetry(
                                &mut last_telemetry_at,
                                &mut encoded_count,
                                encode_latency_ewma_us,
                                local_drop_count,
                                backlog_events,
                                host_pipeline_ewma_us,
                                &reported_backend,
                            );
                            continue;
                        }
                    } else {
                        shared_cfg.lock().force_keyframe = false;
                        encoder.set_micro_dirty(false);
                        // Static screen: never re-encode it with a congestion-released QP cap.
                        encoder.set_qp_cap_released(false);
                        encoder.request_keyframe();
                        stage_timer.enter("re-encode", Instant::now());
                        match encoder.reencode_last_frame()? {
                            Some(encoded_kf) => {
                                had_motion_burst = false;
                                motion_burst_frames = 0;
                                frame_is_synthetic = true;
                                pre_encoded = Some(encoded_kf);
                                None
                            }
                            None => {
                                // If the async hardware encoder accepted the IDR and is currently
                                // encoding it on the GPU (`has_pending_hw_output()`), do NOT re-arm
                                // `force_keyframe` (which previously double-submitted back-to-back
                                // 4K IDRs); wait 2 ms and harvest via `poll_pending_encoded()`.
                                if !encoder.has_pending_hw_output() {
                                    shared_cfg.lock().force_keyframe = true;
                                    stage_timer.enter("sleep", Instant::now());
                                    std::thread::sleep(Duration::from_millis(4));
                                } else {
                                    stage_timer.enter("sleep", Instant::now());
                                    std::thread::sleep(Duration::from_millis(2));
                                }
                                maybe_send_telemetry(
                                    &mut last_telemetry_at,
                                    &mut encoded_count,
                                    encode_latency_ewma_us,
                                    local_drop_count,
                                    backlog_events,
                                    host_pipeline_ewma_us,
                                    &reported_backend,
                                );
                                continue;
                            }
                        }
                    }
                } else if !epoch_switched
                    && !state_snap.yuv444
                    && pending_static_idr_companion
                    && !backlog_active
                    && !draining
                {
                    // Emit ONE tiny (~300 B) zero-delta P-frame 16 ms after an opening/resize IDR
                    // on a static desktop so 1-frame-buffered DXVA/QSV decoders flush frame #1 onto
                    // screen immediately without waiting for remote desktop motion!
                    pending_static_idr_companion = false;
                    encoder.set_micro_dirty(false);
                    encoder.set_qp_cap_released(false);
                    stage_timer.enter("re-encode", Instant::now());
                    if let Ok(Some(companion)) = encoder.reencode_last_frame() {
                        frame_is_synthetic = true;
                        pre_encoded = Some(companion);
                        None
                    } else {
                        continue;
                    }
                } else if !epoch_switched
                    && !state_snap.yuv444
                    && had_motion_burst
                    && !backlog_active
                    && !draining
                    && last_motion_at.elapsed() >= MOTION_BURST_IDLE_REFRESH_DELAY
                {
                    // One-shot post-motion crisp settle P-frame after the desktop has been still
                    // for 350 ms: refines changed CTUs/MBs to MaxQP 24-25 in ~1/10th the bytes of a
                    // 4K IDR (eliminating 250ms IDR spikes & 60ms Relay pacing stalls), then idles at 0 fps.
                    had_motion_burst = false;
                    motion_burst_frames = 0;
                    encoder.set_micro_dirty(false);
                    // The screen is still: restore sharpness even if congestion released the QP cap
                    // while it moved, or the text stays as blurry as the motion left it.
                    encoder.set_qp_cap_released(false);
                    encoder.set_sharpness_boost(true);
                    stage_timer.enter("re-encode", Instant::now());
                    let flush_res = encoder.reencode_last_frame();
                    encoder.set_sharpness_boost(false);
                    if let Ok(Some(flushed)) = flush_res {
                        frame_is_synthetic = true;
                        pre_encoded = Some(flushed);
                        None
                    } else {
                        maybe_send_telemetry(
                            &mut last_telemetry_at,
                            &mut encoded_count,
                            encode_latency_ewma_us,
                            local_drop_count,
                            backlog_events,
                            host_pipeline_ewma_us,
                            &reported_backend,
                        );
                        continue;
                    }
                } else {
                    let _ = (total_encoded_frames, &last_frame_sent);
                    maybe_send_telemetry(
                        &mut last_telemetry_at,
                        &mut encoded_count,
                        encode_latency_ewma_us,
                        local_drop_count,
                        backlog_events,
                        host_pipeline_ewma_us,
                        &reported_backend,
                    );
                    continue;
                };
                stage_timer.enter("other", Instant::now());

                let (encoded, fec_ratio, ts_us, is_synthetic) = if let Some(pending) = pre_encoded {
                    // Live async hardware packets drained via `poll_pending_encoded()` (`!frame_is_synthetic`)
                    // MUST carry a fresh transmit timestamp and record their real capture->GPU latency.
                    let send_ts_us = if frame_is_synthetic {
                        last_ts_us
                    } else {
                        if let Some(cap_at) = pending_capture_ts.pop_front() {
                            frame_captured_at = Some(cap_at);
                        }
                        let fresh = enc_epoch.elapsed().as_micros() as u32;
                        last_ts_us = fresh;
                        fresh
                    };
                    (
                        pending,
                        state_snap.decision.fec_redundancy_ratio,
                        send_ts_us,
                        frame_is_synthetic,
                    )
                } else {
                    #[allow(unused_mut)]
                    let mut desktop = frame_to_encode.expect("frame_to_encode present");
                    let desktop_captured_at = desktop.captured_at;
                    let idle_gap = last_frame_sent.elapsed();
                    if total_encoded_frames > 0 && idle_gap >= Duration::from_secs(2) {
                        // Reset stale latency trackers after Lock Screen / Monitor-Off / idle
                        // pauses so queued timestamps from seconds earlier never poison HUD telemetry.
                        pending_capture_ts.clear();
                        encode_latency_ewma_us = 0;
                        host_pipeline_ewma_us = 0;
                    }
                    let post_idle_resume =
                        total_encoded_frames > 0 && idle_gap >= Duration::from_secs(20);
                    let post_idle_tcp_relay = !udp_fp_ready_now
                        && !fast_direct_path
                        && total_encoded_frames > 0
                        && idle_gap >= Duration::from_secs(12);
                    if post_idle_resume || post_idle_tcp_relay {
                        next_due = Instant::now();
                    }
                    let (
                        force_kf,
                        pending_ir,
                        yuv444,
                        av1,
                        hevc,
                        force_openh264,
                        bitrate_kbps,
                        fec_ratio,
                        max_output,
                    ) = {
                        let mut g = shared_cfg.lock();
                        if post_idle_tcp_relay && g.auto_bitrate {
                            g.relay_idle_resumed = true;
                            if g.decision.target_bitrate_kbps > 10_000 {
                                g.decision.target_bitrate_kbps = 10_000;
                            }
                        } else if post_idle_resume && !low_rtt_direct && g.auto_bitrate {
                            g.wan_idle_resumed = true;
                        }
                        let fk = g.force_keyframe;
                        g.force_keyframe = false;
                        let ir = g.pending_intra_refresh.take();
                        (
                            fk,
                            ir,
                            g.yuv444,
                            g.av1,
                            g.hevc,
                            g.force_openh264,
                            g.decision.target_bitrate_kbps,
                            g.decision.fec_redundancy_ratio,
                            g.max_output,
                        )
                    };

                    encoder.set_force_openh264(force_openh264);
                    if force_kf {
                        encoder.request_keyframe();
                    } else if let Some(wave_frames) = pending_ir {
                        if !encoder.request_intra_refresh(wave_frames) {
                            // Phase 3 L4 (06-phase3-design doc §3.6/§7 point 2): on a backend that
                            // cannot do a true Intra-Refresh wave (VPL/MF/OpenH264/non-Windows),
                            // the only previous recourse was an unconditional full IDR here. Under
                            // sustained light loss (Viewer requests IR up to every 250ms in the
                            // 1.5%-35% loss range) that could add up to ~4 IDRs/second (§0 point
                            // 2). A reference chain that is actually, provably broken still gets a
                            // real IDR through the PLI path (A1) and its own RTT-based anti-storm
                            // cooldown; this fallback only needs to bound its own worst case, not
                            // replace that path. Rate-limiting (rather than the doc's other option
                            // of never falling back) keeps the existing recovery guarantee for
                            // video that is degraded but never actually triggers a PLI.
                            let arbiter_decision = keyframe_arbiter_enc.lock().observe_request(
                                KeyframeReason::IrFallback,
                                KeyframeRequestParams {
                                    now: Instant::now(),
                                    pli_seq: None,
                                    frame_interval: min_interval,
                                },
                            );
                            // Phase 3 A2 stage D (06-phase3-design doc §4), `AETHER_KF_ARBITER=1`,
                            // default off: with the flag off this is byte-for-byte the existing
                            // 2000ms rate limit (the L4 fix from Layer 1). With it on, the
                            // arbiter's own Advisory-class rule (held only while another keyframe
                            // is in flight, same `poll_deadline`-bounded deadline as every other
                            // source) replaces the flat timer -- not necessarily looser or
                            // stricter, just driven by the actual in-flight state instead of a
                            // fixed clock.
                            let should_force_ir_fallback_idr = if keyframe_arbiter_enabled() {
                                !arbiter_decision.would_suppress
                            } else {
                                last_ir_fallback_idr_at.elapsed() >= Duration::from_millis(2000)
                            };
                            if should_force_ir_fallback_idr {
                                last_ir_fallback_idr_at = Instant::now();
                                encoder.request_keyframe();
                            }
                        }
                    }
                    let eff_av1 = av1 && !force_openh264 && !yuv444;
                    let eff_hevc = hevc && !force_openh264;
                    encoder.set_av1(eff_av1);
                    encoder.set_codec(eff_hevc);
                    applied_av1 = eff_av1;
                    applied_hevc = eff_hevc;
                    applied_force_openh264 = force_openh264;
                    // 5-tier IDR burst cap: 6x on L1 LAN, 4x on L2 IPv6, 3x on L3 P2P, 2x on L4 XDP, 1x on L5 n0.
                    encoder.set_idr_boost(state_snap.active_tier.idr_boost());
                    let is_micro_dirty = !force_kf
                        && !frame_is_synthetic
                        && desktop.dirty_area_permille > 0
                        && desktop.dirty_area_permille <= 12;
                    // Keep the sharpness floor (max QP) unless ABR or local backlog signals severe
                    // congestion. Small updates (typing, cursor) stay sharp: they cost little.
                    let qp_cap_released = !is_micro_dirty
                        && (state_snap.decision.release_qp_cap
                            || qp_cap_released_until.is_some_and(|until| Instant::now() < until));
                    encoder.set_qp_cap_released(qp_cap_released);
                    hud_qp_released.store(qp_cap_released, Ordering::Relaxed);
                    if qp_cap_released && !frame_is_synthetic {
                        // This frame may look blurry; sharpen it once the screen settles.
                        had_motion_burst = true;
                        last_motion_at = Instant::now();
                    }
                    let capped_bitrate_kbps = if state_snap.auto_bitrate
                        && !yuv444
                        && encoder.is_single_pipe_intel_igpu()
                    {
                        bitrate_kbps.min(effective_target_kbps)
                    } else {
                        bitrate_kbps
                    };
                    encoder.set_micro_dirty(is_micro_dirty);
                    encoder.set_fps(effective_fps);
                    encoder.update_abr(capped_bitrate_kbps, yuv444);
                    // Strictly lock native / user-selected `max_output` resolution across BOTH
                    // `OfficeSharp` and `FluidMotion`: weak networks adapt bitrate (and FPS in
                    // `OfficeSharp`) without ever downscaling or thrashing encoder resolution.
                    let _ = state_snap.fluid_motion;
                    encoder.set_max_output(max_output.0, max_output.1);
                    applied_max_output = max_output;

                    if !encoder.has_pending_hw_output() {
                        pending_capture_ts.clear();
                    }
                    if pending_capture_ts.len() >= 4 {
                        pending_capture_ts.pop_front();
                    }
                    pending_capture_ts.push_back(desktop_captured_at);

                    stage_timer.enter("encode", Instant::now());
                    #[cfg(target_os = "windows")]
                    let enc_start = Instant::now();
                    #[cfg(target_os = "windows")]
                    let encoded = if let Some(gpu) = desktop.gpu_texture.clone() {
                        if gpu.device_generation != 0
                            && gpu.device_generation != last_encoded_device_gen
                        {
                            last_encoded_device_gen = gpu.device_generation;
                            pending_capture_ts.clear();
                            encode_latency_ewma_us = 0;
                            host_pipeline_ewma_us = 0;
                            live_encode_calls = 0;
                        }
                        if gpu.device_generation != 0
                            && gpu.device_generation != checked_yuv444_dev_gen
                        {
                            checked_yuv444_dev_gen = gpu.device_generation;
                            let (ok_444, reason_444) = if !viewer_hw_yuv444 {
                                (false, "主控端显卡不支持硬件 HEVC 4:4:4 硬解".to_string())
                            } else {
                                match ScreenEncoder::check_device_hw_yuv444(&gpu.device) {
                                    Ok(()) => (true, String::new()),
                                    Err(r) => (false, r),
                                }
                            };
                            let changed = {
                                let mut g444 = hw_yuv444_enc.lock();
                                let diff = g444.supported != ok_444 || g444.reason != reason_444;
                                g444.supported = ok_444;
                                g444.reason = reason_444.clone();
                                // This is the authoritative per-device check; it must always win
                                // over the best-effort primary-adapter probe from here on.
                                g444.device_checked = true;
                                diff
                            };
                            if changed && (granted_caps & CAP_YUV444_NEGOTIATION) != 0 {
                                let tx = ctrl_tx_fallback.clone();
                                let rep = ControlMessage::ReportYuv444Support {
                                    supported: ok_444,
                                    reason: reason_444,
                                };
                                rt_enc.spawn(async move {
                                    let _ = aether_net::write_control_msg_locked_bounded(
                                        &tx,
                                        &rep,
                                        Duration::from_millis(1200),
                                        Duration::from_millis(2500),
                                    )
                                    .await;
                                });
                            }
                        }
                        // Always route through the D3D11 VRAM zero-copy pipeline (including
                        // hardware NVENC HEVC 4:4:4 when bilaterally supported; unsupported GPUs
                        // cleanly reject 4:4:4 inside `encode_d3d11_or_fallback` without PCIe readback).
                        let input = aether_codec::D3d11FrameInput {
                            device: gpu.device,
                            context: gpu.context,
                            texture: (*gpu.texture).clone(),
                            adapter_luid: gpu.adapter_luid,
                            device_generation: gpu.device_generation,
                            width: desktop.width,
                            height: desktop.height,
                            sdr_white_scale: gpu.sdr_white_scale,
                        };
                        encoder.encode_d3d11_or_fallback(&input, || {
                            desktop
                                .ensure_bgra_bytes()
                                .map(|b| &b[..])
                                .map_err(|e| aether_codec::CodecError::Hardware(e.to_string()))
                        })?
                    } else {
                        let (w, h) = (desktop.width, desktop.height);
                        let bgra = desktop.ensure_bgra_bytes()?;
                        encoder.encode_bgra(w, h, bgra)?
                    };
                    #[cfg(target_os = "windows")]
                    let enc_elapsed_us = encoder
                        .last_hw_gpu_encode_us()
                        .unwrap_or_else(|| {
                            enc_start.elapsed().as_micros().min(u128::from(u32::MAX)) as u32
                        });
                    #[cfg(target_os = "macos")]
                    let enc_start = Instant::now();
                    #[cfg(target_os = "macos")]
                    let encoded = if let Some(mac_pb) = desktop.mac_pixel_buffer.clone() {
                        let input = aether_codec::MacPixelBufferInput {
                            pixel_buffer: mac_pb.as_cv_pixel_buffer(),
                            width: mac_pb.width,
                            height: mac_pb.height,
                            bt709: mac_pb.bt709,
                            color_primaries_p3: mac_pb.color_primaries_p3,
                        };
                        encoder.encode_mac_pixel_buffer_or_fallback(&input, || {
                            desktop
                                .ensure_bgra_bytes()
                                .map(|b| &b[..])
                                .map_err(|e| aether_codec::CodecError::Hardware(e.to_string()))
                        })?
                    } else {
                        let (w, h) = (desktop.width, desktop.height);
                        let bgra = desktop.ensure_bgra_bytes()?;
                        encoder.encode_bgra(w, h, bgra)?
                    };
                    #[cfg(target_os = "macos")]
                    let enc_elapsed_us = encoder
                        .last_hw_gpu_encode_us()
                        .unwrap_or_else(|| enc_start.elapsed().as_micros() as u32);
                    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                    let enc_start = Instant::now();
                    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                    let encoded =
                        encoder.encode_bgra(desktop.width, desktop.height, &desktop.bgra_bytes)?;
                    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                    let enc_elapsed_us = enc_start.elapsed().as_micros() as u32;
                    stage_timer.enter("other", Instant::now());
                    if let Some(reject_reason) = encoder.take_yuv444_rejection() {
                        shared_cfg.lock().yuv444 = false;
                        {
                            let mut g444 = hw_yuv444_enc.lock();
                            g444.supported = false;
                            g444.reason = reject_reason.clone();
                            g444.device_checked = true;
                        }
                        let tx = ctrl_tx_fallback.clone();
                        let notify_cap = (granted_caps & CAP_YUV444_NEGOTIATION) != 0;
                        rt_enc.spawn(async move {
                            if notify_cap {
                                let _ = aether_net::write_control_msg_locked_bounded(
                                    &tx,
                                    &ControlMessage::ReportYuv444Support {
                                        supported: false,
                                        reason: reject_reason.clone(),
                                    },
                                    Duration::from_millis(1200),
                                    Duration::from_millis(2500),
                                )
                                .await;
                            }
                            let _ = aether_net::write_control_msg_locked_bounded(
                                &tx,
                                &ControlMessage::HostNotice {
                                    text: format!(
                                        "告警: 无法开启 4:4:4 原画（{reject_reason}），已保持硬件加速"
                                    ),
                                },
                                Duration::from_millis(1200),
                                Duration::from_millis(2500),
                            )
                            .await;
                        });
                    }
                    live_encode_calls = live_encode_calls.saturating_add(1);
                    // Advance the submission deadline as soon as a live desktop frame is accepted
                    // into the encoder pipeline (even if a 4K hardware frame finishes 3-5ms later
                    // via `poll_pending_encoded()`), preventing unthrottled back-to-back submits.
                    let now_sub = Instant::now();
                    next_due = if next_due <= now_sub {
                        now_sub + min_interval
                    } else {
                        next_due + min_interval
                    };
                    let is_live_idr = encoded.as_ref().is_some_and(|f| f.is_keyframe);
                    if is_live_idr {
                        pending_static_idr_companion = true;
                    } else if encoded.is_some() {
                        pending_static_idr_companion = false;
                    }
                    if encoded.is_some() {
                        frame_captured_at = pending_capture_ts.pop_front().or(Some(desktop_captured_at));
                    }
                    // Measure steady-state P-frame GPU encode throughput (excluding one-time
                    // encoder session open + heavy opening IDR frames) so a 21ms opening IDR never
                    // falsely latches Intel UHD Graphics down to 30 FPS on frame #4!
                    if live_encode_calls > 6
                        && !is_live_idr
                        && encoded.is_some()
                        && enc_elapsed_us <= 500_000
                    {
                        encode_latency_ewma_us = if encode_latency_ewma_us == 0 {
                            enc_elapsed_us
                        } else {
                            encode_latency_ewma_us
                                .saturating_mul(3)
                                .saturating_add(enc_elapsed_us)
                                / 4
                        };
                    }
                    if encoder.backend_label() != reported_backend {
                        reported_backend = encoder.backend_label().to_string();
                        tracing::info!("video encoder: {reported_backend}");
                        let _ = notice_enc.send(format!("Video encoder: {reported_backend}"));
                    }
                    if let Some(perm_floor) = encoder.permanent_codec_tier_floor() {
                        let expected_tier = if applied_force_openh264 {
                            CodecTier::OpenH264Software
                        } else if applied_av1 {
                            CodecTier::Av1Hardware
                        } else if applied_hevc {
                            CodecTier::HevcHardware
                        } else {
                            CodecTier::AvcHardware
                        };
                        let should_report = perm_floor > expected_tier
                            && last_reported_codec_tier.is_none_or(|prev| perm_floor > prev);
                        if should_report {
                            last_reported_codec_tier = Some(perm_floor);
                            {
                                let mut g = shared_cfg.lock();
                                if perm_floor == CodecTier::HevcHardware
                                    && g.min_locked_tier < CodecTier::HevcHardware
                                {
                                    g.min_locked_tier = CodecTier::HevcHardware;
                                    g.av1 = false;
                                } else if perm_floor == CodecTier::AvcHardware
                                    && g.min_locked_tier < CodecTier::AvcHardware
                                {
                                    // GPU genuinely lacks HEVC hardware encode -> step down to H.264 HW.
                                    g.min_locked_tier = CodecTier::AvcHardware;
                                    g.av1 = false;
                                    g.hevc = false;
                                    g.yuv444 = false;
                                } else if perm_floor == CodecTier::OpenH264Software {
                                    g.av1 = false;
                                    g.hevc = false;
                                    g.yuv444 = false;
                                    g.max_output = clamp_max_dims_for_tier(
                                        g.max_output.0,
                                        g.max_output.1,
                                        CodecTier::OpenH264Software,
                                    );
                                }
                            }
                            applied_av1 = perm_floor.uses_av1();
                            applied_hevc = perm_floor.uses_hevc() || perm_floor.uses_av1();
                            if (granted_caps & CAP_CODEC_NEGOTIATION) != 0 {
                                let rep = ControlMessage::ReportActiveCodecTier {
                                    tier: perm_floor.to_u8(),
                                    reason: reported_backend.clone(),
                                };
                                let tx = ctrl_tx_fallback.clone();
                                rt_enc.spawn(async move {
                                    let _ = aether_net::write_control_msg_locked_bounded(
                                        &tx,
                                        &rep,
                                        Duration::from_millis(1200),
                                        Duration::from_millis(2500),
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                    // The hardware encoder may need a moment before its first output (2-deep pipeline).
                    let Some(encoded) = encoded else {
                        maybe_send_telemetry(
                            &mut last_telemetry_at,
                            &mut encoded_count,
                            encode_latency_ewma_us,
                            local_drop_count,
                            backlog_events,
                            host_pipeline_ewma_us,
                            &reported_backend,
                        );
                        continue;
                    };
                    let submit_ts_us = enc_epoch.elapsed().as_micros() as u32;
                    last_ts_us = submit_ts_us;
                    (encoded, fec_ratio, submit_ts_us, frame_is_synthetic)
                };

                // Record pure capture -> GPU encode completion latency BEFORE network FEC/pacing!
                // Discard outlier samples (>500 ms) caused by Lock Screen / monitor-off / VDD
                // stalls so HUD latency and the HW FPS governor never latch onto stale multi-second values.
                const MAX_VALID_PIPELINE_SAMPLE_US: u32 = 500_000;
                if let Some(captured_at) = frame_captured_at {
                    if total_encoded_frames > 3 && !is_synthetic {
                        let sample =
                            captured_at.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;
                        if sample <= MAX_VALID_PIPELINE_SAMPLE_US {
                            host_pipeline_ewma_us = if host_pipeline_ewma_us == 0 {
                                sample
                            } else {
                                host_pipeline_ewma_us.saturating_mul(3).saturating_add(sample) / 4
                            };
                        }
                        if drained_async_output && !encoded.is_keyframe {
                            if let Some(enc_sample) = encoder
                                .last_hw_gpu_encode_us()
                                .or_else(|| (sample <= MAX_VALID_PIPELINE_SAMPLE_US).then_some(sample))
                            {
                                encode_latency_ewma_us = if encode_latency_ewma_us == 0 {
                                    enc_sample
                                } else {
                                    encode_latency_ewma_us
                                        .saturating_mul(3)
                                        .saturating_add(enc_sample)
                                        / 4
                                };
                            }
                        }
                    }
                }

                let seq = frame_seq;
                frame_seq = frame_seq.wrapping_add(1);
                encoded_count = encoded_count.saturating_add(1);
                total_encoded_frames = total_encoded_frames.saturating_add(1);
                last_frame_sent = Instant::now();
                last_frame_sent_ms.store(
                    (enc_epoch.elapsed().as_millis() as u64).max(1),
                    Ordering::Relaxed,
                );

                // Phase 3 T2: observe every emitted keyframe regardless of why it happened
                // (PLI-driven, structural, or an encoder/periodic-GOP IDR this module never saw a
                // request for), per 06-phase3-design doc §3.1.
                if encoded.is_keyframe {
                    keyframe_arbiter_enc.lock().on_keyframe_emitted(
                        Instant::now(),
                        seq,
                        encoded.payload.len() as u32,
                    );
                }

                let job = EncodedSendJob {
                    seq,
                    encoded,
                    fec_ratio,
                    ts_us,
                    is_synthetic,
                    min_interval,
                    target_bitrate_kbps: state_snap.decision.target_bitrate_kbps,
                    active_tier: state_snap.active_tier,
                    highest_acked_seq: state_snap.highest_acked_seq,
                    low_rtt_direct,
                    fast_direct_path,
                    path_rtt,
                };
                let job_bytes = job.encoded.payload.len() as u64;
                pacer_queued.fetch_add(1, Ordering::Release);
                pacer_pending_bytes.fetch_add(job_bytes, Ordering::Release);
                stage_timer.enter("hand off to pacer", Instant::now());
                if pacer_tx.send(job).is_err() {
                    pacer_queued.fetch_sub(1, Ordering::Release);
                    pacer_pending_bytes.fetch_sub(job_bytes, Ordering::Release);
                    break;
                }
                stage_timer.enter("other", Instant::now());

                maybe_send_telemetry(
                    &mut last_telemetry_at,
                    &mut encoded_count,
                    encode_latency_ewma_us,
                    local_drop_count,
                    backlog_events,
                    host_pipeline_ewma_us,
                    &reported_backend,
                );
            }
            Ok(())
        })();
        let _ = done_tx.send(result);
    });

    // 3c. Desktop Loopback Audio -> Opus Datagram sender with adaptive time-staggered 2x/3x
    //     redundancy (0ms / +20ms / +40ms) under 8-30% cross-ISP loss across Win/macOS/Linux.
    let audio_handle = if (granted_caps & CAP_AUDIO_STREAM) != 0 {
        let conn_audio = conn.clone();
        let udp_fp_audio = udp_fastpath.clone();
        let path_arbiter_audio = path_arbiter.clone();
        let live_loss_audio = live_loss_permille.clone();
        let red_ring = std::sync::Mutex::new(aether_audio::AudioRedundancyRing::new());
        Some(aether_audio::spawn_host_audio_sender_with_mute(
            stop_flag.clone(),
            audio_stream_muted.clone(),
            move |dgram| {
                if conn_audio.close_reason().is_some() {
                    return false;
                }
                let loss_pm = live_loss_audio
                    .load(Ordering::Relaxed)
                    .min(u32::from(u16::MAX)) as u16;
                let packets = red_ring
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_and_collect(dgram, loss_pm);
                // Phase 3 A3 stage 1-3 continuation, `AETHER_PATH_ARBITER=1` (default off): own
                // independent read of the shared `path_arbiter`, same as cursor -- audio does not
                // share any state with the video pacer's `fast_direct_path`. Unchanged with the
                // flag off or before the arbiter has a decision yet: always prefer fast path when
                // it can send.
                let prefer_fastpath_audio = !(aether_net::path_policy::path_arbiter_enabled()
                    && media_path_v2_granted)
                    || path_arbiter_audio.lock().as_ref().is_none_or(|a| {
                        a.current().transport == aether_net::path_policy::Transport::FastPath
                    });
                let fp_opt = prefer_fastpath_audio
                    .then(|| {
                        udp_fp_audio
                            .lock()
                            .as_ref()
                            // Phase 3 L1: send-decision, so `can_send_now()` not `is_ready()`.
                            .filter(|fp| fp.can_send_now())
                            .cloned()
                    })
                    .flatten();
                for pkt in packets {
                    let sent_fp = fp_opt
                        .as_ref()
                        .is_some_and(|fp| fp.try_send_datagram(&pkt));
                    if !sent_fp {
                        let _ = conn_audio.send_datagram(pkt);
                    }
                }
                true
            },
        ))
    } else {
        None
    };

    // Wait for either `enc_handle` exit (`done_rx`), QUIC peer close (`conn.closed()`), or
    // external `stop_flag` preemption — guaranteeing a momentarily stalled capture/encoder thread
    // can NEVER hang session teardown or prevent `conn.close()` from executing promptly.
    let mut stop_poll = tokio::time::interval(Duration::from_millis(50));
    stop_poll.tick().await;
    tokio::select! {
        res = done_rx => {
            if let Ok(Err(err)) = res {
                tracing::error!("encoder pipeline error: {err:#}");
                if !updating_restart.load(Ordering::Relaxed) {
                    unexpected_transport_drop.store(true, Ordering::Relaxed);
                }
            }
        }
        _ = conn.closed() => {}
        _ = async {
            while !stop_flag.load(Ordering::Relaxed) {
                stop_poll.tick().await;
            }
        } => {}
    }

    stop_flag.store(true, Ordering::Relaxed);
    udp_fp_negotiator.0.store(true, Ordering::Relaxed);
    udp_fp_negotiator.1.abort();
    if let Some(old_fp) = udp_fastpath.lock().take() {
        old_fp.mark_closed();
    }
    let remaining_udp_alloc = allocated_udp_session.lock().take();
    if let Some((base_url, sid)) = remaining_udp_alloc {
        let ctrl_tok = crate::load_saved_relay_control_token().filter(|_| {
            let matches_cfg = configured_relay_url
                .as_deref()
                .is_some_and(|cfg| aether_net::udp_fastpath::same_relay_origin(&base_url, cfg));
            let matches_env = std::env::var("AETHER_RELAY_URLS")
                .ok()
                .is_some_and(|v| {
                    v.split(',')
                        .any(|cfg| aether_net::udp_fastpath::same_relay_origin(&base_url, cfg))
                });
            matches_cfg || matches_env
        });
        tokio::spawn(async move {
            let _ = aether_net::udp_fastpath::delete_udp_relay_session(
                &base_url,
                sid,
                ctrl_tok.as_deref(),
            )
            .await;
        });
    }
    privacy_shield.lock().disable_all();
    ctrl_reader_task.abort();
    ctrl_task.abort();
    clip_fwd_task.abort();
    input_stream_task.abort();
    input_dgram_task.abort();
    file_accept_task.abort();
    cursor_ctrl_task.abort();
    let is_update_restart = updating_restart.load(Ordering::Relaxed);
    let fatal_reason = fatal_disconnect_reason.lock().take();
    let disconnect_reason: String = if is_update_restart {
        aether_proto::DISCONNECT_REASON_HOST_UPDATING.to_string()
    } else if let Some(reason) = fatal_reason {
        reason
    } else if unexpected_transport_drop.load(Ordering::Relaxed) {
        aether_proto::DISCONNECT_REASON_TRANSPORT_INTERRUPTED.to_string()
    } else {
        "host disconnected".to_string()
    };
    if conn.close_reason().is_none() {
        let tx_disc = ctrl_tx.clone();
        let flush_ms = if is_update_restart { 220 } else { 120 };
        let reason_owned = disconnect_reason.clone();
        let _ = tokio::time::timeout(Duration::from_millis(flush_ms), async move {
            let mut guard = tx_disc.lock().await;
            let _ = aether_net::write_control_msg(
                &mut guard,
                &ControlMessage::Disconnect {
                    reason: reason_owned,
                },
            )
            .await;
            let _ = guard.finish();
        })
        .await;
        tokio::time::sleep(Duration::from_millis(if is_update_restart { 45 } else { 30 })).await;
    }
    conn.close(1u32.into(), disconnect_reason.as_bytes());
    // Wait up to 6s for DXGI capture, hardware encoder, video pacer, input, and audio threads to
    // exit cleanly, and ONLY THEN drop `SessionDisplay` (disabling MttVDD after every D3D11/DXGI
    // GPU handle has been released so `pnputil /disable-device` never stalls with exit code 3010!).
    let join_res = tokio::time::timeout(
        Duration::from_secs(6),
        tokio::task::spawn_blocking(move || {
            let held_session_display = cap_handle.join().ok().flatten();
            let _ = enc_handle.join();
            let _ = pacer_handle.join();
            let _ = input_handle.join();
            if let Some(h) = audio_handle {
                let _ = h.join();
            }
            drop(held_session_display);
        }),
    )
    .await;
    if join_res.is_err() {
        tracing::warn!("host session worker thread join exceeded 6s; detaching stalled worker to avoid reconnect deadlock");
    }
    let clean_user_disconnect =
        !is_update_restart && !unexpected_transport_drop.load(Ordering::Relaxed);
    Ok(clean_user_disconnect)
}

/// Replies to a lightweight `TerminalListShells` query with this Host's detected native shells
/// and OS display name without spawning a PTY process.
async fn serve_host_list_terminal_shells(mut tx: aether_net::QuicSendStream) {
    let shells = tokio::task::spawn_blocking(aether_terminal::detect_available_shells)
        .await
        .unwrap_or_default();
    #[cfg(target_os = "windows")]
    let os_name = "Windows".to_string();
    #[cfg(target_os = "macos")]
    let os_name = "macOS".to_string();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let os_name = "Linux".to_string();
    let _ = aether_net::write_file_frame(
        &mut tx,
        &FileTransferFrame::TerminalShellsResponse {
            ok: true,
            available_shells: shells,
            os_name,
            error: None,
        },
    )
    .await;
    let _ = tx.finish();
}

/// Serves one interactive remote PTY terminal over a dedicated QUIC BiStream until either the
/// shell process exits or the Viewer closes the terminal window / QUIC connection.
async fn serve_host_remote_terminal(
    mut tx: aether_net::QuicSendStream,
    mut rx: aether_net::QuicRecvStream,
    shell: Option<String>,
    cols: u16,
    rows: u16,
) {
    use std::io::Read;

    let spawn_res = tokio::task::spawn_blocking(move || {
        aether_terminal::NativePty::spawn(shell.as_deref(), cols, rows)
    })
    .await;

    let spawned = match spawn_res {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            tracing::warn!("Host remote terminal spawn failed: {err:#}");
            let _ = aether_net::write_file_frame(
                &mut tx,
                &FileTransferFrame::TerminalOpened {
                    ok: false,
                    active_shell: String::new(),
                    available_shells: Vec::new(),
                    os_name: String::new(),
                    elevated_tag: None,
                    error: Some(format!("启动远程终端失败: {err:#}")),
                },
            )
            .await;
            let _ = tx.finish();
            return;
        }
        Err(err) => {
            let _ = aether_net::write_file_frame(
                &mut tx,
                &FileTransferFrame::TerminalOpened {
                    ok: false,
                    active_shell: String::new(),
                    available_shells: Vec::new(),
                    os_name: String::new(),
                    elevated_tag: None,
                    error: Some(format!("终端任务异常: {err}")),
                },
            )
            .await;
            let _ = tx.finish();
            return;
        }
    };

    tracing::info!(
        "Host remote terminal opened: shell={} os={} size={}x{} elevated={:?}",
        spawned.active_shell,
        spawned.os_name,
        cols,
        rows,
        spawned.elevated_tag
    );

    if let Err(err) = aether_net::write_file_frame(
        &mut tx,
        &FileTransferFrame::TerminalOpened {
            ok: true,
            active_shell: spawned.active_shell.clone(),
            available_shells: spawned.available_shells.clone(),
            os_name: spawned.os_name.clone(),
            elevated_tag: spawned.elevated_tag.clone(),
            error: None,
        },
    )
    .await
    {
        tracing::warn!("Host failed sending TerminalOpened response: {err:#}");
        return;
    }

    let pty = Arc::new(Mutex::new(spawned.pty));
    let mut reader = spawned.reader;
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);

    let _reader_thread = std::thread::Builder::new()
        .name("aether-pty-out".into())
        .spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

    let pty_out = pty.clone();
    let out_task = tokio::spawn(async move {
        // Adaptive micro-coalescing: single keystroke echoes (<128 B) flush immediately at 0ms
        // added delay, while bursty ANSI prompt/log floods coalesce within a 3ms window (up to
        // 48 KiB) into a single QUIC frame to cut stream framing & Viewer redraw pressure 10-30x.
        const MAX_COALESCE_BYTES: usize = 48 * 1024;
        const BURST_TRIGGER_BYTES: usize = 128;
        while let Some(mut batch) = out_rx.recv().await {
            while batch.len() < MAX_COALESCE_BYTES {
                match out_rx.try_recv() {
                    Ok(more) => batch.extend_from_slice(&more),
                    Err(_) => break,
                }
            }
            if batch.len() >= BURST_TRIGGER_BYTES && batch.len() < MAX_COALESCE_BYTES {
                let deadline = tokio::time::Instant::now() + Duration::from_millis(3);
                while batch.len() < MAX_COALESCE_BYTES {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, out_rx.recv()).await {
                        Ok(Some(more)) => batch.extend_from_slice(&more),
                        _ => break,
                    }
                }
            }
            if aether_net::write_terminal_msg(&mut tx, &TerminalStreamMsg::Data(batch))
                .await
                .is_err()
            {
                return;
            }
        }
        let code = tokio::task::spawn_blocking(move || pty_out.lock().wait_exit_code())
            .await
            .unwrap_or(0);
        let _ = aether_net::write_terminal_msg(&mut tx, &TerminalStreamMsg::Exited { code }).await;
        let _ = tx.finish();
    });

    enum PtyWriteCmd {
        Data(Vec<u8>),
        Resize { cols: u16, rows: u16 },
    }
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<PtyWriteCmd>(256);
    let pty_in = pty.clone();
    let _writer_thread = std::thread::Builder::new()
        .name("aether-pty-in".into())
        .spawn(move || {
            while let Some(cmd) = in_rx.blocking_recv() {
                match cmd {
                    PtyWriteCmd::Data(bytes) => {
                        if pty_in.lock().write_all(&bytes).is_err() {
                            break;
                        }
                    }
                    PtyWriteCmd::Resize { cols, rows } => {
                        let _ = pty_in.lock().resize(cols, rows);
                    }
                }
            }
        });

    while let Ok(Some(msg)) = aether_net::read_terminal_msg(&mut rx).await {
        match msg {
            TerminalStreamMsg::Data(bytes) => {
                if bytes.is_empty() {
                    continue;
                }
                if in_tx.send(PtyWriteCmd::Data(bytes)).await.is_err() {
                    break;
                }
            }
            TerminalStreamMsg::Resize { cols, rows } => {
                if in_tx.send(PtyWriteCmd::Resize { cols, rows }).await.is_err() {
                    break;
                }
            }
            TerminalStreamMsg::Exited { .. } => break,
        }
    }

    drop(in_tx);
    out_task.abort();
    // Dropping `pty` closes ConPTY / sends SIGHUP to the shell process group cleanly.
    drop(pty);
    tracing::info!("Host remote terminal session closed");
}
