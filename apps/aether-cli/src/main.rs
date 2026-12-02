use aether_codec::{
    is_keyframe_packet, CodecPreference, ScreenDecoder, StreamPlan, StreamResolution,
};
use aether_crypto::{generate_6digit_passcode, DeviceIdentity};
use aether_input::{enable_per_monitor_dpi_awareness, ClipboardBridge};
use aether_media::FrameReassembler;
use aether_net::{AetherNode, DualPathInputSender, IncomingDatagram, ViewerSession};
use aether_proto::{
    format_short_code_pretty, summarize_target_label, ControlMessage, InputEvent,
    CAP_CLIPBOARD_SYNC, CAP_FILE_TRANSFER,
};
use aether_render::{
    build_viewport_loop, run_viewport_blocking, DisplayScaleMode, LatestFrameQueue, ViewportAction,
    ViewportEvent, ViewportProxy, ViewportSinks,
};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::{
    mpsc::{UnboundedReceiver, UnboundedSender},
    Notify,
};

/// How long a transient file-transfer or hotkey status line stays in the viewport title.
const TRANSFER_NOTE_TTL: Duration = Duration::from_secs(6);

/// Latest 1 Hz `HostTelemetry` from the Host, shown in the HUD.
#[derive(Debug, Default, Clone)]
struct HostTelemetrySnapshot {
    encode_us: u32,
    encoded_fps: u16,
    drops: u32,
    /// Capture -> last datagram handed to QUIC on the Host.
    pipeline_us: u32,
    encoder: String,
}

/// Per-stage latency line for the HUD: host (capture..send), network (~RTT/2), decode, UI
/// handoff and present, plus their sum as an estimate of capture-to-screen latency.
fn format_latency_stages(host_us: u32, rtt_us: u32, decode_us: u32, wait_us: u32, present_us: u32) -> String {
    let ms = |us: u32| f64::from(us) / 1000.0;
    let net_us = rtt_us / 2;
    let total = u64::from(host_us) + u64::from(net_us) + u64::from(decode_us) + u64::from(wait_us) + u64::from(present_us);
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

#[derive(Debug, Parser)]
#[command(name = "aether-cli", about = "AetherDesk command-line viewer and diagnostics utility")]
struct Cli {
    #[arg(long, default_value = "aether_identity.key")]
    key_file: PathBuf,

    #[arg(long, env = "AETHER_SIGNAL_URL", default_value = "http://127.0.0.1:8440")]
    signal_url: String,

    #[arg(long, env = "AETHER_RELAY_URL")]
    relay_url: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Display or initialize local cryptographic identity and 9-digit short code
    Info,
    /// Connect to a remote desk by 9-digit short code or aether:// ticket
    Connect {
        target: String,
        passcode: String,
        #[arg(long, default_value_t = false)]
        yuv444: bool,
        /// Stream resolution: native (follow host), auto (match window), 2160p/4k, 1440p/2k, 1080p/1k, or 720p
        #[arg(long, default_value = "native", value_parser = parse_resolution)]
        resolution: StreamResolution,
        /// Display scaling mode: fit, 100%, 150%, or stretch
        #[arg(long, default_value = "fit", value_parser = parse_scale)]
        scale: DisplayScaleMode,
        /// Target frame rate: auto (negotiate 30-120), 30, 60, 90, or 120
        #[arg(long, default_value = "auto", value_parser = parse_fps)]
        fps: u8,
        /// Target video bitrate in Mbps: auto (negotiate 8-1000), 8, or 10-1000
        #[arg(long, default_value = "auto", value_parser = parse_bitrate_mbps)]
        bitrate: u32,
        /// Video codec: auto (H.265 when supported), h264, or h265
        #[arg(long, default_value = "auto", value_parser = parse_codec)]
        codec: CodecPreference,
    },
}

fn parse_codec(raw: &str) -> Result<CodecPreference, String> {
    CodecPreference::parse(raw)
        .ok_or_else(|| format!("unknown codec {raw:?}; use auto, h264, or h265"))
}

fn parse_resolution(raw: &str) -> Result<StreamResolution, String> {
    StreamResolution::parse(raw).ok_or_else(|| {
        format!("unknown resolution {raw:?}; use native, auto, 2160p/4k, 1440p/2k, 1080p, or 720p")
    })
}

fn parse_scale(raw: &str) -> Result<DisplayScaleMode, String> {
    DisplayScaleMode::parse(raw)
        .ok_or_else(|| format!("unknown scale {raw:?}; use fit, 100%, 150%, or stretch"))
}

fn parse_fps(raw: &str) -> Result<u8, String> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("auto") {
        return Ok(0);
    }
    match s.parse::<u8>() {
        Ok(v @ (30 | 60 | 90 | 120)) => Ok(v),
        _ => Err(format!("unsupported fps {raw:?}; use auto, 30, 60, 90, or 120")),
    }
}

fn parse_bitrate_mbps(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("auto") {
        return Ok(0);
    }
    match s.parse::<u32>() {
        Ok(v) if (1..=1000).contains(&v) => Ok(v),
        _ => Err(format!(
            "unsupported bitrate {raw:?}; use auto, 8, or 10-1000 Mbps"
        )),
    }
}

/// `ConfigureCodec` + `StreamViewport` + `ConfigureStream` + `NegotiateStream` messages that
/// configure the Host stream.
fn stream_control_messages(
    plan: StreamPlan,
    fps: u8,
    bitrate_mbps: u32,
    yuv444: bool,
    hevc: bool,
) -> Vec<ControlMessage> {
    let auto_fps = fps == 0;
    let auto_bitrate = bitrate_mbps == 0;
    let init_fps = if auto_fps { 30 } else { fps };
    let base_kbps = if auto_bitrate {
        8_000
    } else {
        bitrate_mbps.clamp(1, 1000).saturating_mul(1_000)
    };
    let init_kbps = if yuv444 {
        base_kbps.max(12_000)
    } else {
        base_kbps
    };
    vec![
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
            min_fps: if auto_fps { 30 } else { fps },
            max_fps: if auto_fps { 120 } else { fps },
            min_bitrate_kbps: if yuv444 { 8_000 } else { 2_000 },
            max_bitrate_kbps: if auto_bitrate { 1_000_000 } else { init_kbps },
        },
    ]
}

/// Handles `Auto` window-resize debouncing (400 ms) and live hotkey actions (`Ctrl+Alt+R` / `Ctrl+Alt+S`).
#[allow(clippy::too_many_arguments)]
async fn drive_viewport_controls(
    mut size_rx: UnboundedReceiver<(u32, u32)>,
    mut action_rx: UnboundedReceiver<ViewportAction>,
    out: UnboundedSender<ControlMessage>,
    mut resolution: StreamResolution,
    host: (u32, u32),
    yuv444: bool,
    hevc: bool,
    fps: u8,
    bitrate_mbps: u32,
    mut last: StreamPlan,
    scale_label: Arc<Mutex<String>>,
    hud_note: Arc<Mutex<Option<(String, Instant)>>>,
    hud_notify: Arc<Notify>,
) {
    let plan_fps = if fps == 0 { 30 } else { fps };
    let mut last_window: Option<(u32, u32)> = None;
    let mut pending_resize: Option<tokio::time::Instant> = None;

    loop {
        let sleep_fut = async {
            if let Some(deadline) = pending_resize {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            maybe_size = size_rx.recv() => {
                let Some(size) = maybe_size else {
                    break;
                };
                last_window = Some(size);
                if resolution.follows_window() {
                    pending_resize = Some(tokio::time::Instant::now() + Duration::from_millis(400));
                }
            }
            _ = sleep_fut, if pending_resize.is_some() => {
                pending_resize = None;
                if resolution.follows_window() {
                    let plan = resolution.plan(host, last_window, plan_fps);
                    if plan.output != last.output {
                        last = plan;
                        for msg in stream_control_messages(plan, fps, bitrate_mbps, yuv444, hevc) {
                            if out.send(msg).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            maybe_action = action_rx.recv() => {
                let Some(action) = maybe_action else {
                    break;
                };
                match action {
                    ViewportAction::CycleResolution => {
                        resolution = resolution.next();
                        pending_resize = None;
                        let plan = resolution.plan(host, last_window, plan_fps);
                        last = plan;
                        for msg in stream_control_messages(plan, fps, bitrate_mbps, yuv444, hevc) {
                            if out.send(msg).is_err() {
                                return;
                            }
                        }
                        *hud_note.lock() = Some((
                            format!("Res: {} ({}x{})", resolution.label(), plan.output.0, plan.output.1),
                            Instant::now(),
                        ));
                        hud_notify.notify_one();
                    }
                    ViewportAction::ScaleChanged(mode) => {
                        *scale_label.lock() = mode.short_label().to_string();
                        *hud_note.lock() = Some((
                            format!("Scale: {}", mode.short_label()),
                            Instant::now(),
                        ));
                        hud_notify.notify_one();
                    }
                }
            }
        }
    }
}

/// Viewer-side inputs for the session's network tasks besides the session itself.
struct ViewerStreamSetup {
    resolution: StreamResolution,
    initial_scale: DisplayScaleMode,
    yuv444: bool,
    /// Request H.265/HEVC from the Host (resolved from `--codec` at launch).
    hevc: bool,
    /// One-shot HUD note shown at session start (e.g. H.265 requested but unavailable).
    initial_note: Option<String>,
    fps: u8,
    bitrate_mbps: u32,
    initial_plan: StreamPlan,
    latest_frame: LatestFrameQueue,
    file_rx: UnboundedReceiver<PathBuf>,
    size_rx: UnboundedReceiver<(u32, u32)>,
    action_rx: UnboundedReceiver<ViewportAction>,
}

#[cfg(target_os = "windows")]
mod win_timer {
    #[link(name = "winmm")]
    extern "system" {
        fn timeBeginPeriod(uPeriod: u32) -> u32;
        fn timeEndPeriod(uPeriod: u32) -> u32;
    }

    pub struct HighResTimerGuard(bool);

    impl HighResTimerGuard {
        pub fn enable_1ms() -> Self {
            let ok = unsafe { timeBeginPeriod(1) == 0 };
            Self(ok)
        }
    }

    impl Drop for HighResTimerGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    let _ = timeEndPeriod(1);
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_timer {
    pub struct HighResTimerGuard;
    impl HighResTimerGuard {
        pub fn enable_1ms() -> Self {
            Self
        }
    }
}

fn main() -> anyhow::Result<()> {
    let _timer_guard = win_timer::HighResTimerGuard::enable_1ms();
    enable_per_monitor_dpi_awareness();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let identity = Arc::new(DeviceIdentity::load_or_create(&cli.key_file)?);

    match cli.command {
        Commands::Info => {
            println!(
                "Device Short Code : {}",
                format_short_code_pretty(identity.short_code())
            );
            println!("Public EndpointId : {}", hex::encode(identity.public_bytes()));
            println!("Sample Passcode   : {}", generate_6digit_passcode());
            Ok(())
        }
        Commands::Connect {
            target,
            passcode,
            yuv444,
            resolution,
            scale,
            fps,
            bitrate,
            codec,
        } => {
            let short_label = summarize_target_label(&target);
            let (hevc, codec_note) = codec.resolve_hevc();
            if let Some(note) = codec_note {
                tracing::warn!("{note}");
            }
            let (event_loop, proxy) = build_viewport_loop()?;
            let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
            let (file_tx, file_rx) = tokio::sync::mpsc::unbounded_channel::<PathBuf>();
            let (size_tx, size_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u32)>();
            let (action_tx, action_rx) = tokio::sync::mpsc::unbounded_channel::<ViewportAction>();

            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;

            let plan_fps = if fps == 0 { 30 } else { fps };
            let session = rt.block_on(async {
                let node = AetherNode::bind_viewer(
                    identity,
                    Some(cli.signal_url),
                    cli.relay_url,
                )
                .await?;
                let mut s = node.connect_viewer(&target, &passcode).await?;
                let plan = resolution.plan((s.desktop_width, s.desktop_height), None, plan_fps);
                for msg in stream_control_messages(plan, fps, bitrate, yuv444, hevc) {
                    s.send_control(&msg).await?;
                }
                Ok::<(ViewerSession, StreamPlan), anyhow::Error>((s, plan))
            })?;
            let (session, initial_plan) = session;

            let latest_frame = LatestFrameQueue::default();
            let init_w = session.desktop_width;
            let init_h = session.desktop_height;
            let title = format!("AetherDesk - {short_label}");

            let setup = ViewerStreamSetup {
                resolution,
                initial_scale: scale,
                yuv444,
                hevc,
                initial_note: codec_note.map(str::to_string),
                fps,
                bitrate_mbps: bitrate,
                initial_plan,
                latest_frame: latest_frame.clone(),
                file_rx,
                size_rx,
                action_rx,
            };
            rt.spawn(drive_viewer_network(session, proxy, input_rx, setup));
            run_viewport_blocking(
                event_loop,
                title,
                init_w,
                init_h,
                ViewportSinks {
                    input: input_tx,
                    dropped_files: Some(file_tx),
                    surface_size: Some(size_tx),
                    actions: Some(action_tx),
                    initial_scale: scale,
                    latest_frame: Some(latest_frame),
                },
            )?;
            Ok(())
        }
    }
}

struct DecodeQueueState {
    items: VecDeque<(u32, Bytes)>,
    closed: bool,
    /// Set when the queue overflowed and dropped a broken P-frame chain; the decode thread turns
    /// this into a PLI so the next frame is a clean keyframe.
    overflowed: bool,
}

#[derive(Clone)]
struct BoundedDecodeQueue(Arc<(Mutex<DecodeQueueState>, Condvar)>);

impl BoundedDecodeQueue {
    fn new() -> Self {
        Self(Arc::new((
            Mutex::new(DecodeQueueState {
                items: VecDeque::with_capacity(8),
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
        if g.items.len() >= 8 {
            // Dropping a middle P-frame breaks the reference chain for every later P-frame and
            // causes a long freeze. Discard the whole non-keyframe backlog instead and let the
            // decode thread request one clean IDR.
            g.items.retain(|(_, p)| is_keyframe_packet(p));
            while g.items.len() >= 8 {
                g.items.pop_front();
            }
            g.overflowed = true;
        }
        g.items.push_back((seq, payload));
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

async fn drive_viewer_network(
    session: ViewerSession,
    proxy: ViewportProxy,
    mut input_rx: UnboundedReceiver<InputEvent>,
    setup: ViewerStreamSetup,
) {
    let epoch = Instant::now();
    let granted_caps = session.granted_caps;
    let relay_forced_fb = session.relay_forced;
    let nat_summary_fb = session.nat_summary.clone();
    let file_rx = setup.file_rx;
    let conn_dgram = session.conn.clone();
    let conn_reliable = session.conn.clone();
    let conn_files = session.conn.clone();
    let conn_decode = session.conn.clone();
    let conn_hud = session.conn.clone();
    let proxy_decode = proxy.clone();
    let proxy_stats = proxy.clone();
    let mut ctrl_tx = session.ctrl_tx;
    let (ctrl_out_tx, mut ctrl_out_rx) = tokio::sync::mpsc::unbounded_channel::<ControlMessage>();
    let transfer_note = Arc::new(Mutex::new(
        setup.initial_note.map(|note| (note, Instant::now())),
    ));
    let scale_label = Arc::new(Mutex::new(setup.initial_scale.short_label().to_string()));
    let video_dims = Arc::new(Mutex::new((
        setup.initial_plan.output.0,
        setup.initial_plan.output.1,
    )));
    let hud_notify = Arc::new(Notify::new());

    // Two-way text clipboard sync: local changes go out on BiStream #0, remote text is applied locally.
    let clipboard = if (granted_caps & CAP_CLIPBOARD_SYNC) != 0 {
        let out = ctrl_out_tx.clone();
        match ClipboardBridge::spawn(move |text| {
            out.send(ControlMessage::ClipboardText { text }).is_ok()
        }) {
            Ok(bridge) => Some(bridge),
            Err(err) => {
                tracing::warn!("clipboard sync disabled: {err:#}");
                None
            }
        }
    } else {
        None
    };

    // Window resize tracking (`Auto`) and live viewport hotkeys (`Ctrl+Alt+R` / `Ctrl+Alt+S`).
    let viewport_task = tokio::spawn(drive_viewport_controls(
        setup.size_rx,
        setup.action_rx,
        ctrl_out_tx.clone(),
        setup.resolution,
        (session.desktop_width, session.desktop_height),
        setup.yuv444,
        setup.hevc,
        setup.fps,
        setup.bitrate_mbps,
        setup.initial_plan,
        scale_label.clone(),
        transfer_note.clone(),
        hud_notify.clone(),
    ));

    // Files dropped onto the viewport window are uploaded to the Host one at a time.
    let note_files = transfer_note.clone();
    let file_task = tokio::spawn(aether_net::run_file_upload_queue(
        conn_files,
        file_rx,
        (granted_caps & CAP_FILE_TRANSFER) != 0,
        move |status| *note_files.lock() = Some((status, Instant::now())),
    ));

    let decode_queue = BoundedDecodeQueue::new();
    let _decode_guard = DecodeQueueGuard(decode_queue.clone());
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
    // EWMA of one hardware/software decode call that produced a picture.
    let decode_us = Arc::new(AtomicU32::new(0));

    // 1. Unified single-decoder on a dedicated OS thread with bounded reorder buffer,
    //    decoded plane buffer recycling, PLI recovery & credit ACKs.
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
    let decode_handle = std::thread::spawn(move || {
        let mut decoder = ScreenDecoder::new();
        let mut last_decoded_seq = 0u32;
        let mut last_pli_at = Instant::now() - Duration::from_secs(1);
        let mut pending: BTreeMap<u32, (Bytes, Instant)> = BTreeMap::new();
        let mut last_stall_check = Instant::now();

        let ack_one = ack_seq_decode.clone();
        let fps_one = fps_for_decode.clone();
        let proxy_one = proxy_decode.clone();
        let pli_one = pli_decode.clone();
        let notify_one = notify_decode.clone();
        let dims_one = dims_decode.clone();
        let latest_one = latest_decode.clone();
        let decode_out_one = decode_out_thread.clone();
        let decode_us_one = decode_us_thread.clone();
        let decode_one = move |decoder: &mut ScreenDecoder,
                               seq: u32,
                               payload: &[u8],
                               last_pli_at: &mut Instant|
              -> bool {
            let recycle = latest_one.take_recycle();
            let decode_start = Instant::now();
            match decoder.decode_packet_with_recycle(payload, recycle) {
                Ok(planes) => {
                    ack_one.fetch_max(seq, Ordering::Relaxed);
                    if let Some(planes) = planes {
                        let sample = decode_start.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;
                        let prev = decode_us_one.load(Ordering::Relaxed);
                        decode_us_one.store(
                            if prev == 0 { sample } else { (prev.saturating_mul(7).saturating_add(sample)) / 8 },
                            Ordering::Relaxed,
                        );
                        *dims_one.lock() = (planes.width, planes.height);
                        fps_one.fetch_add(1, Ordering::Relaxed);
                        decode_out_one.fetch_add(1, Ordering::Relaxed);
                        if latest_one.push_latest(planes) {
                            let _ = proxy_one.send_event(ViewportEvent::FrameAvailable);
                        }
                    }
                    notify_one.notify_one();
                    true
                }
                Err(_) => {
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
            let (maybe_item, closed_empty) =
                decode_queue_worker.pop_wait(Duration::from_millis(10));
            if closed_empty {
                break;
            }
            if decode_queue_worker.take_overflow()
                && last_pli_at.elapsed() >= Duration::from_millis(120)
            {
                last_pli_at = Instant::now();
                pli_decode.store(true, Ordering::Relaxed);
                notify_decode.notify_one();
            }
            if let Some((seq, payload)) = maybe_item {
                decode_in_thread.fetch_add(1, Ordering::Relaxed);
                let mut skip_drain = false;
                if is_keyframe_packet(&payload) {
                    if last_decoded_seq != 0 && seq <= last_decoded_seq {
                        skip_drain = true;
                    } else if decode_one(&mut decoder, seq, &payload[..], &mut last_pli_at) {
                        last_decoded_seq = seq;
                        pending.retain(|&s, _| s > last_decoded_seq);
                    }
                } else if seq <= last_decoded_seq {
                    skip_drain = true;
                } else if last_decoded_seq == 0 || seq > last_decoded_seq + 1 {
                    if pending.len() < 8 {
                        pending.entry(seq).or_insert_with(|| (payload, Instant::now()));
                    } else {
                        ack_seq_decode.fetch_max(seq, Ordering::Relaxed);
                        pending.clear();
                        if last_pli_at.elapsed() >= Duration::from_millis(120) {
                            last_pli_at = Instant::now();
                            pli_decode.store(true, Ordering::Relaxed);
                            notify_decode.notify_one();
                        }
                    }
                    skip_drain = true;
                } else if decode_one(&mut decoder, seq, &payload[..], &mut last_pli_at) {
                    last_decoded_seq = seq;
                }

                if !skip_drain {
                    while let Some((next_payload, _)) = pending.remove(&(last_decoded_seq + 1)) {
                        let next_seq = last_decoded_seq + 1;
                        if decode_one(&mut decoder, next_seq, &next_payload[..], &mut last_pli_at) {
                            last_decoded_seq = next_seq;
                        } else {
                            break;
                        }
                    }

                    let mut label = decoder_label.lock();
                    if label.as_str() != decoder.backend_name() {
                        *label = decoder.backend_name().to_string();
                    }
                }
            }

            if last_stall_check.elapsed() >= Duration::from_millis(10) {
                last_stall_check = Instant::now();
                if let Some((&oldest_seq, (_, queued_at))) = pending.iter().next() {
                    let is_direct = aether_net::active_path_stats(&conn_decode)
                        .is_some_and(|p| p.is_direct);
                    let timeout = if last_decoded_seq == 0 {
                        Duration::from_millis(2_000)
                    } else if is_direct {
                        Duration::from_millis(8)
                    } else {
                        Duration::from_millis(40)
                    };
                    if queued_at.elapsed() >= timeout {
                        let max_pending = pending.keys().next_back().copied().unwrap_or(oldest_seq);
                        ack_seq_decode.fetch_max(max_pending, Ordering::Relaxed);
                        pending.clear();
                        if last_decoded_seq > 0 && last_pli_at.elapsed() >= Duration::from_millis(400)
                        {
                            last_pli_at = Instant::now();
                            pli_decode.store(true, Ordering::Relaxed);
                            notify_decode.notify_one();
                        }
                    }
                }
            }
        }
    });

    // 2. Unreliable RS-FEC datagram reassembler
    let decode_q_dgram = decode_queue.clone();
    let loss_dgram = loss_permille_shared.clone();
    let qdelay_dgram = queue_delay_shared.clone();
    let proxy_dgram_close = proxy.clone();
    let dgram_task = tokio::spawn(async move {
        let mut reassembler = FrameReassembler::new(4);
        let mut decay_interval = tokio::time::interval(Duration::from_secs(1));
        decay_interval.tick().await;

        loop {
            tokio::select! {
                dgram_res = ViewerSession::next_datagram(&conn_dgram) => {
                    let Ok(dgram) = dgram_res else {
                        break;
                    };
                    if let IncomingDatagram::VideoShard(raw) = dgram {
                        let now_us = epoch.elapsed().as_micros() as u32;
                        if let Ok(Some(assembled)) = reassembler.push_datagram(raw) {
                            if !assembled.is_synthetic {
                                reassembler.update_arrival_clock(now_us, assembled.capture_ts_us);
                            }
                            decode_q_dgram.push(assembled.frame_seq, assembled.bitstream);
                        }
                    }
                }
                _ = decay_interval.tick() => {
                    let stats = reassembler.snapshot_and_decay_stats();
                    loss_dgram.store(u32::from(stats.loss_rate_permille), Ordering::Relaxed);
                    qdelay_dgram.store(stats.estimated_queuing_delay_us, Ordering::Relaxed);
                }
            }
        }
        let _ = proxy_dgram_close.send_event(ViewportEvent::CloseSession);
    });

    // 2b. Dedicated reliable video UniStream receiver (isolated from BiStream #0 Pong/Cursor)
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
    let hud_wake = hud_notify.clone();
    let telemetry_fb = host_telemetry.clone();
    let decode_in_fb = decode_in.clone();
    let decode_out_fb = decode_out.clone();
    let decode_us_fb = decode_us.clone();
    let latest_fb = setup.latest_frame.clone();
    let target_fps = setup.fps;
    let bitrate_mbps = setup.bitrate_mbps;
    let feedback_task = tokio::spawn(async move {
        let _ = aether_net::write_control_msg(
            &mut ctrl_tx,
            &ControlMessage::Ping {
                sent_ts_us: epoch.elapsed().as_micros() as u64,
            },
        )
        .await;

        let mut ping_hud_interval = tokio::time::interval(Duration::from_millis(500));
        ping_hud_interval.tick().await;
        let mut half_ticks = 0u64;
        let mut last_fps = 0u32;
        let session_started = Instant::now();
        let mut p2p_announced = false;
        let mut relay_explained = false;

        let emit_hud = |fps: u32| {
            let loss_pct = (loss_fb.load(Ordering::Relaxed) as f32) / 10.0;
            let path = aether_net::active_path_stats(&conn_hud);
            let rtt_us = path
                .as_ref()
                .map(|p| p.rtt.as_micros().min(u128::from(u32::MAX)) as u32)
                .unwrap_or_else(|| rtt_fb.load(Ordering::Relaxed));
            let path_str = match &path {
                Some(p) => format!(
                    "{} {:.1}ms {}",
                    p.mode_label,
                    p.rtt.as_secs_f32() * 1000.0,
                    p.peer_addr
                ),
                None => {
                    let rtt_ms = (rtt_us as f32) / 1000.0;
                    if rtt_ms > 0.05 {
                        format!("RTT {rtt_ms:.1}ms")
                    } else {
                        "Connecting".into()
                    }
                }
            };
            let telemetry = telemetry_fb.lock().clone();
            let (wait_us, present_us) = latest_fb.render_timings_us();
            let latency_str = format_latency_stages(
                telemetry.pipeline_us,
                rtt_us,
                decode_us_fb.load(Ordering::Relaxed),
                wait_us,
                present_us,
            );
            let (vw, vh) = *dims_fb.lock();
            let scale_str = scale_fb.lock().clone();
            let fps_cap_str = if target_fps == 0 {
                "Auto".to_string()
            } else {
                target_fps.to_string()
            };
            let br_str = if bitrate_mbps == 0 {
                "Auto".to_string()
            } else {
                format!("{bitrate_mbps}M")
            };
            let mut hud = format!(
                "{path_str} | {latency_str} | {vw}x{vh} [{scale_str}] | {fps}/{fps_cap_str} FPS | {br_str} | Loss {loss_pct:.1}%"
            );
            if let Some((note, at)) = note_fb.lock().as_ref() {
                if at.elapsed() < TRANSFER_NOTE_TTL {
                    hud.push_str(" | ");
                    hud.push_str(note);
                }
            }
            let dec_in = decode_in_fb.swap(0, Ordering::Relaxed);
            let dec_out = decode_out_fb.swap(0, Ordering::Relaxed);
            hud.push_str(&format!(
                " | enc {:.1}ms {}fps drop {} | dec {dec_in}/{dec_out}",
                f64::from(telemetry.encode_us) / 1000.0,
                telemetry.encoded_fps,
                telemetry.drops
            ));
            if !telemetry.encoder.is_empty() {
                hud.push_str(" | ");
                hud.push_str(&telemetry.encoder);
            }
            let decoder_name = decoder_label_hud.lock().clone();
            if !decoder_name.is_empty() {
                hud.push_str(" | ");
                hud.push_str(&decoder_name);
            }
            let _ = proxy_stats.send_event(ViewportEvent::UpdateTitleStats(hud));
        };

        loop {
            tokio::select! {
                Some(out_msg) = ctrl_out_rx.recv() => {
                    if aether_net::write_control_msg(&mut ctrl_tx, &out_msg).await.is_err() {
                        break;
                    }
                }
                _ = notify_fb.notified() => {
                    let req_kf = pli_fb.swap(false, Ordering::Relaxed);
                    let fb = ControlMessage::ReceiverFeedback {
                        highest_frame_seq: ack_seq_fb.load(Ordering::Relaxed),
                        loss_rate_permille: loss_fb.load(Ordering::Relaxed) as u16,
                        queuing_delay_us: qdelay_fb.load(Ordering::Relaxed),
                        request_keyframe: req_kf,
                    };
                    if aether_net::write_control_msg(&mut ctrl_tx, &fb).await.is_err() {
                        break;
                    }
                }
                _ = hud_wake.notified() => {
                    emit_hud(last_fps);
                }
                _ = ping_hud_interval.tick() => {
                    half_ticks = half_ticks.wrapping_add(1);
                    let now_us = epoch.elapsed().as_micros() as u64;
                    let _ = aether_net::write_control_msg(
                        &mut ctrl_tx,
                        &ControlMessage::Ping { sent_ts_us: now_us },
                    )
                    .await;

                    let req_kf = pli_fb.swap(false, Ordering::Relaxed);
                    let fb = ControlMessage::ReceiverFeedback {
                        highest_frame_seq: ack_seq_fb.load(Ordering::Relaxed),
                        loss_rate_permille: loss_fb.load(Ordering::Relaxed) as u16,
                        queuing_delay_us: qdelay_fb.load(Ordering::Relaxed),
                        request_keyframe: req_kf,
                    };
                    if aether_net::write_control_msg(&mut ctrl_tx, &fb).await.is_err() {
                        break;
                    }

                    // Tell the user when hole punching succeeds, or why it has not after 8s.
                    if !relay_forced_fb {
                        if let Some(p) = aether_net::active_path_stats(&conn_hud) {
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
                        emit_hud(last_fps);
                    }
                }
            }
        }
    });

    // 4. Dual-path input sender: sequenced UniStream frames for everything, plus an unreliable datagram
    //    copy of button/key edges. MouseMove is coalesced and paced at <= 125Hz (8ms) while clicks/keys
    //    dispatch immediately with 0ms delay.
    let mut input_sender = DualPathInputSender::new(session.conn.clone(), session.input_tx);
    let conn_input_health = session.conn.clone();
    let input_send_task = tokio::spawn(async move {
        let _ = input_sender
            .send(InputEvent::MouseMove {
                norm_x: 32768,
                norm_y: 32768,
            })
            .await;

        const MOVE_MIN_INTERVAL: Duration = Duration::from_millis(1);
        let mut last_move_sent = Instant::now() - MOVE_MIN_INTERVAL;
        let mut pending_move: Option<InputEvent> = None;

        loop {
            let next_ev = if pending_move.is_some() {
                let elapsed = last_move_sent.elapsed();
                if elapsed >= MOVE_MIN_INTERVAL {
                    pending_move.take()
                } else {
                    let wait = MOVE_MIN_INTERVAL - elapsed;
                    tokio::select! {
                        maybe = input_rx.recv() => match maybe {
                            Some(ev) => Some(ev),
                            None => break,
                        },
                        _ = tokio::time::sleep(wait) => pending_move.take(),
                    }
                }
            } else {
                match input_rx.recv().await {
                    Some(ev) => Some(ev),
                    None => break,
                }
            };

            let Some(mut ev) = next_ev else {
                continue;
            };

            if matches!(ev, InputEvent::MouseMove { .. } | InputEvent::MouseMoveRelative { .. }) {
                while let Ok(peeked) = input_rx.try_recv() {
                    if matches!(peeked, InputEvent::MouseMove { .. } | InputEvent::MouseMoveRelative { .. }) {
                        ev = peeked;
                    } else {
                        if let Err(err) = input_sender.send(ev).await {
                            tracing::debug!("input move send error: {err:#}");
                            if conn_input_health.close_reason().is_some() {
                                return;
                            }
                        }
                        last_move_sent = Instant::now();
                        ev = peeked;
                        break;
                    }
                }
            }

            if matches!(ev, InputEvent::MouseMove { .. } | InputEvent::MouseMoveRelative { .. }) {
                if last_move_sent.elapsed() < MOVE_MIN_INTERVAL {
                    pending_move = Some(ev);
                    continue;
                }
                last_move_sent = Instant::now();
            } else if let Some(move_ev) = pending_move.take() {
                if let Err(err) = input_sender.send(move_ev).await {
                    tracing::debug!("flushed input move send error: {err:#}");
                    if conn_input_health.close_reason().is_some() {
                        return;
                    }
                }
                last_move_sent = Instant::now();
            }

            if let Err(err) = input_sender.send(ev).await {
                tracing::debug!("input send error: {err:#}");
                if conn_input_health.close_reason().is_some() {
                    break;
                }
            }
        }
    });

    // 5. Reliable control stream receiver (IDR keyframes, CursorShape, Pong RTT)
    let mut ctrl_rx = session.ctrl_rx;
    while let Ok(msg) = aether_net::read_control_msg(&mut ctrl_rx).await {
        match msg {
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
                hotspot_x,
                hotspot_y,
                width,
                height,
                rgba_pixels,
                ..
            } => {
                let _ = proxy.send_event(ViewportEvent::UpdateCursorShape {
                    rgba: rgba_pixels,
                    width,
                    height,
                    hotspot_x,
                    hotspot_y,
                });
            }
            ControlMessage::ClipboardText { text } => {
                if let Some(bridge) = &clipboard {
                    bridge.apply_remote(text);
                }
            }
            ControlMessage::HostNotice { text } => {
                *transfer_note.lock() = Some((text, Instant::now()));
                hud_notify.notify_one();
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

    drop(clipboard);
    viewport_task.abort();
    file_task.abort();
    input_send_task.abort();
    feedback_task.abort();
    reliable_video_task.abort();
    dgram_task.abort();
    decode_queue.close();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = decode_handle.join();
    })
    .await;
}
