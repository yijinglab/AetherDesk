use aether_codec::{is_keyframe_packet, ScreenDecoder, StreamPlan, StreamResolution};
use aether_crypto::{generate_6digit_passcode, DeviceIdentity};
use aether_input::{enable_per_monitor_dpi_awareness, ClipboardBridge};
use aether_media::FrameReassembler;
use aether_net::{AetherNode, DualPathInputSender, IncomingDatagram, ViewerSession};
use aether_proto::{
    format_short_code_pretty, summarize_target_label, ControlMessage, InputEvent,
    CAP_CLIPBOARD_SYNC, CAP_FILE_TRANSFER,
};
use aether_render::{
    build_viewport_loop, run_viewport_blocking, ViewportEvent, ViewportProxy, ViewportSinks,
};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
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

/// How long a file-transfer status line stays in the viewport title after its last update.
const TRANSFER_NOTE_TTL: Duration = Duration::from_secs(8);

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
        /// Stream resolution: auto (follow the window), 1080p/1k, 1440p/2k or 2160p/4k
        #[arg(long, default_value = "auto", value_parser = parse_resolution)]
        resolution: StreamResolution,
    },
}

fn parse_resolution(raw: &str) -> Result<StreamResolution, String> {
    StreamResolution::parse(raw)
        .ok_or_else(|| format!("unknown resolution {raw:?}; use auto, 1080p, 1440p or 2160p"))
}

/// Frame rate requested from the Host.
const STREAM_FPS: u8 = 60;

/// `StreamViewport` + `ConfigureStream` messages that ask the Host for `plan`.
fn stream_control_messages(plan: StreamPlan, yuv444: bool) -> [ControlMessage; 2] {
    [
        ControlMessage::StreamViewport {
            max_width: plan.max_output.0,
            max_height: plan.max_output.1,
        },
        ControlMessage::ConfigureStream {
            max_fps: STREAM_FPS,
            target_bitrate_kbps: if yuv444 {
                plan.bitrate_kbps.max(12_000)
            } else {
                plan.bitrate_kbps
            },
            yuv444,
        },
    ]
}

/// With `auto` resolution, asks the Host for a new stream size whenever the viewport window is
/// resized (debounced 400 ms), and only when the encoded size would actually change.
async fn follow_viewport_size(
    mut size_rx: UnboundedReceiver<(u32, u32)>,
    out: UnboundedSender<ControlMessage>,
    resolution: StreamResolution,
    host: (u32, u32),
    yuv444: bool,
    mut last: StreamPlan,
) {
    if !resolution.follows_window() {
        return;
    }
    while let Some(mut size) = size_rx.recv().await {
        loop {
            match tokio::time::timeout(Duration::from_millis(400), size_rx.recv()).await {
                Ok(Some(next)) => size = next,
                Ok(None) => return,
                Err(_) => break,
            }
        }
        let plan = resolution.plan(host, Some(size), STREAM_FPS);
        if plan.output == last.output {
            continue;
        }
        last = plan;
        for msg in stream_control_messages(plan, yuv444) {
            if out.send(msg).is_err() {
                return;
            }
        }
    }
}

/// Viewer-side inputs for the session's network tasks besides the session itself.
struct ViewerStreamSetup {
    resolution: StreamResolution,
    yuv444: bool,
    initial_plan: StreamPlan,
    file_rx: UnboundedReceiver<PathBuf>,
    size_rx: UnboundedReceiver<(u32, u32)>,
}

fn main() -> anyhow::Result<()> {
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
        } => {
            let short_label = summarize_target_label(&target);
            let (event_loop, proxy) = build_viewport_loop()?;
            let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
            let (file_tx, file_rx) = tokio::sync::mpsc::unbounded_channel::<PathBuf>();
            let (size_tx, size_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, u32)>();

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;

            let session = rt.block_on(async {
                let node = AetherNode::bind(
                    identity,
                    Some(cli.signal_url),
                    cli.relay_url,
                )
                .await?;
                let mut s = node.connect_viewer(&target, &passcode).await?;
                let plan = resolution.plan((s.desktop_width, s.desktop_height), None, STREAM_FPS);
                for msg in stream_control_messages(plan, yuv444) {
                    s.send_control(&msg).await?;
                }
                Ok::<(ViewerSession, StreamPlan), anyhow::Error>((s, plan))
            })?;
            let (session, initial_plan) = session;

            let init_w = session.desktop_width;
            let init_h = session.desktop_height;
            let title = format!("AetherDesk - {short_label}");

            let setup = ViewerStreamSetup {
                resolution,
                yuv444,
                initial_plan,
                file_rx,
                size_rx,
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
                },
            )?;
            Ok(())
        }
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
    let file_rx = setup.file_rx;
    let conn_dgram = session.conn.clone();
    let conn_reliable = session.conn.clone();
    let conn_files = session.conn.clone();
    let proxy_decode = proxy.clone();
    let proxy_stats = proxy.clone();
    let mut ctrl_tx = session.ctrl_tx;
    let (ctrl_out_tx, mut ctrl_out_rx) = tokio::sync::mpsc::unbounded_channel::<ControlMessage>();
    let transfer_note = Arc::new(Mutex::new(None::<(String, Instant)>));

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

    // Auto resolution: keep the stream at the viewport window size.
    let viewport_task = tokio::spawn(follow_viewport_size(
        setup.size_rx,
        ctrl_out_tx.clone(),
        setup.resolution,
        (session.desktop_width, session.desktop_height),
        setup.yuv444,
        setup.initial_plan,
    ));

    // Files dropped onto the viewport window are uploaded to the Host one at a time.
    let note_files = transfer_note.clone();
    let file_task = tokio::spawn(aether_net::run_file_upload_queue(
        conn_files,
        file_rx,
        (granted_caps & CAP_FILE_TRANSFER) != 0,
        move |status| *note_files.lock() = Some((status, Instant::now())),
    ));

    let (decode_tx, mut decode_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, Bytes)>();
    let fps_counter = Arc::new(AtomicU32::new(0));
    let highest_acked_seq = Arc::new(AtomicU32::new(0));
    let loss_permille_shared = Arc::new(AtomicU32::new(0));
    let queue_delay_shared = Arc::new(AtomicU32::new(0));
    let latest_rtt_us = Arc::new(AtomicU32::new(0));
    let need_pli_keyframe = Arc::new(AtomicBool::new(false));
    let ack_notify = Arc::new(Notify::new());

    // 1. Unified single-decoder with bounded BiStream/Datagram reorder buffer, PLI recovery & credit ACKs
    let fps_for_decode = fps_counter.clone();
    let ack_seq_decode = highest_acked_seq.clone();
    let pli_decode = need_pli_keyframe.clone();
    let notify_decode = ack_notify.clone();
    let decoder_label = Arc::new(Mutex::new(String::new()));
    let decoder_label_hud = decoder_label.clone();
    let decode_task = tokio::spawn(async move {
        let mut decoder = ScreenDecoder::new();
        let mut last_decoded_seq = 0u32;
        let mut last_pli_at = Instant::now() - Duration::from_secs(1);
        let mut pending: BTreeMap<u32, (Bytes, Instant)> = BTreeMap::new();
        let mut flush_interval = tokio::time::interval(Duration::from_millis(20));

        // Feeds one packet to the decoder and reports whether it was consumed. A packet consumed
        // without a picture (e.g. a hardware decoder still warming up) counts as decoded so the
        // reorder logic does not stall; a decode error asks the Host for a keyframe.
        let ack_one = ack_seq_decode.clone();
        let fps_one = fps_for_decode.clone();
        let proxy_one = proxy_decode.clone();
        let pli_one = pli_decode.clone();
        let notify_one = notify_decode.clone();
        let decode_one = move |decoder: &mut ScreenDecoder,
                               seq: u32,
                               payload: &[u8],
                               last_pli_at: &mut Instant|
              -> bool {
            match decoder.decode_packet(payload) {
                Ok(planes) => {
                    ack_one.fetch_max(seq, Ordering::Relaxed);
                    if let Some(planes) = planes {
                        fps_one.fetch_add(1, Ordering::Relaxed);
                        let _ = proxy_one.send_event(ViewportEvent::PresentFrame(planes));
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
            tokio::select! {
                maybe_item = decode_rx.recv() => {
                    let Some((seq, payload)) = maybe_item else {
                        break;
                    };

                    if is_keyframe_packet(&payload) {
                        if last_decoded_seq != 0 && seq <= last_decoded_seq {
                            continue;
                        }
                        if decode_one(&mut decoder, seq, &payload[..], &mut last_pli_at) {
                            last_decoded_seq = seq;
                            pending.retain(|&s, _| s > last_decoded_seq);
                        }
                    } else if seq <= last_decoded_seq {
                        continue;
                    } else if last_decoded_seq == 0 || seq > last_decoded_seq + 1 {
                        if pending.len() < 8 {
                            pending.entry(seq).or_insert_with(|| (payload, Instant::now()));
                        } else {
                            // Too many frames queued behind a genuine loss: advance credit window and request IDR
                            ack_seq_decode.fetch_max(seq, Ordering::Relaxed);
                            pending.clear();
                            if last_pli_at.elapsed() >= Duration::from_millis(120) {
                                last_pli_at = Instant::now();
                                pli_decode.store(true, Ordering::Relaxed);
                                notify_decode.notify_one();
                            }
                        }
                        continue;
                    } else if decode_one(&mut decoder, seq, &payload[..], &mut last_pli_at) {
                        last_decoded_seq = seq;
                    }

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
                _ = flush_interval.tick() => {
                    if let Some((&oldest_seq, (_, queued_at))) = pending.iter().next() {
                        let timeout = if last_decoded_seq == 0 {
                            Duration::from_millis(2_000)
                        } else {
                            Duration::from_millis(250)
                        };
                        if queued_at.elapsed() >= timeout {
                            let max_pending = pending.keys().next_back().copied().unwrap_or(oldest_seq);
                            ack_seq_decode.fetch_max(max_pending, Ordering::Relaxed);
                            pending.clear();
                            if last_decoded_seq > 0 && last_pli_at.elapsed() >= Duration::from_millis(400) {
                                last_pli_at = Instant::now();
                                pli_decode.store(true, Ordering::Relaxed);
                                notify_decode.notify_one();
                            }
                        }
                    }
                }
            }
        }
    });

    // 2. Unreliable RS-FEC datagram reassembler
    let decode_tx_dgram = decode_tx.clone();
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
                            reassembler.update_arrival_clock(now_us, assembled.capture_ts_us);
                            let _ = decode_tx_dgram.send((assembled.frame_seq, assembled.bitstream));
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
    let decode_tx_rel = decode_tx.clone();
    let reliable_video_task = tokio::spawn(async move {
        while let Ok(mut rel_rx) = conn_reliable.accept_uni().await {
            while let Ok(msg) = aether_net::read_control_msg(&mut rel_rx).await {
                if let ControlMessage::VideoFrameReliable {
                    frame_seq, payload, ..
                } = msg
                {
                    let _ = decode_tx_rel.send((frame_seq, Bytes::from(payload)));
                }
            }
        }
    });

    // 3. Fast credit-ACK sender + 1Hz Ping/Pong RTT & HUD telemetry updater
    let ack_seq_fb = highest_acked_seq.clone();
    let loss_fb = loss_permille_shared.clone();
    let qdelay_fb = queue_delay_shared.clone();
    let pli_fb = need_pli_keyframe.clone();
    let notify_fb = ack_notify.clone();
    let fps_fb = fps_counter.clone();
    let rtt_fb = latest_rtt_us.clone();
    let note_fb = transfer_note.clone();
    let feedback_task = tokio::spawn(async move {
        let _ = aether_net::write_control_msg(
            &mut ctrl_tx,
            &ControlMessage::Ping {
                sent_ts_us: epoch.elapsed().as_micros() as u64,
            },
        )
        .await;

        let mut hud_interval = tokio::time::interval(Duration::from_secs(1));
        hud_interval.tick().await;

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
                _ = hud_interval.tick() => {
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

                    let fps = fps_fb.swap(0, Ordering::Relaxed);
                    let loss_pct = (loss_fb.load(Ordering::Relaxed) as f32) / 10.0;
                    let rtt_ms = (rtt_fb.load(Ordering::Relaxed) as f32) / 1000.0;
                    let hud = if rtt_ms > 0.05 {
                        format!("{fps} FPS | RTT {rtt_ms:.1}ms | Loss {loss_pct:.1}%")
                    } else {
                        format!("{fps} FPS | Loss {loss_pct:.1}%")
                    };
                    let decoder_name = decoder_label_hud.lock().clone();
                    let hud = if decoder_name.is_empty() {
                        hud
                    } else {
                        format!("{hud} | {decoder_name}")
                    };
                    let hud = match note_fb.lock().as_ref() {
                        Some((note, at)) if at.elapsed() < TRANSFER_NOTE_TTL => {
                            format!("{hud} | {note}")
                        }
                        _ => hud,
                    };
                    let _ = proxy_stats.send_event(ViewportEvent::UpdateTitleStats(hud));
                }
            }
        }
    });

    // 4. Dual-path input sender: sequenced UniStream frames for everything, plus an unreliable datagram
    //    copy of button/key edges. 1000Hz mouse moves are coalesced before sending.
    let mut input_sender = DualPathInputSender::new(session.conn.clone(), session.input_tx);
    let input_send_task = tokio::spawn(async move {
        let _ = input_sender
            .send(InputEvent::MouseMove {
                norm_x: 32768,
                norm_y: 32768,
            })
            .await;

        while let Some(mut ev) = input_rx.recv().await {
            if matches!(ev, InputEvent::MouseMove { .. }) {
                while let Ok(peeked) = input_rx.try_recv() {
                    if matches!(peeked, InputEvent::MouseMove { .. }) {
                        ev = peeked;
                    } else {
                        if input_sender.send(ev).await.is_err() {
                            return;
                        }
                        ev = peeked;
                        break;
                    }
                }
            }

            if input_sender.send(ev).await.is_err() {
                break;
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
                let _ = decode_tx.send((frame_seq, Bytes::from(payload)));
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
    decode_task.abort();
}
