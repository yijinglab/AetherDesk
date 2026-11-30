use aether_codec::ScreenDecoder;
use aether_crypto::DeviceIdentity;
use aether_media::FrameReassembler;
use aether_net::{AetherNode, IncomingDatagram, ViewerSession};
use aether_proto::{summarize_target_label, ControlMessage, InputEvent};
use aether_render::{build_viewport_loop, run_viewport_blocking, ViewportEvent, ViewportProxy};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::mpsc::UnboundedReceiver;

#[derive(Debug, Serialize, Deserialize)]
pub struct ViewerLaunchSpec {
    pub target: String,
    pub passcode: String,
    pub signal_url: String,
    pub yuv444: bool,
}

/// Spawns a dedicated child OS process (`aether-desktop.exe --internal-viewer`) so each remote
/// desktop window owns an independent `winit` EventLoop and isolated DX12/GPU swapchain.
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

        let mut child = match Command::new(exe_path)
            .arg("--internal-viewer")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(err) => {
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

        match child.wait_with_output() {
            Ok(out) if out.status.success() => {
                on_status(format!("Session ended ({short_label})"));
            }
            Ok(out) => {
                let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let summary: String = err_txt
                    .lines()
                    .last()
                    .unwrap_or("viewer exited with error")
                    .chars()
                    .take(80)
                    .collect();
                on_status(format!("Session error: {summary}"));
            }
            Err(err) => {
                on_status(format!("Viewer wait error: {err}"));
            }
        }
    });
}

/// Entrypoint executed inside the dedicated `--internal-viewer` child process.
pub fn run_isolated_viewer_from_stdin() -> anyhow::Result<()> {
    let mut raw_stdin = Vec::new();
    std::io::stdin().read_to_end(&mut raw_stdin)?;
    let spec: ViewerLaunchSpec = serde_json::from_slice(&raw_stdin)?;
    let short_label = summarize_target_label(&spec.target);

    let (event_loop, proxy) = build_viewport_loop()?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let ephemeral_id = Arc::new(DeviceIdentity::generate_ephemeral());

    let session = rt.block_on(async {
        let node = AetherNode::bind(ephemeral_id, Some(spec.signal_url.clone()), None).await?;
        let mut s = node.connect_viewer(&spec.target, &spec.passcode).await?;
        s.send_control(&ControlMessage::ConfigureStream {
            max_fps: 60,
            target_bitrate_kbps: if spec.yuv444 { 18_000 } else { 10_000 },
            yuv444: spec.yuv444,
        })
        .await?;
        Ok::<ViewerSession, anyhow::Error>(s)
    })?;

    let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
    let init_w = session.desktop_width;
    let init_h = session.desktop_height;
    let title = format!("AetherDesk - {short_label}");

    let net_handle = rt.spawn(run_viewer_streams(session, proxy, input_rx));
    let res = run_viewport_blocking(event_loop, title, init_w, init_h, input_tx);
    net_handle.abort();
    res
}

async fn run_viewer_streams(
    session: ViewerSession,
    proxy: ViewportProxy,
    mut input_rx: UnboundedReceiver<InputEvent>,
) {
    let conn_dgram = session.conn.clone();
    let proxy_dgram = proxy.clone();
    let mut ctrl_tx = session.ctrl_tx;

    let dgram_task = tokio::spawn(async move {
        let mut reassembler = FrameReassembler::new(4);
        let mut decoder = ScreenDecoder::new();
        let epoch = Instant::now();
        let mut fps = 0u32;
        let mut last_report = Instant::now();

        while let Ok(dgram) = ViewerSession::next_datagram(&conn_dgram).await {
            if let IncomingDatagram::VideoShard(raw) = dgram {
                let now_us = epoch.elapsed().as_micros() as u32;
                if let Ok(Some(assembled)) = reassembler.push_datagram(raw) {
                    reassembler.update_arrival_clock(now_us, assembled.capture_ts_us);
                    if let Ok(planes) = decoder.decode_packet(&assembled.bitstream) {
                        fps += 1;
                        let _ = proxy_dgram.send_event(ViewportEvent::PresentFrame(planes));
                    }
                }
            }

            if last_report.elapsed() >= Duration::from_millis(500) {
                let stats = reassembler.snapshot_and_decay_stats();
                let _ = aether_net::write_control_msg(
                    &mut ctrl_tx,
                    &ControlMessage::ReceiverFeedback {
                        highest_frame_seq: stats.highest_frame_seq,
                        loss_rate_permille: stats.loss_rate_permille,
                        queuing_delay_us: stats.estimated_queuing_delay_us,
                        request_keyframe: false,
                    },
                )
                .await;

                if last_report.elapsed() >= Duration::from_secs(1) {
                    let loss_pct = f32::from(stats.loss_rate_permille) / 10.0;
                    let q_ms = (stats.estimated_queuing_delay_us as f32) / 1000.0;
                    let _ = proxy_dgram.send_event(ViewportEvent::UpdateTitleStats(format!(
                        "{fps} FPS | Loss {loss_pct:.1}% | Queue {q_ms:.1}ms"
                    )));
                    fps = 0;
                    last_report = Instant::now();
                }
            }
        }
        let _ = proxy_dgram.send_event(ViewportEvent::CloseSession);
    });

    // Pure async input sender (coalesces bursty 1000Hz MouseMove events while preserving every click/key!)
    let mut input_tx_stream = session.input_tx;
    let input_send_task = tokio::spawn(async move {
        while let Some(mut ev) = input_rx.recv().await {
            if matches!(ev, InputEvent::MouseMove { .. }) {
                // Coalesce queued back-to-back MouseMove events, stopping immediately before any click/key!
                while let Ok(peeked) = input_rx.try_recv() {
                    if matches!(peeked, InputEvent::MouseMove { .. }) {
                        ev = peeked;
                    } else {
                        // Flush latest MouseMove first, then send the non-move event immediately!
                        if let Ok(move_framed) = ev.encode_framed() {
                            if input_tx_stream.write_all(&move_framed).await.is_err() {
                                return;
                            }
                        }
                        ev = peeked;
                        break;
                    }
                }
            }

            if let Ok(framed) = ev.encode_framed() {
                if input_tx_stream.write_all(&framed).await.is_err() {
                    break;
                }
            }
        }
    });

    let mut ctrl_rx = session.ctrl_rx;
    while let Ok(msg) = aether_net::read_control_msg(&mut ctrl_rx).await {
        if let ControlMessage::CursorShape {
            hotspot_x,
            hotspot_y,
            width,
            height,
            rgba_pixels,
            ..
        } = msg
        {
            let _ = proxy.send_event(ViewportEvent::UpdateCursorShape {
                rgba: rgba_pixels,
                width,
                height,
                hotspot_x,
                hotspot_y,
            });
        }
    }

    input_send_task.abort();
    dgram_task.abort();
}
