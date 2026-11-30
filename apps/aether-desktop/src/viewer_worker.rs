use aether_codec::ScreenDecoder;
use aether_media::FrameReassembler;
use aether_net::{AetherNode, IncomingDatagram, ViewerSession};
use aether_proto::{ControlMessage, InputEvent};
use aether_render::{build_viewport_loop, run_viewport_blocking, ViewportEvent};
use std::time::{Duration, Instant};

pub fn spawn_remote_viewer_window(
    rt_handle: tokio::runtime::Handle,
    node: AetherNode,
    target: String,
    passcode: String,
    yuv444: bool,
    on_status: impl Fn(String) + Send + Sync + 'static,
) {
    std::thread::spawn(move || {
        on_status(format!("Connecting to {target}..."));

        let session_res = rt_handle.block_on(async {
            let mut session = node.connect_viewer(&target, &passcode).await?;
            session
                .send_control(&ControlMessage::ConfigureStream {
                    max_fps: 60,
                    target_bitrate_kbps: if yuv444 { 18_000 } else { 10_000 },
                    yuv444,
                })
                .await?;
            Ok::<ViewerSession, anyhow::Error>(session)
        });

        let session = match session_res {
            Ok(s) => s,
            Err(err) => {
                on_status(format!("Connection failed: {err}"));
                return;
            }
        };

        let Ok((event_loop, proxy)) = build_viewport_loop() else {
            on_status("Failed to initialize DX12 viewport window".into());
            return;
        };

        on_status(format!("Connected to {target}"));
        let (input_tx, input_rx) = crossbeam_channel::bounded::<InputEvent>(256);
        let init_w = session.desktop_width;
        let init_h = session.desktop_height;
        let title = format!("AetherDesk Session - {target}");

        let net_handle = rt_handle.spawn(run_viewer_streams(session, proxy, input_rx));
        let _ = run_viewport_blocking(event_loop, title, init_w, init_h, input_tx);
        net_handle.abort();
        on_status("Remote session closed.".into());
    });
}

async fn run_viewer_streams(
    session: ViewerSession,
    proxy: winit::event_loop::EventLoopProxy<ViewportEvent>,
    input_rx: crossbeam_channel::Receiver<InputEvent>,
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

    let mut input_tx_stream = session.input_tx;
    tokio::task::spawn_blocking(move || {
        let handle = tokio::runtime::Handle::current();
        while let Ok(ev) = input_rx.recv() {
            if let Ok(framed) = ev.encode_framed() {
                if handle.block_on(input_tx_stream.write_all(&framed)).is_err() {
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

    dgram_task.abort();
}
