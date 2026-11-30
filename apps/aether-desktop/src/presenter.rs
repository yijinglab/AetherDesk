use aether_capture::DesktopCapturer;
use aether_codec::ScreenEncoder;
use aether_input::InputInjector;
use aether_media::{packetize_frame_with_fec, AbrController, AbrDecision};
use aether_net::HostSession;
use aether_proto::{ControlMessage, CursorPosDatagram, CAP_INPUT_CONTROL};
use parking_lot::Mutex;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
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
}

pub async fn serve_authenticated_peer(
    session: HostSession,
    stop_flag: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let shared_cfg = Arc::new(Mutex::new(SharedEncoderState {
        decision: AbrDecision {
            target_bitrate_kbps: 10_000,
            max_fps: 60,
            fec_redundancy_ratio: 0.08,
        },
        yuv444: false,
        force_keyframe: true,
        switch_monitor: None,
    }));

    let conn = session.conn.clone();
    let max_dgram = session.max_datagram_size();
    let granted_caps = session.granted_caps;
    let ctrl_tx = Arc::new(tokio::sync::Mutex::new(session.ctrl_tx));

    // 1. Control feedback & stream reconfiguration loop
    let cfg_ctrl = shared_cfg.clone();
    let stop_ctrl = stop_flag.clone();
    let mut ctrl_rx = session.ctrl_rx;
    let ctrl_task = tokio::spawn(async move {
        let mut abr = AbrController::new(10_000, 60);
        while !stop_ctrl.load(Ordering::Relaxed) {
            let Ok(msg) = HostSession::recv_control(&mut ctrl_rx).await else {
                break;
            };
            match msg {
                ControlMessage::ReceiverFeedback {
                    loss_rate_permille,
                    queuing_delay_us,
                    request_keyframe,
                    ..
                } => {
                    let decision = abr.on_feedback(loss_rate_permille, queuing_delay_us);
                    let mut guard = cfg_ctrl.lock();
                    guard.decision = decision;
                    if request_keyframe {
                        guard.force_keyframe = true;
                    }
                }
                ControlMessage::ConfigureStream {
                    max_fps,
                    target_bitrate_kbps,
                    yuv444,
                } => {
                    abr.set_user_limits(target_bitrate_kbps, max_fps);
                    let mut guard = cfg_ctrl.lock();
                    guard.decision.target_bitrate_kbps = target_bitrate_kbps;
                    guard.decision.max_fps = max_fps;
                    guard.yuv444 = yuv444;
                    guard.force_keyframe = true;
                }
                ControlMessage::SwitchMonitor { monitor_index } => {
                    cfg_ctrl.lock().switch_monitor = Some(monitor_index);
                }
                ControlMessage::Disconnect { .. } => break,
                _ => {}
            }
        }
        stop_ctrl.store(true, Ordering::Relaxed);
    });

    // 2. Interactive peripheral input dispatch loop (only if CAP_INPUT_CONTROL was granted)
    let stop_input = stop_flag.clone();
    let mut input_rx = session.input_rx;
    let input_task = tokio::spawn(async move {
        if (granted_caps & CAP_INPUT_CONTROL) == 0 {
            return;
        }
        let Ok(mut injector) = InputInjector::new() else {
            return;
        };
        while !stop_input.load(Ordering::Relaxed) {
            match HostSession::recv_input(&mut input_rx).await {
                Ok(ev) => {
                    let _ = injector.inject(&ev);
                }
                Err(_) => break,
            }
        }
        stop_input.store(true, Ordering::Relaxed);
    });

    // 3. Screen frame capture, tile-delta encode & RS-FEC datagram sender thread
    let stop_cap = stop_flag.clone();
    let ctrl_tx_cursor = ctrl_tx.clone();
    let conn_cap = conn.clone();
    let rt_handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let mut capturer = DesktopCapturer::open_monitor(0)?;
        let (init_w, init_h) = capturer.dimensions();
        let mut encoder = ScreenEncoder::new(init_w, init_h, false);
        let mut frame_seq = 1u32;
        let mut cursor_seq = 1u32;
        let mut last_shape_hash = [0u8; 32];
        let mut last_frame_sent = Instant::now();

        while !stop_cap.load(Ordering::Relaxed) {
            let state_snap = {
                let mut g = shared_cfg.lock();
                let snap = *g;
                g.force_keyframe = false;
                g.switch_monitor = None;
                snap
            };

            if let Some(mon_idx) = state_snap.switch_monitor {
                let _ = capturer.switch_monitor(u32::from(mon_idx));
                encoder.request_keyframe();
            }
            if state_snap.force_keyframe {
                encoder.request_keyframe();
            }
            encoder.update_abr(state_snap.decision.target_bitrate_kbps, state_snap.yuv444);

            let min_interval =
                Duration::from_micros(1_000_000 / u64::from(state_snap.decision.max_fps.max(15)));
            if last_frame_sent.elapsed() < min_interval {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }

            let tick = capturer.poll_next(16)?;

            if let Some(cur) = tick.cursor {
                let dgram = CursorPosDatagram {
                    seq: cursor_seq,
                    x: cur.x,
                    y: cur.y,
                    visible: cur.visible,
                };
                cursor_seq = cursor_seq.wrapping_add(1);
                let _ = conn_cap.send_datagram(dgram.to_bytes());

                if let Some(shape) = cur.shape {
                    if shape.shape_hash != last_shape_hash {
                        last_shape_hash = shape.shape_hash;
                        let msg = ControlMessage::CursorShape {
                            shape_hash: shape.shape_hash,
                            hotspot_x: shape.hotspot_x,
                            hotspot_y: shape.hotspot_y,
                            width: shape.width,
                            height: shape.height,
                            rgba_pixels: shape.rgba_pixels,
                        };
                        let tx_ref = ctrl_tx_cursor.clone();
                        rt_handle.spawn(async move {
                            let mut guard = tx_ref.lock().await;
                            let _ = aether_net::write_control_msg(&mut guard, &msg).await;
                        });
                    }
                }
            }

            if let Some(desktop) = tick.frame {
                let encoded =
                    encoder.encode_bgra(desktop.width, desktop.height, &desktop.bgra_bytes)?;
                let datagrams = packetize_frame_with_fec(
                    &encoded.payload,
                    1,
                    frame_seq,
                    desktop.timestamp_us as u32,
                    encoded.is_keyframe,
                    encoded.is_yuv444,
                    max_dgram,
                    state_snap.decision.fec_redundancy_ratio,
                )?;
                frame_seq = frame_seq.wrapping_add(1);
                last_frame_sent = Instant::now();

                for (idx, dgram) in datagrams.into_iter().enumerate() {
                    if conn_cap.send_datagram(dgram).is_err() {
                        stop_cap.store(true, Ordering::Relaxed);
                        break;
                    }
                    // Gentle micro-pacing on large bursts (>24 shards) to avoid router tail drop
                    if idx > 0 && idx % 24 == 0 {
                        std::thread::yield_now();
                    }
                }
            }
        }
        Ok(())
    })
    .await??;

    stop_flag.store(true, Ordering::Relaxed);
    ctrl_task.abort();
    input_task.abort();
    conn.close(0u32.into(), b"session ended");
    Ok(())
}
