use aether_capture::{CapturedDesktopFrame, DesktopCapturer};
use aether_codec::ScreenEncoder;
use aether_input::InputInjector;
use aether_media::{packetize_frame_with_fec, AbrController, AbrDecision};
use aether_net::HostSession;
use aether_proto::{ControlMessage, CursorPosDatagram, CAP_INPUT_CONTROL};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

/// Threshold above which burst frames ride the flow-controlled QUIC video UniStream instead of UDP datagrams.
const RELIABLE_FRAME_THRESHOLD_BYTES: usize = 28 * 1024;
/// Maximum unacknowledged frames allowed in flight before overwriting stale frames at the source,
/// preventing QUIC's send buffer from accumulating multi-second relay queues.
const MAX_IN_FLIGHT_FRAMES: u32 = 6;
/// Only advance credit window after a genuine 2.5s feedback stall (must exceed overseas relay RTT).
const STALL_RECOVERY_TIMEOUT: Duration = Duration::from_millis(2_500);

#[derive(Clone, Copy)]
struct SharedEncoderState {
    decision: AbrDecision,
    yuv444: bool,
    force_keyframe: bool,
    switch_monitor: Option<u8>,
    highest_acked_seq: u32,
    last_ack_at: Instant,
}

/// Capacity-1 overwrite slot decoupling DXGI screen capture from network congestion.
/// When the network is slower than 60 FPS, newer desktop frames overwrite unencoded older ones in O(1).
struct LatestFrameSlot {
    latest: Mutex<Option<CapturedDesktopFrame>>,
    cv: Condvar,
}

impl LatestFrameSlot {
    fn new() -> Self {
        Self {
            latest: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn store(&self, frame: CapturedDesktopFrame) {
        *self.latest.lock() = Some(frame);
        self.cv.notify_one();
    }

    fn take_wait(&self, timeout: Duration) -> Option<CapturedDesktopFrame> {
        let mut guard = self.latest.lock();
        if guard.is_none() {
            self.cv.wait_for(&mut guard, timeout);
        }
        guard.take()
    }
}

pub async fn serve_authenticated_peer(
    session: HostSession,
    stop_flag: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let shared_cfg = Arc::new(Mutex::new(SharedEncoderState {
        decision: AbrDecision {
            target_bitrate_kbps: 3_000,
            max_fps: 60,
            fec_redundancy_ratio: 0.12,
        },
        yuv444: false,
        force_keyframe: true,
        switch_monitor: None,
        highest_acked_seq: 0,
        last_ack_at: Instant::now(),
    }));

    let active_monitor = Arc::new(AtomicU32::new(0));
    let conn = session.conn.clone();
    let max_dgram = session.max_datagram_size();
    let granted_caps = session.granted_caps;
    let ctrl_tx = Arc::new(tokio::sync::Mutex::new(session.ctrl_tx));
    let video_reliable_tx = Arc::new(tokio::sync::Mutex::new(conn.open_uni().await.ok()));
    let frame_sent_times = Arc::new(Mutex::new(VecDeque::<(u32, Instant)>::with_capacity(64)));

    // 1. Control feedback, Ping/Pong RTT echo & stream reconfiguration loop
    let cfg_ctrl = shared_cfg.clone();
    let mon_ctrl = active_monitor.clone();
    let stop_ctrl = stop_flag.clone();
    let ctrl_tx_pong = ctrl_tx.clone();
    let sent_times_ctrl = frame_sent_times.clone();
    let mut ctrl_rx = session.ctrl_rx;
    let ctrl_task = tokio::spawn(async move {
        let mut abr = AbrController::new(3_000, 60);
        while !stop_ctrl.load(Ordering::Relaxed) {
            let Ok(msg) = HostSession::recv_control(&mut ctrl_rx).await else {
                break;
            };
            match msg {
                ControlMessage::ReceiverFeedback {
                    highest_frame_seq,
                    loss_rate_permille,
                    queuing_delay_us,
                    request_keyframe,
                } => {
                    let measured_rtt_us = {
                        let mut times = sent_times_ctrl.lock();
                        let mut rtt = 0u32;
                        while let Some(&(seq, ts)) = times.front() {
                            if seq <= highest_frame_seq {
                                if seq == highest_frame_seq {
                                    rtt = ts.elapsed().as_micros() as u32;
                                }
                                times.pop_front();
                            } else {
                                break;
                            }
                        }
                        rtt
                    };
                    let decision = abr.on_network_sample(
                        loss_rate_permille,
                        queuing_delay_us,
                        measured_rtt_us,
                    );
                    let mut guard = cfg_ctrl.lock();
                    guard.decision = decision;
                    if highest_frame_seq >= guard.highest_acked_seq {
                        guard.highest_acked_seq = highest_frame_seq;
                        guard.last_ack_at = Instant::now();
                    }
                    if request_keyframe {
                        guard.force_keyframe = true;
                    }
                }
                ControlMessage::Ping { sent_ts_us } => {
                    let pong = ControlMessage::Pong {
                        echo_ts_us: sent_ts_us,
                    };
                    let tx_ref = ctrl_tx_pong.clone();
                    tokio::spawn(async move {
                        let mut guard = tx_ref.lock().await;
                        let _ = aether_net::write_control_msg(&mut guard, &pong).await;
                    });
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
                    mon_ctrl.store(u32::from(monitor_index), Ordering::Relaxed);
                    cfg_ctrl.lock().switch_monitor = Some(monitor_index);
                }
                ControlMessage::Disconnect { .. } => break,
                _ => {}
            }
        }
        stop_ctrl.store(true, Ordering::Relaxed);
    });

    // 2. Async unidirectional peripheral input receiver
    let stop_input = stop_flag.clone();
    let conn_input = conn.clone();
    let mon_input = active_monitor.clone();
    let input_task = tokio::spawn(async move {
        if (granted_caps & CAP_INPUT_CONTROL) == 0 {
            tracing::warn!("input control capability not granted for this session");
            return;
        }
        let Ok(mut input_rx) = conn_input.accept_uni().await else {
            tracing::warn!("failed to accept viewer unidirectional input stream");
            return;
        };
        let Ok(mut injector) = InputInjector::new() else {
            tracing::warn!("failed to initialize InputInjector");
            return;
        };
        tracing::info!("Host input injector ready and listening on viewer UniStream");
        let mut last_inject_warn = Instant::now() - Duration::from_secs(10);
        while !stop_input.load(Ordering::Relaxed) {
            match HostSession::recv_input(&mut input_rx).await {
                Ok(ev) => {
                    injector.set_monitor_index(mon_input.load(Ordering::Relaxed));
                    if let Err(err) = injector.inject(&ev) {
                        if last_inject_warn.elapsed() >= Duration::from_secs(3) {
                            last_inject_warn = Instant::now();
                            tracing::warn!("SendInput failed: {err:#}");
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!("viewer input stream closed: {err:#}");
                    break;
                }
            }
        }
    });

    // 3a. Dedicated DXGI Capture + Hardware Cursor Thread (writes pixels to capacity-1 overwrite slot)
    let frame_slot = Arc::new(LatestFrameSlot::new());
    let slot_producer = frame_slot.clone();
    let stop_cap = stop_flag.clone();
    let cfg_cap = shared_cfg.clone();
    let ctrl_tx_cursor = ctrl_tx.clone();
    let conn_cap = conn.clone();
    let rt_cap = tokio::runtime::Handle::current();

    std::thread::spawn(move || {
        let Ok(mut capturer) = DesktopCapturer::open_monitor(0) else {
            stop_cap.store(true, Ordering::Relaxed);
            return;
        };
        let mut cursor_seq = 1u32;
        let mut last_shape_hash = [0u8; 32];

        while !stop_cap.load(Ordering::Relaxed) && conn_cap.close_reason().is_none() {
            let switch_mon = {
                let mut g = cfg_cap.lock();
                g.switch_monitor.take()
            };
            if let Some(mon_idx) = switch_mon {
                let _ = capturer.switch_monitor(u32::from(mon_idx));
                cfg_cap.lock().force_keyframe = true;
            }

            let Ok(tick) = capturer.poll_next(12) else {
                break;
            };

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
                        rt_cap.spawn(async move {
                            let mut guard = tx_ref.lock().await;
                            let _ = aether_net::write_control_msg(&mut guard, &msg).await;
                        });
                    }
                }
            }

            if let Some(desktop) = tick.frame {
                slot_producer.store(desktop);
            }
        }
        stop_cap.store(true, Ordering::Relaxed);
    });

    // 3b. H.264 / YUV444 Encoder + Credit-Paced Sender Thread (video never blocks BiStream #0 Pong/Cursor!)
    let stop_enc = stop_flag.clone();
    let ctrl_tx_fallback = ctrl_tx.clone();
    let rel_tx_sender = video_reliable_tx.clone();
    let sent_times_enc = frame_sent_times.clone();
    let conn_enc = conn.clone();
    let rt_enc = tokio::runtime::Handle::current();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();

    std::thread::spawn(move || {
        let result = (|| -> anyhow::Result<()> {
            let (init_w, init_h) = DesktopCapturer::primary_screen_dimensions();
            let mut encoder = ScreenEncoder::new(init_w, init_h, false);
            let mut frame_seq = 1u32;
            let mut last_frame_sent = Instant::now();

            while !stop_enc.load(Ordering::Relaxed) && conn_enc.close_reason().is_none() {
                let state_snap = *shared_cfg.lock();
                let min_interval = Duration::from_micros(
                    1_000_000 / u64::from(state_snap.decision.max_fps.max(15)),
                );
                if frame_seq > 1 && last_frame_sent.elapsed() < min_interval {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }

                // Enforce strict in-flight frame cap so slow relays drop intermediate frames in LatestFrameSlot
                let sent_seq = frame_seq.saturating_sub(1);
                let in_flight = sent_seq.saturating_sub(state_snap.highest_acked_seq);
                if in_flight >= MAX_IN_FLIGHT_FRAMES {
                    if state_snap.last_ack_at.elapsed() < STALL_RECOVERY_TIMEOUT {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    } else {
                        // Advance credit window after genuine stall without triggering an IDR storm
                        let mut g = shared_cfg.lock();
                        g.highest_acked_seq = sent_seq;
                        g.last_ack_at = Instant::now();
                    }
                }

                let Some(desktop) = frame_slot.take_wait(Duration::from_millis(16)) else {
                    continue;
                };

                let (force_kf, yuv444, bitrate_kbps, fec_ratio) = {
                    let mut g = shared_cfg.lock();
                    let fk = g.force_keyframe;
                    g.force_keyframe = false;
                    (
                        fk,
                        g.yuv444,
                        g.decision.target_bitrate_kbps,
                        g.decision.fec_redundancy_ratio,
                    )
                };

                if force_kf {
                    encoder.request_keyframe();
                }
                encoder.update_abr(bitrate_kbps, yuv444);

                let encoded =
                    encoder.encode_bgra(desktop.width, desktop.height, &desktop.bgra_bytes)?;
                let seq = frame_seq;
                frame_seq = frame_seq.wrapping_add(1);
                last_frame_sent = Instant::now();
                let ts_us = desktop.timestamp_us as u32;

                {
                    let mut times = sent_times_enc.lock();
                    if times.len() >= 64 {
                        times.pop_front();
                    }
                    times.push_back((seq, last_frame_sent));
                }

                if encoded.is_keyframe || encoded.payload.len() > RELIABLE_FRAME_THRESHOLD_BYTES {
                    let msg = ControlMessage::VideoFrameReliable {
                        frame_seq: seq,
                        capture_ts_us: ts_us,
                        payload: encoded.payload.to_vec(),
                    };
                    let rel_ref = rel_tx_sender.clone();
                    let fb_ref = ctrl_tx_fallback.clone();
                    let send_ok = rt_enc.block_on(async move {
                        let mut rel_guard = rel_ref.lock().await;
                        if let Some(stream) = rel_guard.as_mut() {
                            aether_net::write_control_msg(stream, &msg).await.is_ok()
                        } else {
                            let mut ctrl_guard = fb_ref.lock().await;
                            aether_net::write_control_msg(&mut ctrl_guard, &msg)
                                .await
                                .is_ok()
                        }
                    });
                    if !send_ok {
                        break;
                    }
                } else {
                    let datagrams = packetize_frame_with_fec(
                        &encoded.payload,
                        1,
                        seq,
                        ts_us,
                        false,
                        encoded.is_yuv444,
                        max_dgram,
                        fec_ratio,
                    )?;
                    for dgram in datagrams {
                        let _ = conn_enc.send_datagram(dgram);
                    }
                }
            }
            Ok(())
        })();
        let _ = done_tx.send(result);
    });

    if let Ok(Err(err)) = done_rx.await {
        tracing::error!("encoder pipeline error: {err:#}");
    }

    stop_flag.store(true, Ordering::Relaxed);
    ctrl_task.abort();
    input_task.abort();
    conn.close(0u32.into(), b"session ended");
    Ok(())
}
