//! Deterministic seeded weak-network chaos benchmark gate (`aether-media`).
//!
//! Runs completely in-process with a fixed-seed `SplitMix64` PRNG and virtual microsecond clock
//! (zero wall-clock flakiness, 100% reproducible across Windows / macOS / Linux CI runners) to
//! guard ABR convergence, RS-FEC + selective NACK recovery, queue-delay bounds, and p50/p95/p99
//! end-to-end frame latency against regressions.

use aether_media::{
    packetize_frame_with_fec, AbrController, DeliveryRate, FrameReassembler, NetworkTier,
    ShardRetransmitCache,
};
use aether_proto::VideoNackDatagram;
use bytes::Bytes;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_permille(&mut self) -> u16 {
        (self.next_u64() % 1000) as u16
    }

    fn next_jitter_us(&mut self, max_jitter_us: u32) -> u32 {
        if max_jitter_us == 0 {
            return 0;
        }
        (self.next_u64() % u64::from(max_jitter_us + 1)) as u32
    }
}

#[derive(Clone, Copy)]
struct LinkProfile {
    capacity_kbps: u32,
    base_one_way_us: u32,
    jitter_us: u32,
    loss_permille: u16,
    burst_loss_continue_permille: u16,
    queue_limit_bytes: usize,
}

#[derive(Eq, PartialEq)]
struct InFlightDatagram {
    arrive_us: u64,
    id: u64,
    payload: Bytes,
}

impl Ord for InFlightDatagram {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.arrive_us
            .cmp(&other.arrive_us)
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for InFlightDatagram {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Eq, PartialEq)]
struct InFlightNack {
    arrive_us: u64,
    id: u64,
    nack: VideoNackDatagram,
}

impl Ord for InFlightNack {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.arrive_us
            .cmp(&other.arrive_us)
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for InFlightNack {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic token-bucket bottleneck link with finite FIFO queue, propagation delay, jitter,
/// and Bernoulli / Gilbert-Elliott burst packet loss.
struct SeededImpairmentLink {
    rng: SplitMix64,
    profile: LinkProfile,
    /// Virtual timestamp when the bottleneck serializer finishes transmitting all queued bytes.
    queue_drain_us: u64,
    in_burst_loss: bool,
    next_pkt_id: u64,
    forward_heap: BinaryHeap<Reverse<InFlightDatagram>>,
    reverse_nacks: BinaryHeap<Reverse<InFlightNack>>,
    tx_packets: u64,
    dropped_loss: u64,
    dropped_queue: u64,
}

impl SeededImpairmentLink {
    fn new(seed: u64, profile: LinkProfile) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            profile,
            queue_drain_us: 0,
            in_burst_loss: false,
            next_pkt_id: 1,
            forward_heap: BinaryHeap::new(),
            reverse_nacks: BinaryHeap::new(),
            tx_packets: 0,
            dropped_loss: 0,
            dropped_queue: 0,
        }
    }

    fn set_profile(&mut self, profile: LinkProfile) {
        self.profile = profile;
    }

    fn queue_delay_us(&self, now_us: u64) -> u64 {
        self.queue_drain_us.saturating_sub(now_us)
    }

    fn send_video_datagram(&mut self, now_us: u64, pkt: Bytes) {
        self.tx_packets += 1;
        let bytes = pkt.len() + 28; // IPv4 + UDP header overhead
        let cap_bps = u64::from(self.profile.capacity_kbps.max(500)) * 1000;
        let ser_us = ((bytes as u64) * 8 * 1_000_000).div_ceil(cap_bps);

        let cur_queue_us = self.queue_drain_us.saturating_sub(now_us);
        let max_queue_us = ((self.profile.queue_limit_bytes as u64) * 8 * 1_000_000) / cap_bps;
        if cur_queue_us + ser_us > max_queue_us {
            self.dropped_queue += 1;
            return;
        }

        let start_tx = self.queue_drain_us.max(now_us);
        let finish_tx = start_tx + ser_us;
        self.queue_drain_us = finish_tx;

        // Gilbert-Elliott 2-state burst loss (or pure Bernoulli when `burst_loss_continue == 0`).
        let drop_it = if self.profile.loss_permille == 0 {
            self.in_burst_loss = false;
            false
        } else if self.profile.burst_loss_continue_permille == 0 {
            self.rng.next_permille() < self.profile.loss_permille
        } else if self.in_burst_loss {
            let stay = self.rng.next_permille() < self.profile.burst_loss_continue_permille;
            self.in_burst_loss = stay;
            stay
        } else {
            // Exact 2-state Gilbert-Elliott stationary loss: pi_bad = p_gb / (p_gb + 1 - p_bb).
            let target_p = (f64::from(self.profile.loss_permille) / 1000.0).clamp(0.001, 0.95);
            let stay_p = (f64::from(self.profile.burst_loss_continue_permille) / 1000.0).clamp(0.0, 0.95);
            let enter_p = (target_p * (1.0 - stay_p)) / (1.0 - target_p);
            let enter_pm = (enter_p * 1000.0).round().clamp(1.0, 999.0) as u16;
            let enter = self.rng.next_permille() < enter_pm;
            self.in_burst_loss = enter;
            enter
        };
        if drop_it {
            self.dropped_loss += 1;
            return;
        }

        let jitter = u64::from(self.rng.next_jitter_us(self.profile.jitter_us));
        let arrive_us = finish_tx + u64::from(self.profile.base_one_way_us) + jitter;
        let id = self.next_pkt_id;
        self.next_pkt_id += 1;
        self.forward_heap.push(Reverse(InFlightDatagram {
            arrive_us,
            id,
            payload: pkt,
        }));
    }

    fn send_nack(&mut self, now_us: u64, nack: VideoNackDatagram) {
        if self.profile.loss_permille > 0 && self.rng.next_permille() < self.profile.loss_permille / 2 {
            return;
        }
        let jitter = u64::from(self.rng.next_jitter_us(self.profile.jitter_us));
        let arrive_us = now_us + u64::from(self.profile.base_one_way_us) + jitter;
        let id = self.next_pkt_id;
        self.next_pkt_id += 1;
        self.reverse_nacks.push(Reverse(InFlightNack {
            arrive_us,
            id,
            nack,
        }));
    }

    fn pop_arrived_video(&mut self, now_us: u64) -> Vec<(u64, Bytes)> {
        let mut out = Vec::new();
        while let Some(Reverse(top)) = self.forward_heap.peek() {
            if top.arrive_us <= now_us {
                let Reverse(item) = self.forward_heap.pop().unwrap();
                out.push((item.arrive_us, item.payload));
            } else {
                break;
            }
        }
        out
    }

    fn pop_arrived_nacks(&mut self, now_us: u64) -> Vec<VideoNackDatagram> {
        let mut out = Vec::new();
        while let Some(Reverse(top)) = self.reverse_nacks.peek() {
            if top.arrive_us <= now_us {
                let Reverse(item) = self.reverse_nacks.pop().unwrap();
                out.push(item.nack);
            } else {
                break;
            }
        }
        out
    }
}

fn percentile_ms(samples_us: &[u64], pct: f64) -> f64 {
    if samples_us.is_empty() {
        return 0.0;
    }
    let mut sorted = samples_us.to_vec();
    sorted.sort_unstable();
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64 / 1000.0
}

struct SimResult {
    sent_frames: u32,
    completed_frames: u32,
    sent_keyframes: u32,
    completed_keyframes: u32,
    latencies_us: Vec<u64>,
    phase_bitrates_kbps: Vec<(u64, u32)>,
    dropped_queue: u64,
    dropped_loss: u64,
}

fn run_chaos_simulation(
    seed: u64,
    duration_ms: u64,
    initial_bitrate_kbps: u32,
    max_bitrate_kbps: u32,
    tier: NetworkTier,
    idr_interval_frames: u32,
    idr_size_bytes: usize,
    profile_for_ms: impl Fn(u64) -> LinkProfile,
) -> SimResult {
    let mut abr = AbrController::new(initial_bitrate_kbps, 60);
    let base_instant = Instant::now();
    let mut link = SeededImpairmentLink::new(seed, profile_for_ms(0));
    abr.set_network_tier(tier);
    abr.set_auto_negotiation(true, true, 15, 60, 1_500, max_bitrate_kbps);
    let mut decision = abr.on_path_sample_at(
        base_instant,
        0,
        0,
        profile_for_ms(0).base_one_way_us * 2,
        true,
    );

    let mut reassembler = FrameReassembler::new(16);
    let mut rtx_cache = ShardRetransmitCache::new(32);
    let mut delivery_rate = DeliveryRate::new(Duration::from_millis(800));

    let mut frame_seq: u32 = 0;
    let mut highest_acked_or_expired: u32 = 0;
    let mut sent_frames: u32 = 0;
    let mut completed_frames: u32 = 0;
    let mut sent_keyframes: u32 = 0;
    let mut completed_keyframes: u32 = 0;
    let mut expected_payloads: HashMap<u32, (u64, Vec<u8>)> = HashMap::new();
    let mut latencies_us: Vec<u64> = Vec::new();
    let mut phase_bitrates_kbps: Vec<(u64, u32)> = Vec::new();
    let mut next_frame_us: u64 = 0;
    let mut next_feedback_us: u64 = 50_000;
    let mut sent_bytes_window: u64 = 0;
    let mut last_sent_rate_us: u64 = 0;

    // Step in 2 ms increments so NACKs, shard arrivals, and frame intervals resolve cleanly.
    const STEP_US: u64 = 2_000;
    let total_us = duration_ms * 1_000;

    for now_us in (0..=total_us).step_by(STEP_US as usize) {
        let now_ms = now_us / 1_000;
        let now_inst = base_instant + Duration::from_micros(now_us);
        let prof = profile_for_ms(now_ms);
        link.set_profile(prof);

        // 1. Sender: process incoming selective NACKs from Viewer.
        for nack in link.pop_arrived_nacks(now_us) {
            for shard in rtx_cache.take_retransmits_at(&nack, now_inst) {
                link.send_video_datagram(now_us, shard);
            }
        }

        // 2. Sender: emit next video frame at current ABR target FPS & bitrate with BDP pacing.
        let inflight = frame_seq.saturating_sub(highest_acked_or_expired);
        let max_inflight = tier.max_inflight_frames().max(4);
        if now_us >= next_frame_us && inflight < max_inflight {
            let fps = u64::from(decision.max_fps.clamp(15, 60));
            next_frame_us = now_us + (1_000_000 / fps);
            frame_seq += 1;
            sent_frames += 1;
            let is_kf =
                frame_seq == 1 || (idr_interval_frames > 0 && frame_seq % idr_interval_frames == 0);
            if is_kf {
                sent_keyframes += 1;
            }
            let frame_bytes = if is_kf {
                idr_size_bytes
            } else {
                // Realistic VBR desktop motion frame sized proportionally to ABR target bitrate.
                let bytes_per_frame =
                    (u64::from(decision.target_bitrate_kbps) * 1000 / 8 / fps) as usize;
                bytes_per_frame.clamp(1_200, 96_000)
            };
            let payload: Vec<u8> = (0..frame_bytes)
                .map(|i| ((i.wrapping_mul(31) ^ (frame_seq as usize)) & 0xFF) as u8)
                .collect();
            let shards = packetize_frame_with_fec(
                &payload,
                1,
                frame_seq,
                now_us as u32,
                is_kf,
                false,
                false,
                1200,
                decision.fec_redundancy_ratio,
            )
            .expect("packetize_frame_with_fec");
            rtx_cache.insert(frame_seq, &shards);
            for s in &shards {
                sent_bytes_window += s.len() as u64;
                link.send_video_datagram(now_us, s.clone());
            }
            expected_payloads.insert(frame_seq, (now_us, payload));
        }

        // 3. Receiver: ingest arrived shards and verify bit-exact reassembly.
        for (arrive_us, pkt) in link.pop_arrived_video(now_us) {
            if let Ok(Some(frame)) = reassembler.push_datagram_at(pkt, arrive_us as u32) {
                let mut completed = vec![frame];
                completed.extend(reassembler.drain_ready_frames(false));
                for f in completed {
                    highest_acked_or_expired = highest_acked_or_expired.max(f.frame_seq);
                    if let Some((cap_us, orig)) = expected_payloads.remove(&f.frame_seq) {
                        assert_eq!(
                            f.bitstream.as_ref(),
                            orig.as_slice(),
                            "bitstream corruption on frame {}",
                            f.frame_seq
                        );
                        completed_frames += 1;
                        if f.is_keyframe {
                            completed_keyframes += 1;
                        }
                        let e2e_us = arrive_us.saturating_sub(cap_us);
                        latencies_us.push(e2e_us);
                        if !f.is_synthetic {
                            let sample_at = f.first_arrival_us.unwrap_or(arrive_us as u32);
                            reassembler.update_arrival_clock(sample_at, f.capture_ts_us);
                        }
                        delivery_rate.on_acked(
                            base_instant + Duration::from_micros(arrive_us),
                            f.bitstream.len() as u32,
                        );
                    }
                }
            }
        }

        // 4. Receiver: emit selective NACKs for any incomplete frame and expire hopelessly stalled frames.
        let rtt_us = (prof.base_one_way_us * 2).saturating_add(link.queue_delay_us(now_us) as u32);
        let nacks = reassembler.poll_nack_requests_adaptive(
            now_us as u32,
            10_000,
            rtt_us,
            prof.loss_permille,
        );
        for n in nacks {
            link.send_nack(now_us, n);
        }
        let max_age_us = (prof.base_one_way_us.saturating_mul(3)).clamp(180_000, 320_000);
        if let Some(evicted_seq) = reassembler.expire_stalled_incomplete(now_us as u32, max_age_us) {
            highest_acked_or_expired = highest_acked_or_expired.max(evicted_seq);
            for f in reassembler.drain_ready_frames(true) {
                highest_acked_or_expired = highest_acked_or_expired.max(f.frame_seq);
                if let Some((cap_us, orig)) = expected_payloads.remove(&f.frame_seq) {
                    assert_eq!(
                        f.bitstream.as_ref(),
                        orig.as_slice(),
                        "bitstream corruption on flushed frame {}",
                        f.frame_seq
                    );
                    completed_frames += 1;
                    if f.is_keyframe {
                        completed_keyframes += 1;
                    }
                    latencies_us.push(now_us.saturating_sub(cap_us));
                    delivery_rate.on_acked(now_inst, f.bitstream.len() as u32);
                }
            }
        }

        // 5. Periodic receiver feedback -> ABR update (every 100 ms).
        if now_us >= next_feedback_us {
            next_feedback_us = now_us + 100_000;
            let stats = reassembler.snapshot_and_decay_stats();
            if let Some(deliv_kbps) = delivery_rate.kbps(now_inst) {
                abr.note_delivery_rate_at(now_inst, deliv_kbps);
            }
            let win_us = now_us.saturating_sub(last_sent_rate_us).max(1);
            let sent_kbps = ((sent_bytes_window * 8 * 1_000_000) / win_us / 1000) as u32;
            abr.note_sent_rate_at(now_inst, sent_kbps);
            sent_bytes_window = 0;
            last_sent_rate_us = now_us;

            let q_us = link.queue_delay_us(now_us) as u32;
            if q_us > 60_000 {
                abr.note_sender_backlog();
            }
            let measured_rtt_us = (prof.base_one_way_us * 2).saturating_add(q_us);
            let qdelay_reported = stats.estimated_queuing_delay_us.max(q_us);
            decision = abr.on_path_sample_at(
                now_inst,
                stats.loss_rate_permille,
                qdelay_reported,
                measured_rtt_us,
                true,
            );
            phase_bitrates_kbps.push((now_ms, decision.target_bitrate_kbps));
        }
    }

    SimResult {
        sent_frames,
        completed_frames,
        sent_keyframes,
        completed_keyframes,
        latencies_us,
        phase_bitrates_kbps,
        dropped_queue: link.dropped_queue,
        dropped_loss: link.dropped_loss,
    }
}

#[test]
fn chaos_step_bandwidth_20_to_4_to_15_mbps() {
    let res = run_chaos_simulation(
        0xAE7E_0001,
        18_000,
        20_000,
        24_000,
        NetworkTier::Tier3Ipv4P2p,
        180,
        45_000,
        |ms| {
            if ms < 5_000 {
                LinkProfile {
                    capacity_kbps: 20_000,
                    base_one_way_us: 12_000,
                    jitter_us: 2_000,
                    loss_permille: 0,
                    burst_loss_continue_permille: 0,
                    queue_limit_bytes: 220_000,
                }
            } else if ms < 12_000 {
                LinkProfile {
                    capacity_kbps: 4_000,
                    base_one_way_us: 18_000,
                    jitter_us: 3_000,
                    loss_permille: 10,
                    burst_loss_continue_permille: 0,
                    queue_limit_bytes: 120_000,
                }
            } else {
                LinkProfile {
                    capacity_kbps: 15_000,
                    base_one_way_us: 12_000,
                    jitter_us: 2_000,
                    loss_permille: 0,
                    burst_loss_continue_permille: 0,
                    queue_limit_bytes: 220_000,
                }
            }
        },
    );

    let p50 = percentile_ms(&res.latencies_us, 0.50);
    let p95 = percentile_ms(&res.latencies_us, 0.95);
    let p99 = percentile_ms(&res.latencies_us, 0.99);
    let completion = f64::from(res.completed_frames) / f64::from(res.sent_frames.max(1));

    let phase2_tail_br: Vec<u32> = res
        .phase_bitrates_kbps
        .iter()
        .filter(|&&(ms, _)| (8_500..=11_800).contains(&ms))
        .map(|&(_, br)| br)
        .collect();
    let phase2_avg =
        phase2_tail_br.iter().copied().map(u64::from).sum::<u64>() / phase2_tail_br.len().max(1) as u64;

    let phase3_end_br = res
        .phase_bitrates_kbps
        .iter()
        .rev()
        .take(5)
        .map(|&(_, br)| br)
        .max()
        .unwrap_or(0);

    eprintln!(
        "[chaos_step_20_4_15] completion={:.2}% ({}/{}), p50={p50:.1}ms p95={p95:.1}ms p99={p99:.1}ms phase2_avg={phase2_avg}kbps phase3_end={phase3_end_br}kbps q_drops={} loss_drops={}",
        completion * 100.0,
        res.completed_frames,
        res.sent_frames,
        res.dropped_queue,
        res.dropped_loss
    );

    assert!(
        completion >= 0.94,
        "step-bandwidth completion regressed: {:.2}%",
        completion * 100.0
    );
    assert!(
        phase2_avg <= 5_200,
        "ABR failed to converge under 4 Mbps bottleneck (phase2_avg={phase2_avg} kbps)"
    );
    assert!(
        phase3_end_br >= 6_000,
        "ABR failed to recover after 15 Mbps restoration (phase3_end={phase3_end_br} kbps)"
    );
    assert!(
        p50 <= 45.0,
        "step-bandwidth median (p50) latency exceeded 45 ms SLA: {p50:.1} ms"
    );
    // Note: an instantaneous 5x cliff drop (20 -> 4 Mbps) into a 120 KB FIFO (240 ms serialization)
    // briefly puts the transition frames (~5% of total frames) near the 200 ms queue drain bound.
    assert!(
        p95 <= 230.0,
        "step-bandwidth p95 frame latency exceeded 230 ms SLA: {p95:.1} ms"
    );
}

#[test]
fn chaos_loss_80ms_rtt_with_idr_bursts() {
    let res = run_chaos_simulation(
        0xAE7E_0002,
        10_000,
        10_000,
        10_000,
        NetworkTier::Tier4XdpRelay,
        90,
        60_000,
        |_| LinkProfile {
            capacity_kbps: 14_000,
            base_one_way_us: 40_000, // 80 ms RTT
            jitter_us: 4_000,
            loss_permille: 50, // 5% packet loss
            burst_loss_continue_permille: 0,
            queue_limit_bytes: 280_000,
        },
    );

    let p50 = percentile_ms(&res.latencies_us, 0.50);
    let p95 = percentile_ms(&res.latencies_us, 0.95);
    let p99 = percentile_ms(&res.latencies_us, 0.99);
    let completion = f64::from(res.completed_frames) / f64::from(res.sent_frames.max(1));

    eprintln!(
        "[chaos_5pct_80ms_idr] completion={:.2}% ({}/{}), kf={}/{}, p50={p50:.1}ms p95={p95:.1}ms p99={p99:.1}ms",
        completion * 100.0,
        res.completed_frames,
        res.sent_frames,
        res.completed_keyframes,
        res.sent_keyframes,
    );

    assert!(
        completion >= 0.98,
        "5% loss + 80 ms RTT completion regressed: {:.2}%",
        completion * 100.0
    );
    assert_eq!(
        res.completed_keyframes, res.sent_keyframes,
        "every 60 KB IDR burst must recover via RS-FEC + NACK"
    );
    assert!(
        p95 <= 165.0,
        "5% loss + 80 ms RTT p95 frame latency exceeded 165 ms SLA: {p95:.1} ms"
    );
    assert!(
        p99 <= 240.0,
        "5% loss + 80 ms RTT p99 frame latency exceeded 240 ms SLA: {p99:.1} ms"
    );
}

#[test]
fn chaos_extreme_25pct_cross_isp_loss_fec_nack_resilience() {
    let res = run_chaos_simulation(
        0xAE7E_0003,
        8_000,
        12_000,
        12_000,
        NetworkTier::Tier4XdpRelay,
        120,
        36_000,
        |_| LinkProfile {
            capacity_kbps: 26_000,
            base_one_way_us: 25_000, // 50 ms RTT
            jitter_us: 3_000,
            loss_permille: 250, // 25% cross-ISP bursty UDP loss
            burst_loss_continue_permille: 300,
            queue_limit_bytes: 360_000,
        },
    );

    let p50 = percentile_ms(&res.latencies_us, 0.50);
    let p95 = percentile_ms(&res.latencies_us, 0.95);
    let completion = f64::from(res.completed_frames) / f64::from(res.sent_frames.max(1));

    eprintln!(
        "[chaos_25pct_isp_burst] completion={:.2}% ({}/{}), kf={}/{}, p50={p50:.1}ms p95={p95:.1}ms",
        completion * 100.0,
        res.completed_frames,
        res.sent_frames,
        res.completed_keyframes,
        res.sent_keyframes,
    );

    assert!(
        completion >= 0.93,
        "25% cross-ISP burst loss recovery regressed below 93%: {:.2}%",
        completion * 100.0
    );
    assert!(
        p95 <= 210.0,
        "25% cross-ISP burst loss p95 latency exceeded 210 ms SLA: {p95:.1} ms"
    );
}

#[test]
fn chaos_vpn_derp_high_rtt_tier_guard_prevents_lan_bufferbloat() {
    // Virtual overlay VPN (e.g. Tailscale DERP) at 160 ms RTT must NEVER receive Tier1Lan.
    assert_eq!(
        NetworkTier::classify_with_rtt(true, "VPN-Direct", false, 160_000),
        NetworkTier::Tier3Ipv4P2p
    );
    // Low-latency local WireGuard / LAN (< 12 ms) still gets Tier1Lan.
    assert_eq!(
        NetworkTier::classify_with_rtt(true, "VPN-Direct", false, 6_000),
        NetworkTier::Tier1Lan
    );
    // Relay remains bounded under 6 Mbps bottleneck even at 160 ms RTT.
    let res = run_chaos_simulation(
        0xAE7E_0004,
        10_000,
        15_000,
        16_000,
        NetworkTier::Tier3Ipv4P2p,
        180,
        36_000,
        |_| LinkProfile {
            capacity_kbps: 6_000,
            base_one_way_us: 80_000, // 160 ms RTT (DERP-like)
            jitter_us: 5_000,
            loss_permille: 20,
            burst_loss_continue_permille: 0,
            queue_limit_bytes: 220_000,
        },
    );
    let completion = f64::from(res.completed_frames) / f64::from(res.sent_frames.max(1));
    let tail_br = res
        .phase_bitrates_kbps
        .last()
        .map(|&(_, br)| br)
        .unwrap_or(0);
    assert!(
        completion >= 0.94,
        "high-RTT VPN simulation completion regressed: {:.2}%",
        completion * 100.0
    );
    assert!(
        tail_br <= 7_500,
        "ABR failed to clamp bitrate on 6 Mbps / 160 ms DERP tunnel (tail_br={tail_br} kbps)"
    );
}

/// Clean-LAN baseline: a lossless 1 Gbps path with 2 ms RTT and sub-millisecond jitter.
///
/// The four chaos scenarios above prove the pipeline survives loss and bandwidth cliffs. This
/// baseline records the best case instead, so future latency/throughput work has a reproducible
/// number to compare against in CI rather than only proving "does not fall over" under degradation.
#[test]
fn chaos_clean_lan_baseline() {
    const DURATION_MS: u64 = 12_000;
    const TARGET_KBPS: u32 = 20_000;
    const FPS: u64 = 60;
    const IDR_SIZE_BYTES: usize = 45_000;

    let res = run_chaos_simulation(
        0xAE7E_0005,
        DURATION_MS,
        TARGET_KBPS,
        TARGET_KBPS,
        NetworkTier::Tier1Lan,
        180,
        IDR_SIZE_BYTES,
        |_| LinkProfile {
            // 1 Gbps leaves 50x headroom over the 20 Mbps target, so the simulated bottleneck
            // never shapes the traffic; the 2 MB FIFO is 16 ms at this rate.
            capacity_kbps: 1_000_000,
            // 2 ms RTT: below aether-net's <15 ms true-LAN cutoff and ABR's <5 ms zero-loss
            // FEC exemption, matching a wired same-subnet path.
            base_one_way_us: 1_000,
            jitter_us: 300,
            loss_permille: 0,
            burst_loss_continue_permille: 0,
            queue_limit_bytes: 2_000_000,
        },
    );

    let p50 = percentile_ms(&res.latencies_us, 0.50);
    let p95 = percentile_ms(&res.latencies_us, 0.95);
    let p99 = percentile_ms(&res.latencies_us, 0.99);
    let completion = f64::from(res.completed_frames) / f64::from(res.sent_frames.max(1));
    let target_kbps = res
        .phase_bitrates_kbps
        .last()
        .map(|&(_, br)| br)
        .unwrap_or(TARGET_KBPS);
    // The target is pinned at 20 Mbps, so completed payload volume is known exactly: P-frames use
    // the same bitrate/FPS sizing as run_chaos_simulation, IDRs use IDR_SIZE_BYTES.
    let p_frame_bytes = u64::from(target_kbps) * 1000 / 8 / FPS;
    let completed_bytes = u64::from(res.completed_keyframes) * IDR_SIZE_BYTES as u64
        + u64::from(res.completed_frames - res.completed_keyframes) * p_frame_bytes;
    let achieved_kbps = completed_bytes * 8 / DURATION_MS;

    eprintln!(
        "[chaos_clean_lan_baseline] completion={:.2}% ({}/{}), target={target_kbps}kbps achieved={achieved_kbps}kbps p50={p50:.1}ms p95={p95:.1}ms p99={p99:.1}ms q_drops={} loss_drops={}",
        completion * 100.0,
        res.completed_frames,
        res.sent_frames,
        res.dropped_queue,
        res.dropped_loss
    );

    assert!(
        completion >= 0.995,
        "clean LAN completion regressed: {:.2}%",
        completion * 100.0
    );
    assert_eq!(
        res.dropped_queue, 0,
        "clean LAN queue limit must never be hit"
    );
    assert_eq!(
        res.dropped_loss, 0,
        "clean LAN must not lose packets to the impairment model"
    );
    assert!(
        p50 <= 5.0,
        "clean LAN median (p50) latency exceeded 5 ms baseline: {p50:.1} ms"
    );
    assert!(
        p95 <= 10.0,
        "clean LAN p95 frame latency exceeded 10 ms baseline: {p95:.1} ms"
    );
    assert!(
        p99 <= 15.0,
        "clean LAN p99 frame latency exceeded 15 ms baseline: {p99:.1} ms"
    );
}
