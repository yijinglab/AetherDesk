use crate::windowed::WindowedMin;
use std::time::{Duration, Instant};

/// Adaptive Bitrate (ABR) & dynamic FEC controller tuned for interactive screen-content streaming
/// (Sunshine/Moonlight-style delay-gradient bandwidth & frame-rate negotiation).
#[derive(Debug, Clone, Copy)]
pub struct AbrDecision {
    pub target_bitrate_kbps: u32,
    pub max_fps: u8,
    pub fec_redundancy_ratio: f32,
}

/// Minimum interval between consecutive ABR bitrate reductions so per-frame ACKs cannot trigger
/// an exponential death spiral on a single transient RTT spike.
const BACKOFF_COOLDOWN: Duration = Duration::from_millis(350);
/// Minimum interval between consecutive ABR bitrate ramp-ups.
const RAMP_COOLDOWN: Duration = Duration::from_millis(850);
/// Minimum interval between automatic FPS tier increases (avoids encoder reopen thrashing).
const FPS_RAMP_COOLDOWN: Duration = Duration::from_millis(2_500);
/// Minimum interval between consecutive automatic FPS tier reductions.
const FPS_BACKOFF_COOLDOWN: Duration = Duration::from_millis(1_200);
/// How long the path's minimum RTT is remembered. A drifting baseline (the previous design) slowly
/// absorbed a standing queue until the controller saw "no inflation" on a 2 s bufferbloated relay.
const RTT_FLOOR_WINDOW: Duration = Duration::from_secs(30);
const RTT_FLOOR_BUCKET: Duration = Duration::from_millis(500);
/// A delivery-rate measurement older than this is ignored.
const DELIVERY_RATE_MAX_AGE: Duration = Duration::from_millis(1_500);
/// Share of the measured delivery rate the encoder may use once the path is congested; the rest
/// is headroom that lets the queue drain and covers FEC overhead variance.
const DELIVERY_HEADROOM: f32 = 0.85;
/// Lowest bitrate a *measured* capacity may push the encoder to. Below the normal floor on purpose:
/// a blocky picture at low latency beats a sharp one that is two seconds old.
const MEASURED_CAPACITY_FLOOR_KBPS: u32 = 600;
/// Relay paths start here. A relay's egress used to be the narrowest hop, but the relay now drops
/// stale packets (120 ms head-drop) so an overshoot costs a brief loss spike instead of seconds of
/// queue, and the delivery-rate cap pulls the bitrate back to the measured capacity within ~1 s.
const RELAY_START_KBPS: u32 = 8_000;
/// Ceiling for relay-forwarded streams. Dense, fully redrawn text (a fast-scrolling terminal) needs
/// roughly 8-11 Mbps at 1574x884 to stay legible (measured: QP 34 = 8.1 Mbps, QP 30 = 11.2 Mbps), so
/// the old 12 Mbps ceiling left no burst headroom. The encoder is VBR: a static desktop does not
/// spend the target, so a high target costs nothing while idle.
const RELAY_MAX_KBPS: u32 = 30_000;
fn next_fps_tier(current: u8, max_fps: u8) -> u8 {
    let next = if current < 30 {
        30
    } else if current < 60 {
        60
    } else if current < 90 {
        90
    } else {
        120
    };
    next.min(max_fps)
}

fn prev_fps_tier(current: u8, min_fps: u8) -> u8 {
    let prev = if current > 90 {
        90
    } else if current > 60 {
        60
    } else if current > 30 {
        30
    } else {
        24
    };
    prev.max(min_fps.min(24))
}

pub struct AbrController {
    min_bitrate_kbps: u32,
    max_bitrate_kbps: u32,
    current_bitrate_kbps: u32,
    configured_max_fps: u8,
    auto_bitrate: bool,
    auto_fps: bool,
    min_fps: u8,
    max_fps: u8,
    current_fps: u8,
    baseline_rtt_us: Option<u32>,
    /// Origin of the monotonic clock fed to `rtt_floor`.
    epoch: Instant,
    /// Sliding-window minimum of the path RTT (propagation floor).
    rtt_floor: WindowedMin,
    /// Latest measured delivery rate (kbit/s of encoded video) and when it was taken.
    delivery: Option<(u32, Instant)>,
    /// The first path sample decides the starting bitrate (relay vs direct).
    path_class_seen: bool,
    last_backoff_at: Option<Instant>,
    last_ramp_at: Option<Instant>,
    last_fps_up_at: Option<Instant>,
    last_fps_down_at: Option<Instant>,
    /// Consecutive feedback samples classified as moderate/severe congestion. Bitrate and FPS
    /// reductions require a short streak so a single stale-timestamp sample cannot collapse the
    /// encoder bitrate (which previously produced the "mosaic after idle" artifact).
    congested_streak: u32,
    /// Set by the sender when its local QUIC datagram queue exceeded the latency budget. This is
    /// direct evidence that the path is slower than the encoder, so it backs off immediately.
    sender_backlog: bool,
}

impl AbrController {
    pub fn new(initial_bitrate_kbps: u32, configured_max_fps: u8) -> Self {
        let clamped_max = (initial_bitrate_kbps.saturating_mul(2)).clamp(6_000, 1_000_000);
        let min_floor = (initial_bitrate_kbps / 5)
            .clamp(1_500, 20_000)
            .min(clamped_max);
        let fps = configured_max_fps.clamp(15, 144);
        Self {
            min_bitrate_kbps: min_floor,
            max_bitrate_kbps: clamped_max,
            current_bitrate_kbps: initial_bitrate_kbps.clamp(min_floor, clamped_max),
            configured_max_fps: fps,
            auto_bitrate: false,
            auto_fps: false,
            min_fps: 24,
            max_fps: fps,
            current_fps: fps,
            baseline_rtt_us: None,
            epoch: Instant::now(),
            rtt_floor: WindowedMin::new(RTT_FLOOR_WINDOW, RTT_FLOOR_BUCKET),
            delivery: None,
            path_class_seen: false,
            last_backoff_at: None,
            last_ramp_at: None,
            last_fps_up_at: None,
            last_fps_down_at: None,
            congested_streak: 0,
            sender_backlog: false,
        }
    }

    pub fn set_user_limits(&mut self, target_bitrate_kbps: u32, max_fps: u8) {
        // Respect the user's explicit bitrate ceiling (1..=1000 Mbps) so ABR never overshoots into
        // uplink saturation, while keeping a readable floor before stepping down FPS.
        self.auto_bitrate = false;
        self.auto_fps = false;
        self.max_bitrate_kbps = target_bitrate_kbps.clamp(1_000, 1_000_000);
        self.min_bitrate_kbps = (target_bitrate_kbps / 4)
            .clamp(1_500, 20_000)
            .min(self.max_bitrate_kbps);
        self.current_bitrate_kbps = self.max_bitrate_kbps;
        let fps = max_fps.clamp(15, 144);
        self.configured_max_fps = fps;
        self.min_fps = 24.min(fps);
        self.max_fps = fps;
        self.current_fps = fps;
        self.baseline_rtt_us = None;
        self.rtt_floor.clear();
        self.delivery = None;
        self.path_class_seen = false;
        self.last_backoff_at = None;
        self.last_ramp_at = None;
        self.last_fps_up_at = None;
        self.last_fps_down_at = None;
        self.congested_streak = 0;
    }

    /// Enables automatic bandwidth and/or frame-rate negotiation while keeping optional manual caps.
    pub fn set_auto_negotiation(
        &mut self,
        auto_fps: bool,
        auto_bitrate: bool,
        min_fps: u8,
        max_fps: u8,
        min_bitrate_kbps: u32,
        max_bitrate_kbps: u32,
    ) {
        self.auto_fps = auto_fps;
        self.auto_bitrate = auto_bitrate;
        let clamped_min_fps = min_fps.clamp(15, 120);
        let clamped_max_fps = max_fps.clamp(clamped_min_fps, 144);
        self.min_fps = clamped_min_fps;
        self.max_fps = clamped_max_fps;
        self.configured_max_fps = clamped_max_fps;
        if auto_fps {
            // Start at the negotiated ceiling so the encoder is opened once at the final frame
            // rate instead of being reopened on every 30->60->90->120 ramp step.
            self.current_fps = clamped_max_fps;
        } else {
            self.current_fps = clamped_max_fps;
        }

        let clamped_min_br = min_bitrate_kbps.clamp(1_500, 1_000_000);
        let clamped_max_br = max_bitrate_kbps.clamp(clamped_min_br, 1_000_000);
        self.min_bitrate_kbps = clamped_min_br;
        self.max_bitrate_kbps = clamped_max_br;
        if auto_bitrate {
            // Start safely at 8 Mbps so cold-start uplinks never spike into 800ms+ bufferbloat.
            self.current_bitrate_kbps = 8_000u32.clamp(clamped_min_br, clamped_max_br);
        } else {
            self.current_bitrate_kbps = clamped_max_br;
        }
        self.baseline_rtt_us = None;
        self.rtt_floor.clear();
        self.delivery = None;
        self.path_class_seen = false;
        self.last_backoff_at = None;
        self.last_ramp_at = None;
        self.last_fps_up_at = None;
        self.last_fps_down_at = None;
        self.congested_streak = 0;
    }

    /// Records that the sender had to hold back frames because its local send queue exceeded the
    /// latency budget. The next sample backs off without waiting for a congestion streak.
    pub fn note_sender_backlog(&mut self) {
        self.sender_backlog = true;
    }

    /// Feeds the measured delivery rate: kbit/s of encoded video the viewer acknowledged recently.
    /// While the path is congested the bitrate is steered to this measured capacity directly
    /// instead of walking down in fixed 10-20% steps.
    pub fn note_delivery_rate(&mut self, kbps: u32) {
        self.note_delivery_rate_at(Instant::now(), kbps);
    }

    pub fn note_delivery_rate_at(&mut self, now: Instant, kbps: u32) {
        self.delivery = Some((kbps, now));
    }

    fn fresh_delivery_kbps(&self, now: Instant) -> Option<u32> {
        self.delivery
            .filter(|&(_, at)| now.saturating_duration_since(at) <= DELIVERY_RATE_MAX_AGE)
            .map(|(kbps, _)| kbps)
    }

    /// Computes updated encoder bitrate, frame rate cap, and RS-FEC parity ratio from receiver telemetry.
    pub fn on_feedback(&mut self, loss_rate_permille: u16, queuing_delay_us: u32) -> AbrDecision {
        self.on_path_sample(loss_rate_permille, queuing_delay_us, 0, true)
    }

    /// Computes updated encoder bitrate, frame rate cap, and RS-FEC parity ratio using loss,
    /// one-way queuing delay, and **RTT inflation above baseline** (never absolute WAN/relay RTT).
    pub fn on_network_sample(
        &mut self,
        loss_rate_permille: u16,
        queuing_delay_us: u32,
        rtt_us: u32,
    ) -> AbrDecision {
        self.on_path_sample(loss_rate_permille, queuing_delay_us, rtt_us, true)
    }

    /// Path-aware delay-gradient ABR & auto-FPS negotiator (`is_direct` distinguishes Direct UDP
    /// from Relay forwarding when computing automatic bandwidth & FPS ceilings).
    pub fn on_path_sample(
        &mut self,
        loss_rate_permille: u16,
        queuing_delay_us: u32,
        rtt_us: u32,
        is_direct: bool,
    ) -> AbrDecision {
        self.on_path_sample_at(
            Instant::now(),
            loss_rate_permille,
            queuing_delay_us,
            rtt_us,
            is_direct,
        )
    }

    /// Same as [`Self::on_path_sample`] with an explicit clock, so tests can simulate time.
    pub fn on_path_sample_at(
        &mut self,
        now: Instant,
        loss_rate_permille: u16,
        queuing_delay_us: u32,
        rtt_us: u32,
        is_direct: bool,
    ) -> AbrDecision {
        let loss_ratio = f32::from(loss_rate_permille) / 1000.0;

        // Propagation floor = sliding-window minimum RTT, so fixed propagation or relay latency
        // never reads as congestion, and a standing queue is never absorbed into the floor.
        let (baseline_rtt_us, rtt_inflation_us) = if rtt_us > 0 {
            let now_us = now.saturating_duration_since(self.epoch).as_micros() as u64;
            let base = self.rtt_floor.update(now_us, i64::from(rtt_us)).max(0) as u32;
            self.baseline_rtt_us = Some(base);
            (base, rtt_us.saturating_sub(base))
        } else {
            (self.baseline_rtt_us.unwrap_or(0), 0)
        };

        if !self.path_class_seen {
            self.path_class_seen = true;
            if !is_direct && self.auto_bitrate {
                self.current_bitrate_kbps = self
                    .current_bitrate_kbps
                    .min(RELAY_START_KBPS)
                    .max(self.min_bitrate_kbps.min(RELAY_START_KBPS));
            }
        }

        let is_clean_lan = is_direct && baseline_rtt_us > 0 && baseline_rtt_us < 8_000;
        let is_low_rtt_direct = is_direct && baseline_rtt_us > 0 && baseline_rtt_us < 15_000;

        // Effective ceiling respects user max; in Auto bitrate mode it adapts to link class so
        // WAN/Relay links stay snappy without queue buildup while LAN still gets crystal-clear streams.
        let effective_max_bitrate = if self.auto_bitrate {
            // LAN (Wi-Fi 150Mbps links deliver ~70-90Mbps of goodput), internet P2P, then relay.
            // A relay ceiling does not depend on RTT: how much it can carry is a property of the
            // relay's bandwidth, which the delay/loss/delivery-rate loop discovers, not of distance.
            let path_cap: u32 = if !is_direct {
                RELAY_MAX_KBPS
            } else if is_clean_lan {
                80_000
            } else if baseline_rtt_us < 35_000 {
                40_000
            } else if baseline_rtt_us < 60_000 {
                20_000
            } else {
                12_000
            };
            self.max_bitrate_kbps
                .min(path_cap)
                .max(self.min_bitrate_kbps)
        } else {
            self.max_bitrate_kbps
        };

        let since = |t: Instant| now.saturating_duration_since(t);
        let can_backoff = self
            .last_backoff_at
            .map_or(true, |t| since(t) >= BACKOFF_COOLDOWN);
        let can_ramp = self.last_ramp_at.map_or(true, |t| since(t) >= RAMP_COOLDOWN)
            && self
                .last_backoff_at
                .map_or(true, |t| since(t) >= RAMP_COOLDOWN);

        let backlog = std::mem::take(&mut self.sender_backlog);
        let severe_congestion = backlog
            || queuing_delay_us > 25_000
            || loss_rate_permille > 35
            || rtt_inflation_us > 25_000;
        let moderate_congestion =
            queuing_delay_us > 10_000 || loss_rate_permille > 10 || rtt_inflation_us > 10_000;
        let clean_link = !backlog
            && queuing_delay_us < 4_000
            && loss_rate_permille < 3
            && rtt_inflation_us < 5_000;

        if severe_congestion || moderate_congestion {
            self.congested_streak = self.congested_streak.saturating_add(1);
        } else {
            self.congested_streak = 0;
        }
        // Require two consecutive samples for severe and three for moderate congestion before
        // touching the encoder bitrate. Feedback arrives per decoded frame plus a 500ms tick, so
        // this still reacts within ~100-300ms on a genuinely congested link. A sender backlog is
        // measured locally and is never a stale-timestamp artifact, so it acts immediately.
        let backoff_confirmed = backlog
            || (severe_congestion && self.congested_streak >= 2)
            || self.congested_streak >= 3;

        let lan_floor_applies = is_low_rtt_direct && loss_rate_permille < 30;
        let lan_floor_kbps = if lan_floor_applies {
            effective_max_bitrate
                .min(12_000)
                .max(self.min_bitrate_kbps)
        } else {
            self.min_bitrate_kbps
        };

        // Measured link capacity (acknowledged video per second) with headroom. When present, a
        // back-off jumps toward it instead of stepping down 10-20% every 350 ms, and may go below
        // the normal floor: a blocky picture at low latency beats a sharp one that is seconds old.
        let measured_cap = self
            .fresh_delivery_kbps(now)
            .map(|r| (r as f32 * DELIVERY_HEADROOM) as u32);
        let floor_kbps = match measured_cap {
            Some(_) if !lan_floor_applies => MEASURED_CAPACITY_FLOOR_KBPS,
            _ => lan_floor_kbps,
        };
        let backed_off = |current: u32, factor: f32| -> u32 {
            let mut next = (current as f32 * factor) as u32;
            if let Some(cap) = measured_cap {
                // Never more than halve in one step, so a sparse or bursty measurement cannot
                // collapse the picture; repeated back-offs still converge within ~1 s.
                next = next.min(cap.max(current / 2));
            }
            next.max(floor_kbps)
        };

        // 1. Cooldown-gated delay-gradient + RTT-inflation + packet-loss AIMD control
        if is_low_rtt_direct
            && clean_link
            && self.auto_bitrate
            && self.last_backoff_at.is_none()
            && self.current_bitrate_kbps < effective_max_bitrate.min(25_000)
        {
            // Fast-start clean LAN sessions at 25 Mbps so the opening keyframes and 60fps desktop
            // never starve into blockiness during the first few seconds.
            self.current_bitrate_kbps = effective_max_bitrate.min(25_000);
            self.last_ramp_at = Some(now);
        } else if severe_congestion {
            if can_backoff && backoff_confirmed {
                let factor = if backlog { 0.70 } else { 0.80 };
                self.current_bitrate_kbps = backed_off(self.current_bitrate_kbps, factor);
                self.last_backoff_at = Some(now);
            }
        } else if moderate_congestion {
            if can_backoff && backoff_confirmed {
                self.current_bitrate_kbps = backed_off(self.current_bitrate_kbps, 0.90);
                self.last_backoff_at = Some(now);
            }
        } else if clean_link && can_ramp {
            // Ramp faster while far below the path ceiling so a fresh session reaches full quality
            // in ~3-4s instead of ~15s, then slow down near the ceiling to avoid overshoot.
            let factor = if self.current_bitrate_kbps.saturating_mul(2) < effective_max_bitrate {
                1.30
            } else {
                1.12
            };
            self.current_bitrate_kbps =
                ((self.current_bitrate_kbps as f32 * factor) as u32 + 400).min(effective_max_bitrate);
            self.last_ramp_at = Some(now);
        }

        if lan_floor_applies && self.current_bitrate_kbps < lan_floor_kbps {
            self.current_bitrate_kbps = lan_floor_kbps;
        }
        if self.current_bitrate_kbps > effective_max_bitrate {
            self.current_bitrate_kbps = effective_max_bitrate;
        }

        // 2. Dynamic FEC redundancy scaling. Direct links get a 15% floor (Wi-Fi bursts and
        //    1Gbps->Wi-Fi rate steps routinely lose 2-3 adjacent shards), relay 8%.
        let fec_floor: f32 = if is_direct { 0.15 } else { 0.08 };
        let fec_redundancy_ratio = if loss_rate_permille <= 5 {
            fec_floor
        } else if loss_rate_permille <= 120 {
            (loss_ratio * 1.65).clamp(fec_floor.max(0.10), 0.30)
        } else {
            0.35
        };

        // 3. Auto or manual frame rate control
        let max_fps = if self.auto_fps {
            let mut path_fps_cap = if is_low_rtt_direct {
                self.max_fps
            } else if baseline_rtt_us > 0 && baseline_rtt_us < 60_000 {
                self.max_fps.min(60)
            } else {
                self.max_fps.min(30)
            };
            // Above 60fps requires >= 25 Mbps headroom so high-FPS frames never starve into blocks.
            if self.current_bitrate_kbps < 25_000 {
                path_fps_cap = path_fps_cap.min(60);
            }
            let path_fps_cap = path_fps_cap.max(self.min_fps);

            let fps_congested =
                rtt_inflation_us > 20_000 || loss_rate_permille > 25 || queuing_delay_us > 18_000;
            if fps_congested {
                let can_down = self
                    .last_fps_down_at
                    .map_or(true, |t| since(t) >= FPS_BACKOFF_COOLDOWN);
                if can_down {
                    self.current_fps = prev_fps_tier(self.current_fps, self.min_fps);
                    self.last_fps_down_at = Some(now);
                }
            } else if clean_link && self.current_fps < path_fps_cap {
                let can_up = self
                    .last_fps_up_at
                    .map_or(true, |t| since(t) >= FPS_RAMP_COOLDOWN)
                    && self
                        .last_fps_down_at
                        .map_or(true, |t| since(t) >= FPS_RAMP_COOLDOWN);
                if can_up {
                    self.current_fps = next_fps_tier(self.current_fps, path_fps_cap);
                    self.last_fps_up_at = Some(now);
                }
            } else if self.current_fps > path_fps_cap {
                self.current_fps = path_fps_cap;
            }
            self.current_fps
        } else if loss_rate_permille > 150 || rtt_inflation_us > 180_000 {
            self.configured_max_fps.min(24)
        } else if loss_rate_permille > 60 || rtt_inflation_us > 90_000 {
            self.configured_max_fps.min(30)
        } else {
            self.configured_max_fps
        };

        AbrDecision {
            target_bitrate_kbps: self.current_bitrate_kbps,
            max_fps,
            fec_redundancy_ratio,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fixed_high_base_rtt_does_not_crush_bitrate() {
        let mut abr = AbrController::new(20_000, 60);
        for _ in 0..30 {
            let d = abr.on_network_sample(0, 2_000, 220_000);
            assert!(
                d.target_bitrate_kbps >= 20_000,
                "constant base RTT caused false backoff: {}",
                d.target_bitrate_kbps
            );
        }
    }

    #[test]
    fn test_sender_backlog_backs_off_immediately() {
        let mut abr = AbrController::new(20_000, 60);
        abr.set_user_limits(20_000, 60);
        let before = abr.on_network_sample(0, 1_000, 20_000).target_bitrate_kbps;
        abr.note_sender_backlog();
        let after = abr.on_network_sample(0, 1_000, 20_000).target_bitrate_kbps;
        assert!(
            after < before,
            "sender backlog must cut bitrate without a congestion streak ({before} -> {after})"
        );
    }

    #[test]
    fn test_per_frame_burst_is_rate_limited_by_cooldown() {
        let mut abr = AbrController::new(40_000, 60);
        abr.set_user_limits(40_000, 60);
        let _ = abr.on_network_sample(0, 1_000, 20_000);
        let mut last = 40_000;
        for _ in 0..20 {
            last = abr.on_network_sample(0, 90_000, 220_000).target_bitrate_kbps;
        }
        assert!(
            last >= 30_000,
            "unthrottled per-frame backoff collapsed bitrate to {last}"
        );
    }

    #[test]
    fn test_user_bitrate_ceiling_and_1000mbps_support() {
        let mut abr = AbrController::new(8_000, 30);
        abr.set_user_limits(8_000, 30);
        for _ in 0..5 {
            let d = abr.on_network_sample(0, 1_000, 20_000);
            assert!(
                d.target_bitrate_kbps <= 8_000,
                "ABR exceeded user ceiling 8_000: {}",
                d.target_bitrate_kbps
            );
            assert_eq!(d.max_fps, 30);
        }

        abr.set_user_limits(1_000_000, 120);
        let high = abr.on_network_sample(0, 1_000, 10_000);
        assert_eq!(high.target_bitrate_kbps, 1_000_000);
        assert_eq!(high.max_fps, 120);
    }

    #[test]
    fn test_auto_negotiation_ramps_relay_40ms_and_backs_off_on_inflation() {
        let mut abr = AbrController::new(8_000, 30);
        abr.set_auto_negotiation(true, true, 30, 120, 2_000, 1_000_000);

        let clean = abr.on_path_sample(0, 2_000, 40_000, false);
        // Relay sessions start at 4 Mbps (not 8) and ramp from there, capped at 12 Mbps.
        assert!(
            clean.target_bitrate_kbps > 4_000 && clean.target_bitrate_kbps <= 12_000,
            "expected Relay auto bitrate ramp in (4000..=12000], got {}",
            clean.target_bitrate_kbps
        );
        assert_eq!(clean.max_fps, 60);

        let mut inflated = abr.on_path_sample(0, 50_000, 140_000, false);
        for _ in 0..3 {
            inflated = abr.on_path_sample(0, 50_000, 140_000, false);
        }
        assert!(
            inflated.target_bitrate_kbps < clean.target_bitrate_kbps,
            "expected backoff on sustained RTT inflation"
        );
        assert_eq!(inflated.max_fps, 30);
    }

    #[test]
    fn test_auto_negotiation_direct_low_rtt_allows_high_bitrate() {
        let mut abr = AbrController::new(8_000, 30);
        abr.set_auto_negotiation(true, true, 30, 120, 2_000, 1_000_000);
        let d = abr.on_path_sample(0, 1_000, 8_000, true);
        assert!(d.target_bitrate_kbps > 8_000);
        assert_eq!(d.max_fps, 120);
    }

    #[test]
    fn test_lan_tight_bufferbloat_backoff() {
        let mut abr = AbrController::new(20_000, 60);
        abr.set_auto_negotiation(true, true, 30, 120, 2_000, 1_000_000);
        let clean = abr.on_path_sample(0, 1_000, 2_000, true);
        let mut bloated = abr.on_path_sample(0, 1_000, 14_000, true); // +12ms RTT inflation on 2ms LAN
        for _ in 0..3 {
            bloated = abr.on_path_sample(0, 1_000, 14_000, true);
        }
        assert!(
            bloated.target_bitrate_kbps < clean.target_bitrate_kbps,
            "expected backoff on sustained +12ms LAN inflation ({} -> {})",
            clean.target_bitrate_kbps,
            bloated.target_bitrate_kbps
        );
    }

    #[test]
    fn test_clean_direct_lan_fast_starts_high_bitrate_without_mosaic_floor() {
        let mut abr = AbrController::new(8_000, 60);
        abr.set_auto_negotiation(true, true, 30, 120, 2_000, 80_000);

        let initial = abr.on_path_sample(0, 1_000, 2_000, true);
        assert!(
            initial.target_bitrate_kbps >= 25_000,
            "clean LAN should jump straight to >=25 Mbps instead of starving keyframes ({} kbps)",
            initial.target_bitrate_kbps
        );
        assert!(
            initial.max_fps > 60,
            "clean 25 Mbps LAN should preserve high FPS cap ({} fps)",
            initial.max_fps
        );

        // Simulated transient sender backlog at 0% packet loss should not crash LAN below 12 Mbps,
        // and <25 Mbps bitrate should cap FPS at 60 to preserve per-frame quality.
        let mut after_backlog = initial;
        for _ in 0..4 {
            abr.note_sender_backlog();
            after_backlog = abr.on_path_sample(0, 1_000, 2_000, true);
        }
        assert!(
            after_backlog.target_bitrate_kbps >= 12_000,
            "clean-loss LAN must hold >=12 Mbps floor ({} kbps)",
            after_backlog.target_bitrate_kbps
        );
        if after_backlog.target_bitrate_kbps < 25_000 {
            assert!(
                after_backlog.max_fps <= 60,
                "sub-25 Mbps LAN must cap FPS at <=60 ({} fps)",
                after_backlog.max_fps
            );
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn test_relay_session_starts_at_the_relay_start_rate() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(8_000, 60);
        abr.set_auto_negotiation(true, true, 30, 60, 1_500, 1_000_000);
        // Even a quiet, clean first sample must not jump far past the start rate: one ramp step is
        // x1.30 + 400, so 12 Mbps is a generous bound that still catches a regression to the cap.
        let d = abr.on_path_sample_at(t0, 0, 1_000, 40_000, false);
        assert!(
            d.target_bitrate_kbps >= RELAY_START_KBPS && d.target_bitrate_kbps <= 12_000,
            "relay start jumped to {} kbps",
            d.target_bitrate_kbps
        );
    }

    #[test]
    fn test_relay_ceiling_does_not_depend_on_rtt_and_reaches_the_relay_cap() {
        // A clean relay should be allowed to climb to RELAY_MAX_KBPS whether it is 25 ms or 140 ms
        // away; the old RTT tiers capped a 25 ms relay at 12-20 Mbps for no reason.
        for rtt_us in [25_000u32, 90_000, 140_000] {
            let t0 = Instant::now();
            let mut abr = AbrController::new(8_000, 60);
            abr.set_auto_negotiation(false, true, 30, 60, 1_500, 1_000_000);
            let mut last = 0;
            for i in 0..400u64 {
                last = abr
                    .on_path_sample_at(t0 + ms(1_000 * i), 0, 1_000, rtt_us, false)
                    .target_bitrate_kbps;
            }
            assert_eq!(last, RELAY_MAX_KBPS, "rtt {rtt_us} us stopped at {last} kbps");
        }
    }

    #[test]
    fn test_rtt_floor_is_not_absorbed_by_a_standing_queue() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(8_000, 60);
        abr.set_auto_negotiation(false, true, 30, 60, 1_500, 20_000);
        for i in 0..50 {
            abr.on_path_sample_at(t0 + ms(20 * i), 0, 1_000, 60_000, false);
        }
        // 25 s of a standing 1.4 s queue sampled at 50 Hz. The old drifting baseline climbed
        // 0.5 ms per sample (~600 ms here) and kept absorbing it.
        for i in 50..1_300 {
            abr.on_path_sample_at(t0 + ms(20 * i), 0, 0, 1_400_000, false);
        }
        assert_eq!(abr.baseline_rtt_us, Some(60_000));
    }

    #[test]
    fn test_measured_capacity_cuts_straight_to_the_link_rate() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(20_000, 60);
        abr.set_user_limits(20_000, 60);
        let mut last = 20_000;
        // 10 samples at 100 ms: back-offs fire at 0.1 s, 0.5 s and 0.9 s (350 ms cooldown).
        for i in 0..10 {
            let now = t0 + ms(100 * i);
            abr.note_delivery_rate_at(now, 3_000);
            last = abr
                .on_path_sample_at(now, 100, 80_000, 120_000, false)
                .target_bitrate_kbps;
        }
        // 20000 -> 10000 (never more than halve) -> 5000 -> 85% of 3000 kbps.
        assert!((2_540..=2_560).contains(&last), "converged to {last} kbps");
    }

    #[test]
    fn test_without_a_measurement_backoff_stays_gradual() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(20_000, 60);
        abr.set_user_limits(20_000, 60);
        let mut last = 20_000;
        for i in 0..10 {
            last = abr
                .on_path_sample_at(t0 + ms(100 * i), 100, 80_000, 120_000, false)
                .target_bitrate_kbps;
        }
        // Three 20% steps: 20000 * 0.8^3.
        assert!((10_000..=10_500).contains(&last), "got {last} kbps");
    }

    #[test]
    fn test_stale_delivery_rate_is_ignored() {
        let t0 = Instant::now();
        let mut abr = AbrController::new(20_000, 60);
        abr.set_user_limits(20_000, 60);
        abr.note_delivery_rate_at(t0, 1_000);
        // Measurement is 5 s old by the time congestion shows up: only the gentle 20% step applies.
        abr.on_path_sample_at(t0 + ms(5_000), 100, 80_000, 120_000, false);
        let d = abr.on_path_sample_at(t0 + ms(5_100), 100, 80_000, 120_000, false);
        assert_eq!(d.target_bitrate_kbps, 16_000);
    }

    /// A bottleneck link with a 150 ms tail-drop queue (what the relay now enforces) and 40 ms
    /// propagation delay. The controller must settle near the link rate with a short queue.
    #[test]
    fn test_converges_to_a_slow_bottleneck_with_a_short_queue() {
        const LINK_KBPS: f64 = 3_000.0;
        const BASE_RTT_US: u32 = 40_000;
        const QUEUE_CAP_MS: f64 = 150.0;
        let t0 = Instant::now();
        let mut abr = AbrController::new(8_000, 60);
        abr.set_auto_negotiation(false, true, 30, 60, 1_500, 20_000);

        let mut bitrate = 8_000u32;
        let mut queue_kbit = 0.0f64;
        let (mut late_max, mut late_min) = (0u32, u32::MAX);
        let (mut late_samples, mut late_deep_queue) = (0u32, 0u32);
        for i in 0..600u64 {
            let now = t0 + ms(100 * i);
            let sent_kbit = f64::from(bitrate) * 0.1;
            queue_kbit = (queue_kbit + sent_kbit - LINK_KBPS * 0.1).max(0.0);
            let cap_kbit = LINK_KBPS * QUEUE_CAP_MS / 1_000.0;
            let dropped_kbit = (queue_kbit - cap_kbit).max(0.0);
            queue_kbit -= dropped_kbit;
            let loss_permille = if sent_kbit > 0.0 {
                (dropped_kbit / sent_kbit * 1_000.0).min(1_000.0) as u16
            } else {
                0
            };
            let queue_us = (queue_kbit / LINK_KBPS * 1_000_000.0) as u32;
            // A saturated link delivers at its own rate; otherwise delivery equals what was sent.
            let delivered = if queue_kbit > 0.0 {
                LINK_KBPS as u32
            } else {
                bitrate.min(LINK_KBPS as u32)
            };
            abr.note_delivery_rate_at(now, delivered);
            let d = abr.on_path_sample_at(now, loss_permille, queue_us, BASE_RTT_US + queue_us, false);
            bitrate = d.target_bitrate_kbps;

            if i >= 300 {
                late_samples += 1;
                late_max = late_max.max(bitrate);
                late_min = late_min.min(bitrate);
                if queue_kbit >= cap_kbit * 0.9 {
                    late_deep_queue += 1;
                }
            }
        }
        assert!(late_max <= 4_500, "overshoots the 3000 kbps link: {late_max} kbps");
        assert!(late_min >= 1_200, "collapses far below the link: {late_min} kbps");
        assert!(
            late_deep_queue * 5 <= late_samples,
            "queue sat at its cap in {late_deep_queue}/{late_samples} samples"
        );
    }
}