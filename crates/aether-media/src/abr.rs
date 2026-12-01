use std::time::{Duration, Instant};

/// Adaptive Bitrate (ABR) & dynamic FEC controller tuned for interactive screen-content streaming.
#[derive(Debug, Clone, Copy)]
pub struct AbrDecision {
    pub target_bitrate_kbps: u32,
    pub max_fps: u8,
    pub fec_redundancy_ratio: f32,
}

/// Minimum interval between consecutive ABR bitrate reductions so per-frame ACKs cannot trigger
/// an exponential death spiral on a single transient RTT spike.
const BACKOFF_COOLDOWN: Duration = Duration::from_millis(450);
/// Minimum interval between consecutive ABR bitrate ramp-ups.
const RAMP_COOLDOWN: Duration = Duration::from_millis(850);

pub struct AbrController {
    min_bitrate_kbps: u32,
    max_bitrate_kbps: u32,
    current_bitrate_kbps: u32,
    configured_max_fps: u8,
    baseline_rtt_us: Option<u32>,
    last_backoff_at: Option<Instant>,
    last_ramp_at: Option<Instant>,
}

impl AbrController {
    pub fn new(initial_bitrate_kbps: u32, configured_max_fps: u8) -> Self {
        let clamped_max = (initial_bitrate_kbps.saturating_mul(2)).clamp(6_000, 1_000_000);
        let min_floor = (initial_bitrate_kbps / 5).clamp(1_500, 20_000).min(clamped_max);
        Self {
            min_bitrate_kbps: min_floor,
            max_bitrate_kbps: clamped_max,
            current_bitrate_kbps: initial_bitrate_kbps.clamp(min_floor, clamped_max),
            configured_max_fps: configured_max_fps.clamp(15, 144),
            baseline_rtt_us: None,
            last_backoff_at: None,
            last_ramp_at: None,
        }
    }

    pub fn set_user_limits(&mut self, target_bitrate_kbps: u32, max_fps: u8) {
        // Respect the user's explicit bitrate ceiling (8..=1000 Mbps) so ABR never overshoots into
        // uplink saturation, while keeping a readable floor before stepping down FPS.
        self.max_bitrate_kbps = target_bitrate_kbps.clamp(1_000, 1_000_000);
        self.min_bitrate_kbps = (target_bitrate_kbps / 4)
            .clamp(1_500, 20_000)
            .min(self.max_bitrate_kbps);
        self.current_bitrate_kbps = self.max_bitrate_kbps;
        self.configured_max_fps = max_fps.clamp(15, 144);
        self.baseline_rtt_us = None;
        self.last_backoff_at = None;
        self.last_ramp_at = None;
    }

    /// Computes updated encoder bitrate, frame rate cap, and RS-FEC parity ratio from receiver telemetry.
    pub fn on_feedback(&mut self, loss_rate_permille: u16, queuing_delay_us: u32) -> AbrDecision {
        self.on_network_sample(loss_rate_permille, queuing_delay_us, 0)
    }

    /// Computes updated encoder bitrate, frame rate cap, and RS-FEC parity ratio using loss,
    /// one-way queuing delay, and **RTT inflation above baseline** (never absolute WAN/relay RTT).
    pub fn on_network_sample(
        &mut self,
        loss_rate_permille: u16,
        queuing_delay_us: u32,
        rtt_us: u32,
    ) -> AbrDecision {
        let loss_ratio = f32::from(loss_rate_permille) / 1000.0;

        // Track minimum transport RTT baseline with slow upward drift so fixed propagation or
        // relay latency never triggers false congestion backoff.
        let rtt_inflation_us = if rtt_us > 0 {
            let base = match self.baseline_rtt_us {
                Some(prev) if rtt_us < prev => rtt_us,
                Some(prev) => prev.saturating_add(((rtt_us - prev) / 128).min(500)),
                None => rtt_us,
            };
            self.baseline_rtt_us = Some(base);
            rtt_us.saturating_sub(base)
        } else {
            0
        };

        let can_backoff = self
            .last_backoff_at
            .map_or(true, |t| t.elapsed() >= BACKOFF_COOLDOWN);
        let can_ramp = self
            .last_ramp_at
            .map_or(true, |t| t.elapsed() >= RAMP_COOLDOWN)
            && self
                .last_backoff_at
                .map_or(true, |t| t.elapsed() >= RAMP_COOLDOWN);

        // 1. Cooldown-gated delay-gradient + RTT-inflation + packet-loss AIMD control
        if queuing_delay_us > 50_000 || loss_rate_permille > 80 || rtt_inflation_us > 90_000 {
            if can_backoff {
                self.current_bitrate_kbps =
                    ((self.current_bitrate_kbps as f32 * 0.82) as u32).max(self.min_bitrate_kbps);
                self.last_backoff_at = Some(Instant::now());
            }
        } else if queuing_delay_us > 20_000 || loss_rate_permille > 25 || rtt_inflation_us > 45_000
        {
            if can_backoff {
                self.current_bitrate_kbps =
                    ((self.current_bitrate_kbps as f32 * 0.92) as u32).max(self.min_bitrate_kbps);
                self.last_backoff_at = Some(Instant::now());
            }
        } else if queuing_delay_us < 12_000 && loss_rate_permille < 5 && rtt_inflation_us < 20_000
        {
            if can_ramp {
                self.current_bitrate_kbps =
                    ((self.current_bitrate_kbps as f32 * 1.10) as u32 + 300)
                        .min(self.max_bitrate_kbps);
                self.last_ramp_at = Some(Instant::now());
            }
        }

        // 2. Dynamic FEC redundancy scaling
        let fec_redundancy_ratio = if loss_rate_permille <= 5 {
            0.06
        } else if loss_rate_permille <= 120 {
            (loss_ratio * 1.65).clamp(0.10, 0.30)
        } else {
            0.35
        };

        // 3. Under severe congestion or high bufferbloat, step down FPS so per-frame sharpness holds.
        let max_fps = if loss_rate_permille > 150 || rtt_inflation_us > 180_000 {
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
}
