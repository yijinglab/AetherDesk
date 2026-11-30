/// Adaptive Bitrate (ABR) & dynamic FEC controller tuned for interactive screen-content streaming.
#[derive(Debug, Clone, Copy)]
pub struct AbrDecision {
    pub target_bitrate_kbps: u32,
    pub max_fps: u8,
    pub fec_redundancy_ratio: f32,
}

pub struct AbrController {
    min_bitrate_kbps: u32,
    max_bitrate_kbps: u32,
    current_bitrate_kbps: u32,
    configured_max_fps: u8,
}

impl AbrController {
    pub fn new(initial_bitrate_kbps: u32, configured_max_fps: u8) -> Self {
        Self {
            min_bitrate_kbps: 600,
            max_bitrate_kbps: 35_000,
            current_bitrate_kbps: initial_bitrate_kbps.clamp(600, 35_000),
            configured_max_fps: configured_max_fps.clamp(15, 144),
        }
    }

    pub fn set_user_limits(&mut self, target_bitrate_kbps: u32, max_fps: u8) {
        self.max_bitrate_kbps = (target_bitrate_kbps * 2).clamp(1_500, 60_000);
        self.current_bitrate_kbps =
            target_bitrate_kbps.clamp(self.min_bitrate_kbps, self.max_bitrate_kbps);
        self.configured_max_fps = max_fps.clamp(15, 144);
    }

    /// Computes updated encoder bitrate, frame rate cap, and RS-FEC parity ratio from receiver telemetry.
    pub fn on_feedback(&mut self, loss_rate_permille: u16, queuing_delay_us: u32) -> AbrDecision {
        self.on_network_sample(loss_rate_permille, queuing_delay_us, 0)
    }

    /// Computes updated encoder bitrate, frame rate cap, and RS-FEC parity ratio using loss, delay, and RTT.
    pub fn on_network_sample(
        &mut self,
        loss_rate_permille: u16,
        queuing_delay_us: u32,
        rtt_us: u32,
    ) -> AbrDecision {
        let loss_ratio = f32::from(loss_rate_permille) / 1000.0;

        // 1. Delay-gradient + RTT + packet-loss AIMD congestion control
        if queuing_delay_us > 18_000 || loss_rate_permille > 80 || rtt_us > 350_000 {
            // Severe queue buildup, high relay RTT, or >8% loss: back off aggressively by 25%
            self.current_bitrate_kbps =
                ((self.current_bitrate_kbps as f32 * 0.75) as u32).max(self.min_bitrate_kbps);
        } else if queuing_delay_us > 8_000 || loss_rate_permille > 20 || rtt_us > 160_000 {
            // Moderate congestion / elevated RTT: gentle 10% reduction before buffers bloat
            self.current_bitrate_kbps =
                ((self.current_bitrate_kbps as f32 * 0.90) as u32).max(self.min_bitrate_kbps);
        } else if queuing_delay_us < 4_000
            && loss_rate_permille < 5
            && (rtt_us == 0 || rtt_us < 90_000)
        {
            // Clean low-latency link: ramp bitrate smoothly by +6%
            self.current_bitrate_kbps =
                ((self.current_bitrate_kbps as f32 * 1.06) as u32 + 150).min(self.max_bitrate_kbps);
        }

        // 2. Dynamic FEC redundancy scaling
        let fec_redundancy_ratio = if loss_rate_permille <= 5 {
            0.06
        } else if loss_rate_permille <= 120 {
            (loss_ratio * 1.65).clamp(0.10, 0.30)
        } else {
            0.35
        };

        // 3. Under heavy loss (>15%) or severe RTT (>400ms), step down FPS to preserve responsiveness
        let max_fps = if loss_rate_permille > 150 || rtt_us > 400_000 {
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
