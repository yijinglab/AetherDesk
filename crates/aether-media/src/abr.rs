use crate::windowed::WindowedMin;
use std::time::{Duration, Instant};

/// Adaptive Bitrate (ABR) & dynamic FEC controller tuned for interactive screen-content streaming
/// (Sunshine/Moonlight-style delay-gradient bandwidth & frame-rate negotiation).
/// Five-tier automatic network path classification driving ABR ceilings, in-flight frame windows,
/// and keyframe burst multipliers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkTier {
    /// Tier 1: Same-LAN mDNS/direct or overlay VPN (<1 ms, up to 1000 Mbps).
    Tier1Lan,
    /// Tier 2: Global public IPv6 direct P2P (<10 ms, up to 1000 Mbps).
    Tier2Ipv6Direct,
    /// Tier 3: Public IPv4 STUN/QAD hole-punched P2P (<30 ms, up to 1000 Mbps).
    Tier3Ipv4P2p,
    /// Tier 4: Self-hosted eBPF/XDP UDP fast-path relay (`3478/udp`, up to 80 Mbps, or the
    /// per-session cap the relay advertises).
    Tier4XdpRelay,
    /// Tier 5: Public fallback relay (`iroh` n0 WebSocket/QUIC, capped at 15 Mbps).
    Tier5PublicRelay,
}

impl NetworkTier {
    /// Classifies the active transport path into one of the five tiers.
    pub fn classify(is_direct: bool, mode_label: &str, xdp_fastpath_active: bool) -> Self {
        Self::classify_with_rtt(is_direct, mode_label, xdp_fastpath_active, 0)
    }

    /// RTT-aware tier classification: prevents high-latency overlay VPNs (Tailscale DERP,
    /// ZeroTier/WireGuard over WAN) from receiving `Tier1Lan` (100 Mbps / 6x IDR burst / 4-frame
    /// in-flight cap), which causes severe bufferbloat and ACK-window starvation on WAN tunnels.
    pub fn classify_with_rtt(
        is_direct: bool,
        mode_label: &str,
        xdp_fastpath_active: bool,
        rtt_us: u32,
    ) -> Self {
        match (is_direct, mode_label, xdp_fastpath_active) {
            (true, "LAN", _) if rtt_us == 0 || rtt_us < 25_000 => Self::Tier1Lan,
            (true, "VPN-Direct", _) if rtt_us == 0 || rtt_us < 12_000 => Self::Tier1Lan,
            (true, "LAN" | "VPN-Direct", _) => Self::Tier3Ipv4P2p,
            (true, "P2P-v6", _) => Self::Tier2Ipv6Direct,
            (true, _, _) => Self::Tier3Ipv4P2p,
            (false, _, true) => Self::Tier4XdpRelay,
            (false, _, false) => Self::Tier5PublicRelay,
        }
    }

    /// Safe physical-link ABR ceiling in kbps for this tier.
    pub fn ceiling_kbps(self) -> u32 {
        match self {
            Self::Tier1Lan => 100_000,
            Self::Tier2Ipv6Direct => 100_000,
            Self::Tier3Ipv4P2p => 80_000,
            // Relays default to a 120 Mbps per-session cap; the delivery-rate feedback pulls the
            // bitrate down when the relay's link is narrower.
            Self::Tier4XdpRelay => 80_000,
            Self::Tier5PublicRelay => 15_000,
        }
    }

    /// Maximum unacknowledged in-flight frames allowed before BDP frame pacing holds capture.
    /// Sized by Little's Law (`ceil(fps * ack_loop_rtt) + 2`) so 2K 60 FPS and 4K 30 FPS sustain
    /// full target frame rate over 50-95 ms WAN/Relay links without ACK-window starvation.
    pub fn max_inflight_frames(self) -> u32 {
        match self {
            Self::Tier1Lan => 4,
            Self::Tier2Ipv6Direct => 6,
            Self::Tier3Ipv4P2p => 6,
            Self::Tier4XdpRelay => 5,
            Self::Tier5PublicRelay => 5,
        }
    }

    /// Monotonic quality rank of this network path (`0 = L5-Relay` .. `4 = L1-LAN`).
    pub fn rank(self) -> u8 {
        match self {
            Self::Tier5PublicRelay => 0,
            Self::Tier4XdpRelay => 1,
            Self::Tier3Ipv4P2p => 2,
            Self::Tier2Ipv6Direct => 3,
            Self::Tier1Lan => 4,
        }
    }

    /// Recommended IDR burst multiplier relative to average P-frame size.
    pub fn idr_boost(self) -> u32 {
        match self {
            Self::Tier1Lan => 6,
            Self::Tier2Ipv6Direct => 4,
            Self::Tier3Ipv4P2p => 3,
            Self::Tier4XdpRelay => 2,
            Self::Tier5PublicRelay => 1,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Tier1Lan => "L1-LAN",
            Self::Tier2Ipv6Direct => "L2-IPv6",
            Self::Tier3Ipv4P2p => "L3-P2P",
            Self::Tier4XdpRelay => "L4-XDP",
            Self::Tier5PublicRelay => "L5-Relay",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AbrDecision {
    pub target_bitrate_kbps: u32,
    pub max_fps: u8,
    pub fec_redundancy_ratio: f32,
    /// True when severe congestion at low bitrate requires temporarily releasing the encoder QP
    /// ceiling (e.g. up to QP 34) to keep latency low without triggering an IDR death spiral.
    pub release_qp_cap: bool,
}

/// Minimum interval between consecutive ABR bitrate reductions so per-frame ACKs cannot trigger
/// an exponential death spiral on a single transient RTT spike.
const BACKOFF_COOLDOWN: Duration = Duration::from_millis(350);
/// Minimum interval between consecutive ABR bitrate ramp-ups.
const RAMP_COOLDOWN: Duration = Duration::from_millis(850);
/// Minimum interval between automatic FPS tier increases (avoids encoder reopen thrashing).
const FPS_RAMP_COOLDOWN: Duration = Duration::from_millis(1_500);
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
const MEASURED_CAPACITY_FLOOR_KBPS: u32 = 1_500;
/// Relay paths start here. A relay's egress used to be the narrowest hop, but the relay now drops
/// stale packets (120 ms head-drop) so an overshoot costs a brief loss spike instead of seconds of
/// queue, and the delivery-rate cap pulls the bitrate back to the measured capacity within ~1 s.
const RELAY_START_KBPS: u32 = 15_000;
/// Ceiling for relay-forwarded streams. Dense, fully redrawn 2K/4K60 scrolling text needs 35-60 Mbps
/// headroom over a 100 Mbps relay. The encoder is VBR: a static desktop does not spend the target,
/// so a high ceiling costs nothing while idle.
const RELAY_MAX_KBPS: u32 = 65_000;
fn next_fps_tier(current: u8, max_fps: u8) -> u8 {
    let next = if current < 24 {
        24
    } else if current < 30 {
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
    } else if current > 24 {
        24
    } else {
        15
    };
    prev.max(min_fps.max(15))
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
    /// Consecutive feedback samples on a direct (non-LAN-fast, non-relay-exempt) path with zero
    /// measured loss and no congestion. Gates the reduced direct-WAN FEC floor (see
    /// `DIRECT_CLEAN_STREAK_CONFIRM` in `on_path_sample_at`) so a path freshly connecting or
    /// still accumulating its first loss-estimator samples -- which reads identically to a truly
    /// clean path until enough traffic has flowed to reveal otherwise -- keeps full protection.
    direct_clean_streak: u32,
    /// Set by the sender when its local QUIC datagram queue exceeded the latency budget. This is
    /// direct evidence that the path is slower than the encoder, so it backs off immediately.
    sender_backlog: bool,
    /// Optional 5-tier network classification that dynamically clamps the ABR ceiling.
    active_tier: Option<NetworkTier>,
    /// EWMA-smoothed one-way queuing delay (us) to filter OS scheduling jitter.
    smoothed_qdelay_us: u32,
    /// Most recent observed sending/acked bitrate (kbps) used for desktop idle-freeze protection.
    recent_sent_kbps: Option<(u32, Instant)>,
    /// True while severe congestion at low bitrate has temporarily released the encoder QP cap.
    congested_qp_released: bool,
    /// `true` = FluidMotion (`极致跟手流畅`): lock native resolution AND keep full target FPS on
    /// weak networks, adapting strictly by lowering bitrate (and relaxing MaxQP at low bitrates).
    fluid_motion: bool,
    /// Preserves the live converged auto-bitrate across mid-session `ConfigureStream` +
    /// `NegotiateStream` pairs (e.g., FPS cap or degrade-policy changes) once RTT is measured.
    prev_auto_bitrate_kbps: Option<u32>,
    /// Per-session bandwidth cap the UDP relay advertised, if any.
    relay_rate_mbps: Option<u32>,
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
            direct_clean_streak: 0,
            sender_backlog: false,
            active_tier: None,
            smoothed_qdelay_us: 0,
            recent_sent_kbps: None,
            congested_qp_released: false,
            fluid_motion: false,
            prev_auto_bitrate_kbps: None,
            relay_rate_mbps: None,
        }
    }

    /// Returns the controller's active target bitrate in kbps.
    pub fn current_bitrate_kbps(&self) -> u32 {
        self.current_bitrate_kbps
    }

    /// Configures weak-network degradation policy:
    /// - `false` (`OfficeSharp`): lock native resolution, lower bitrate and step down FPS on weak links.
    /// - `true` (`FluidMotion`): lock native resolution and preserve full interactive FPS, lowering only bitrate.
    pub fn set_fluid_motion(&mut self, fluid_motion: bool) {
        self.fluid_motion = fluid_motion;
        if fluid_motion && self.auto_fps {
            self.current_fps = self.current_fps.max(self.min_fps.max(30)).min(self.max_fps);
        }
    }

    pub fn set_user_limits(&mut self, target_bitrate_kbps: u32, max_fps: u8) {
        // Preserve live auto-bitrate before switching off auto mode so a paired `NegotiateStream`
        // (e.g. FPS/policy update mid-session) restores the converged link bitrate seamlessly.
        let had_live_rtt = self.baseline_rtt_us.is_some();
        if self.auto_bitrate && had_live_rtt {
            self.prev_auto_bitrate_kbps = Some(self.current_bitrate_kbps);
        }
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
        if !had_live_rtt {
            self.baseline_rtt_us = None;
            self.rtt_floor.clear();
            self.delivery = None;
            self.path_class_seen = false;
            self.last_backoff_at = None;
            self.last_ramp_at = None;
            self.last_fps_up_at = None;
            self.last_fps_down_at = None;
            self.congested_streak = 0;
            self.direct_clean_streak = 0;
            self.smoothed_qdelay_us = 0;
            self.recent_sent_kbps = None;
            self.congested_qp_released = false;
        }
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
        let had_live_rtt = self.baseline_rtt_us.is_some();
        let preserved_auto = if self.auto_bitrate && had_live_rtt {
            Some(self.current_bitrate_kbps)
        } else {
            self.prev_auto_bitrate_kbps.take()
        };
        self.auto_fps = auto_fps;
        self.auto_bitrate = auto_bitrate;
        let clamped_min_fps = min_fps.clamp(15, if auto_fps { 60 } else { 120 });
        // In `Auto` FPS mode, stabilize ceiling at 60 FPS across all network tiers (LAN & Relay)
        // so 6W iGPUs (Intel N100 2.8K) and 4K dGPUs (RX 480) never thrash into 120 FPS L5.2
        // overdrive; manual 90/120 FPS selections (`auto_fps == false`) remain unrestricted.
        let effective_max_fps = if auto_fps { max_fps.min(60) } else { max_fps };
        let clamped_max_fps = effective_max_fps.clamp(clamped_min_fps, 144);
        self.min_fps = clamped_min_fps;
        self.max_fps = clamped_max_fps;
        self.configured_max_fps = clamped_max_fps;
        self.current_fps = clamped_max_fps;

        let clamped_min_br = min_bitrate_kbps.clamp(1_500, 1_000_000);
        let clamped_max_br = max_bitrate_kbps.clamp(clamped_min_br, 1_000_000);
        self.min_bitrate_kbps = clamped_min_br;
        self.max_bitrate_kbps = clamped_max_br;
        if auto_bitrate {
            if let Some(live_kbps) = preserved_auto {
                self.current_bitrate_kbps = live_kbps.clamp(clamped_min_br, clamped_max_br);
            } else {
                // Start at full 40 Mbps optimal VBR target on classified fast UDP tiers (LAN/P2P/XDP),
                // or 15 Mbps when untiered / on Tier-5 public TCP relay.
                let start_kbps = if matches!(
                    self.active_tier,
                    Some(
                        NetworkTier::Tier1Lan
                            | NetworkTier::Tier2Ipv6Direct
                            | NetworkTier::Tier3Ipv4P2p
                            | NetworkTier::Tier4XdpRelay
                    )
                ) {
                    40_000u32
                } else {
                    15_000u32
                };
                self.current_bitrate_kbps = start_kbps.clamp(clamped_min_br, clamped_max_br);
            }
        } else {
            self.prev_auto_bitrate_kbps = None;
            self.current_bitrate_kbps = clamped_max_br;
        }
        if !had_live_rtt {
            self.baseline_rtt_us = None;
            self.rtt_floor.clear();
            self.delivery = None;
            self.path_class_seen = false;
            self.last_backoff_at = None;
            self.last_ramp_at = None;
            self.last_fps_up_at = None;
            self.last_fps_down_at = None;
            self.congested_streak = 0;
            self.direct_clean_streak = 0;
            self.smoothed_qdelay_us = 0;
            self.recent_sent_kbps = None;
            self.congested_qp_released = false;
        }
    }

    /// Records the per-session cap the UDP relay advertised (`None` for older relays).
    pub fn set_relay_rate_mbps(&mut self, rate_mbps: Option<u32>) {
        self.relay_rate_mbps = rate_mbps;
    }

    /// A tier's ceiling. The UDP relay's follows the cap it advertised, leaving room for FEC.
    fn tier_ceiling_kbps(&self, tier: NetworkTier) -> u32 {
        match (tier, self.relay_rate_mbps) {
            (NetworkTier::Tier4XdpRelay, Some(mbps)) => {
                (mbps.saturating_mul(850)).clamp(10_000, 100_000)
            }
            _ => tier.ceiling_kbps(),
        }
    }

    /// Updates the active 5-tier network path classification so ABR clamps its ceiling to the
    /// safe physical capacity of the current tier (e.g. 12 Mbps on L5 public relay, 40 Mbps on
    /// L4 XDP relay, 100 Mbps on L1 LAN).
    pub fn set_network_tier(&mut self, tier: NetworkTier) {
        self.active_tier = Some(tier);
    }

    /// Called when the transport upgrades from a constrained fallback tier (e.g. L5 TCP/n0 relay)
    /// to a fast path (L4 XDP 3478/udp or L1/L2/L3 direct P2P). Clears early startup congestion
    /// scars and unlocks the full 40 Mbps optimal VBR budget across all resolution presets.
    pub fn on_tier_upgrade(&mut self, new_tier: NetworkTier) {
        self.active_tier = Some(new_tier);
        self.congested_streak = 0;
        self.direct_clean_streak = 0;
        self.congested_qp_released = false;
        self.sender_backlog = false;
        self.smoothed_qdelay_us = 0;
        self.last_backoff_at = None;
        if self.auto_bitrate {
            let cap = self.max_bitrate_kbps.min(self.tier_ceiling_kbps(new_tier));
            let default_start = if new_tier == NetworkTier::Tier5PublicRelay {
                15_000u32
            } else {
                40_000u32
            };
            let target = default_start.clamp(self.min_bitrate_kbps, cap);
            if self.current_bitrate_kbps < target {
                self.current_bitrate_kbps = target;
            }
        }
        if self.auto_fps {
            self.current_fps = self.max_fps.min(60).max(self.min_fps);
        }
    }

    /// Called when the transport drops from a high-capacity UDP path (`L4-XDP` / `L1..L3`) down to
    /// `L5-Relay` (`QUIC-over-WebSocket-over-TCP`). Immediately clamps `current_bitrate_kbps` to a
    /// safe TCP-tunnel budget (`<= 10 Mbps`) so the first post-fallback video frames cannot flood
    /// the WebSocket send queue at `25–45 Mbps`.
    pub fn on_tier_downgrade(&mut self, new_tier: NetworkTier) {
        self.on_tier_downgrade_at(Instant::now(), new_tier);
    }

    pub fn on_tier_downgrade_at(&mut self, now: Instant, new_tier: NetworkTier) {
        self.active_tier = Some(new_tier);
        self.last_ramp_at = Some(now);
        if self.auto_bitrate {
            let safe_start = if new_tier == NetworkTier::Tier5PublicRelay {
                10_000
            } else {
                self.tier_ceiling_kbps(new_tier)
            };
            let cap = self
                .max_bitrate_kbps
                .min(self.tier_ceiling_kbps(new_tier))
                .min(safe_start)
                .max(self.min_bitrate_kbps);
            if self.current_bitrate_kbps > cap {
                self.current_bitrate_kbps = cap;
            }
        }
    }

    /// Phase 3 A3 ABR companion change (05-phase3-design doc §2.9 point 1): called when the
    /// media carrier switches to a *different carrier of the same physical path* -- e.g. the
    /// arbiter handing the same LAN/P2P link from QUIC to the UDP fast path, or back -- as
    /// opposed to [`Self::on_tier_upgrade`]/[`Self::on_tier_downgrade_at`], which are for a
    /// genuine change in path quality. Deliberately touches nothing about bitrate, FPS, or
    /// congestion streaks: unlike a real tier change, a same-path carrier switch is not evidence
    /// that the link itself got better or worse, so there is nothing to reset there. Its only
    /// job is the RTT floor: the two carriers typically measure RTT slightly differently (05 doc
    /// §3.5 R9: fast-path RTT comes from probe-ACK EWMA, QUIC's comes from `srtt`), and without
    /// this, a new carrier whose own baseline reads a few ms higher than the old floor would
    /// otherwise be misread as 20-30ms of standing queue for up to the floor's full 30s window
    /// (05 doc §1.3 point 3). A *lower* new baseline needs no special handling: `WindowedMin`
    /// already adopts a new minimum on the very next sample.
    pub fn on_carrier_switch(&mut self, new_base_rtt_us_hint: u32) {
        if new_base_rtt_us_hint == 0 {
            return;
        }
        let stale_floor_us = self.rtt_floor.min().unwrap_or(0).max(0) as u32;
        if stale_floor_us > 0 && new_base_rtt_us_hint > stale_floor_us.saturating_add(5_000) {
            self.rtt_floor.clear();
            self.baseline_rtt_us = None;
        }
    }

    /// Test-only accessor for [`Self::on_carrier_switch`]'s own tests: the current RTT floor
    /// (`None` when no sample has ever landed), so the reset can be verified directly instead of
    /// through `on_path_sample_at`'s much larger, harder-to-hand-predict congestion/ramp
    /// decision tree (every other consumer of this field).
    #[cfg(test)]
    fn rtt_floor_us_for_test(&self) -> Option<u32> {
        self.rtt_floor.min().map(|v| v.max(0) as u32)
    }

    /// Called when desktop motion resumes after `>= 12 s` of 0-FPS idle on a non-XDP TCP WebSocket
    /// relay (`L5-Relay`). Because the OS TCP socket resets `cwnd` via `tcp_slow_start_after_idle`,
    /// soft-starting ABR at `<= 10 Mbps` for one `RAMP_COOLDOWN` (`850 ms`) prevents post-idle
    /// TCP queue spikes while keeping opening scroll text crisp.
    pub fn on_relay_idle_resume(&mut self) {
        self.on_relay_idle_resume_at(Instant::now());
    }

    pub fn on_relay_idle_resume_at(&mut self, now: Instant) {
        self.congested_streak = 0;
        self.direct_clean_streak = 0;
        self.smoothed_qdelay_us = 0;
        self.last_ramp_at = Some(now);
        if self.auto_bitrate {
            let soft_cap = 10_000u32.clamp(self.min_bitrate_kbps, self.max_bitrate_kbps);
            if self.current_bitrate_kbps > soft_cap {
                self.current_bitrate_kbps = soft_cap;
            }
        }
    }

    /// Called when desktop motion resumes after `>= 20 s` of 0-FPS idle on a non-LAN WAN/XDP path.
    /// Clears stale pre-idle congestion streaks and queue-delay EWMA while preserving full target
    /// bitrate (bitrate is only lowered under confirmed weak-network congestion).
    pub fn on_wan_idle_resume(&mut self) {
        self.on_wan_idle_resume_at(Instant::now());
    }

    pub fn on_wan_idle_resume_at(&mut self, now: Instant) {
        self.congested_streak = 0;
        self.direct_clean_streak = 0;
        self.smoothed_qdelay_us = 0;
        self.last_ramp_at = Some(now);
    }

    /// Records the recent actual video send/ack throughput (kbps). When a static desktop sends
    /// less than 25% of `current_bitrate_kbps`, ABR freezes upward probing so idle periods never
    /// inflate target bitrate blindly.
    pub fn note_sent_rate(&mut self, kbps: u32) {
        self.note_sent_rate_at(Instant::now(), kbps);
    }

    pub fn note_sent_rate_at(&mut self, now: Instant, kbps: u32) {
        self.recent_sent_kbps = Some((kbps, now));
    }

    fn fresh_sent_kbps(&self, now: Instant) -> Option<u32> {
        self.recent_sent_kbps
            .filter(|&(_, at)| now.saturating_duration_since(at) <= DELIVERY_RATE_MAX_AGE)
            .map(|(kbps, _)| kbps)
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
            if !is_direct
                && !matches!(self.active_tier, Some(NetworkTier::Tier4XdpRelay))
                && self.auto_bitrate
            {
                self.current_bitrate_kbps = self
                    .current_bitrate_kbps
                    .min(RELAY_START_KBPS)
                    .max(self.min_bitrate_kbps.min(RELAY_START_KBPS));
            }
        }

        let is_clean_lan = is_direct
            && baseline_rtt_us > 0
            && (baseline_rtt_us < 8_000
                || (matches!(self.active_tier, Some(NetworkTier::Tier1Lan))
                    && baseline_rtt_us < 15_000));
        let is_low_rtt_direct = is_direct && baseline_rtt_us > 0 && baseline_rtt_us < 15_000;
        let is_fast_udp_tier = is_low_rtt_direct
            || matches!(
                self.active_tier,
                Some(
                    NetworkTier::Tier1Lan
                        | NetworkTier::Tier2Ipv6Direct
                        | NetworkTier::Tier3Ipv4P2p
                        | NetworkTier::Tier4XdpRelay
                )
            );

        // Effective ceiling respects user max; in Auto bitrate mode it uses the physical network
        // tier ceiling (never throttling purely on propagation RTT distance).
        let effective_max_bitrate = if self.auto_bitrate {
            let path_cap: u32 = if let Some(tier) = self.active_tier {
                self.tier_ceiling_kbps(tier)
            } else if !is_direct {
                RELAY_MAX_KBPS
            } else if is_clean_lan {
                80_000
            } else {
                45_000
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
        // EWMA-smoothed one-way queuing delay filters single OS scheduling spikes while still
        // reacting rapidly to sustained bufferbloat.
        self.smoothed_qdelay_us = if self.smoothed_qdelay_us == 0 {
            queuing_delay_us
        } else {
            (self.smoothed_qdelay_us.saturating_mul(3).saturating_add(queuing_delay_us)) / 4
        };
        let eff_qdelay_us = queuing_delay_us.max(self.smoothed_qdelay_us);
        // Separate true bandwidth/bufferbloat congestion (queue delay, RTT inflation, sender backlog)
        // from non-congestive cross-ISP random packet loss (25-30% loss with low queuing delay) so
        // dirty ISP peering does NOT crush bitrate to 1.5 Mbps or FPS to 15 FPS!
        let queue_severe = backlog || eff_qdelay_us > 25_000 || rtt_inflation_us > 25_000;
        let queue_moderate = eff_qdelay_us > 10_000 || rtt_inflation_us > 10_000;
        let severe_congestion = queue_severe || (loss_rate_permille >= 20 && queue_moderate);
        let moderate_congestion =
            queue_moderate || (loss_rate_permille > 10 && eff_qdelay_us > 8_000);
        let random_link_loss = loss_rate_permille >= 30 && !queue_severe && !queue_moderate;
        let clean_link = !backlog
            && eff_qdelay_us < 8_000
            && loss_rate_permille <= 2
            && rtt_inflation_us < 5_000;
        let clean_queue_lossy_link =
            random_link_loss && eff_qdelay_us < 10_000 && rtt_inflation_us < 10_000;

        // Compute dynamic RS-FEC ratio up front so ABR can budget `video * (1 + fec)` cleanly
        // inside path capacity under 25-30% cross-ISP packet loss without self-inflicted queues.
        // Uses Binomial / Gilbert-Elliott safety margin: at 25% loss -> ~64% FEC; at 30% -> ~78%.
        // Only a zero-loss TCP L5 Relay drops FEC to 0.0: TCP already retransmits. UDP paths,
        // LAN included, keep a floor because a lost single-packet frame (typing, cursor) leaves
        // nothing to NACK or count, so a 0% floor would never re-arm on lossy Wi-Fi.
        let zero_loss_exempt = loss_rate_permille == 0
            && !severe_congestion
            && !moderate_congestion
            && matches!(self.active_tier, Some(NetworkTier::Tier5PublicRelay));
        let is_lan = is_direct
            && ((rtt_us > 0 && rtt_us < 5_000)
                || (matches!(self.active_tier, Some(NetworkTier::Tier1Lan))
                    && baseline_rtt_us > 0
                    && baseline_rtt_us < 5_000));
        // Tracks consecutive samples with zero measured loss and no congestion on a direct path
        // that is NOT LAN (i.e. a WAN public-direct P2P path). Any non-clean sample -- real loss,
        // however small, or congestion -- resets it immediately, so this can only grow on a path
        // that has stayed genuinely clean sample after sample.
        if is_direct && loss_rate_permille == 0 && !severe_congestion && !moderate_congestion {
            self.direct_clean_streak = self.direct_clean_streak.saturating_add(1);
        } else {
            self.direct_clean_streak = 0;
        }
        // `DIRECT_CLEAN_STREAK_CONFIRM` consecutive clean samples before trusting a direct WAN
        // path enough to drop its FEC floor from 0.15 to 1/16 (one RS parity shard for a typical
        // K<=16 P-frame). This exists because a path's FIRST few samples -- before the loss
        // estimator has seen enough traffic to reveal real loss -- read identically to a truly
        // clean path, and `02-network-fec-abr.md`'s "0% loss direct pays 15-30% overhead"
        // complaint is about a *sustained* clean link, not that cold-start window. 200 is a large
        // margin on purpose: on a path with a true 5% Bernoulli loss rate, the chance of 200
        // consecutive clean samples happening purely by chance is 0.95^200 =~ 3.5e-5, so this
        // cannot realistically misfire during the exact "real loss, briefly reads as 0" scenario
        // that regressed `chaos_loss_80ms_rtt_with_idr_bursts` and
        // `chaos_step_bandwidth_20_to_4_to_15_mbps` when the floor itself (not just the
        // zero-loss branch) was lowered instead.
        const DIRECT_CLEAN_STREAK_CONFIRM: u32 = 200;
        let direct_confirmed_clean = is_direct
            && !is_lan
            && !severe_congestion
            && self.direct_clean_streak >= DIRECT_CLEAN_STREAK_CONFIRM;
        let fec_floor: f32 = if severe_congestion {
            0.15
        } else if zero_loss_exempt {
            0.0
        } else if direct_confirmed_clean {
            1.0 / 16.0
        } else if is_direct {
            0.15
        } else {
            0.08
        };
        let fec_redundancy_ratio = if loss_rate_permille == 0 {
            fec_floor
        } else if loss_rate_permille <= 5 {
            fec_floor.max(0.08)
        } else if loss_rate_permille <= 50 {
            (loss_ratio * 1.85 + 0.08).clamp(fec_floor.max(0.10), 0.20)
        } else if loss_rate_permille <= 150 {
            ((loss_ratio / (1.0 - loss_ratio)) * 1.45 + 0.08).clamp(0.18, 0.38)
        } else {
            let eff_p = loss_ratio.min(0.45);
            ((eff_p / (1.0 - eff_p)) * 1.55 + 0.12).clamp(0.38, 0.95)
        };
        // Desktop idle-freeze guard: freeze upward probing above the 40 Mbps optimal baseline when
        // the screen is static, while allowing active 2K/4K VBR motion to climb to 80-100 Mbps on LAN/P2P.
        let recovery_floor = if is_fast_udp_tier {
            40_000u32.min(effective_max_bitrate)
        } else {
            15_000u32.min(effective_max_bitrate)
        };
        let idle_frozen = self.current_bitrate_kbps >= recovery_floor
            && self.fresh_sent_kbps(now).is_some_and(|sent| {
                let active_thresh = if is_fast_udp_tier { 3_500 } else { 2_500 };
                sent < active_thresh && sent.saturating_mul(4) < self.current_bitrate_kbps
            });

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

        // Soft 30 Mbps LAN floor protects against single-frame transient jitter, but releases
        // automatically on real bandwidth bottlenecks (sustained queue delay >=25ms, RTT inflation
        // >=20ms, loss >=2%, or >=6 consecutive congestion samples) so constrained Wi-Fi/LAN links
        // smoothly lower bitrate to prioritize fluid 60 FPS over lag/drops.
        let lan_floor_applies = is_low_rtt_direct
            && loss_rate_permille < 20
            && eff_qdelay_us < 25_000
            && rtt_inflation_us < 20_000
            && self.congested_streak < 6;
        let lan_floor_kbps = if lan_floor_applies {
            effective_max_bitrate
                .min(30_000)
                .max(self.min_bitrate_kbps)
        } else {
            self.min_bitrate_kbps
        };

        // Measured link capacity (acknowledged video per second) with headroom. When present, a
        // back-off jumps toward it instead of stepping down 10-20% every 350 ms, and may go below
        // the normal floor: a blocky picture at low latency beats a sharp one that is seconds old.
        // Only trust `measured_cap` when the sender was genuinely saturating the link (>=65% of
        // target bitrate), never during an app-limited idle desktop period (e.g. 250 kbps while
        // reading text) where a sudden scroll burst would otherwise slash 4K bitrate in half.
        let link_was_saturated = match self.fresh_sent_kbps(now) {
            Some(sent) => sent.saturating_mul(100) >= self.current_bitrate_kbps.saturating_mul(65),
            None => true,
        };
        let measured_cap = if link_was_saturated {
            self.fresh_delivery_kbps(now)
                .map(|r| (r as f32 * DELIVERY_HEADROOM) as u32)
        } else {
            None
        };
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
        if is_fast_udp_tier
            && clean_link
            && self.auto_bitrate
            && self.last_backoff_at.is_none()
            && self.current_bitrate_kbps < effective_max_bitrate.min(40_000)
        {
            // Fast-start clean LAN / P2P / XDP sessions at 40 Mbps optimal bitrate across all
            // resolution presets; only confirmed network congestion lowers bitrate.
            self.current_bitrate_kbps = effective_max_bitrate.min(40_000);
            self.last_ramp_at = Some(now);
        } else if severe_congestion {
            if can_backoff && backoff_confirmed {
                let factor = if backlog { 0.70 } else { 0.80 };
                self.current_bitrate_kbps = backed_off(self.current_bitrate_kbps, factor);
                self.last_backoff_at = Some(now);
                // Release QP cap promptly on confirmed severe congestion (`backlog` or 2+ severe
                // samples) or low bitrate so 2K/4K drag/scroll bursts drain cleanly at 60 FPS
                // instead of locking into <10 FPS queue starvation; static pause snaps back to QP 20/21.
                if backlog
                    || self.current_bitrate_kbps <= 10_000
                    || self.congested_streak >= 2
                {
                    self.congested_qp_released = true;
                }
            }
        } else if moderate_congestion {
            if can_backoff && backoff_confirmed {
                self.current_bitrate_kbps = backed_off(self.current_bitrate_kbps, 0.88);
                self.last_backoff_at = Some(now);
                if self.fluid_motion && self.current_bitrate_kbps <= 8_000 {
                    self.congested_qp_released = true;
                }
            }
        } else if random_link_loss && self.auto_bitrate {
            // Non-congestive cross-ISP random loss (e.g. 20-30% drop with <10ms queuing delay):
            // reserve wire headroom for heavy RS-FEC (`video * (1 + fec) <= wire_cap`) while
            // preserving crisp 8-13 Mbps video and allowing smooth recovery after brief dips.
            let wire_cap = effective_max_bitrate.min(if is_direct { 24_000 } else { 20_000 });
            let fec_budget_kbps = ((wire_cap as f32) / (1.0 + fec_redundancy_ratio)) as u32;
            let loss_target_cap = fec_budget_kbps.clamp(self.min_bitrate_kbps, effective_max_bitrate);
            if self.current_bitrate_kbps > loss_target_cap && can_backoff {
                self.current_bitrate_kbps =
                    ((self.current_bitrate_kbps as f32 * 0.85) as u32).max(loss_target_cap);
                self.last_backoff_at = Some(now);
            } else if clean_queue_lossy_link
                && can_ramp
                && !idle_frozen
                && self.current_bitrate_kbps < loss_target_cap
            {
                self.current_bitrate_kbps =
                    ((self.current_bitrate_kbps as f32 * 1.15) as u32 + 300).min(loss_target_cap);
                self.last_ramp_at = Some(now);
            }
        } else if clean_link && can_ramp && !idle_frozen {
            // Ramp faster while far below the path ceiling so a fresh session reaches full quality
            // in ~3-4s instead of ~15s, then slow down near the ceiling (and above 15 Mbps on
            // relay links) to avoid overshooting cloud/ISP token-bucket policers.
            let factor = if !is_direct && self.current_bitrate_kbps >= RELAY_START_KBPS {
                1.12
            } else if self.current_bitrate_kbps.saturating_mul(2) < effective_max_bitrate {
                1.30
            } else {
                1.10
            };
            self.current_bitrate_kbps =
                ((self.current_bitrate_kbps as f32 * factor) as u32 + 400).min(effective_max_bitrate);
            self.last_ramp_at = Some(now);
        }

        // Relock the tight MaxQP sharpness cap promptly as soon as congestion clears and bitrate is
        // above the recovery threshold.
        if !severe_congestion && !moderate_congestion && !backlog {
            let qp_relock_thresh = if self.fluid_motion { 10_000 } else { 6_000 };
            if self.current_bitrate_kbps >= qp_relock_thresh {
                self.congested_qp_released = false;
            }
        }

        if lan_floor_applies && self.current_bitrate_kbps < lan_floor_kbps {
            self.current_bitrate_kbps = lan_floor_kbps;
        }
        if self.current_bitrate_kbps > effective_max_bitrate {
            self.current_bitrate_kbps = effective_max_bitrate;
        }

        // 3. Auto or manual frame rate control (Auto always caps at 60 FPS across all tiers)
        let max_fps = if self.auto_fps {
            // Treat `baseline_rtt_us == 0` (initial feedback before first Pong completes) as 60 FPS
            // capable so startup never slams `current_fps` down to 30 FPS on packet #1!
            let mut path_fps_cap = if is_low_rtt_direct || baseline_rtt_us == 0 || baseline_rtt_us < 100_000 {
                self.max_fps.min(60)
            } else {
                self.max_fps.min(30)
            };
            if self.fluid_motion {
                // `FluidMotion` (`极致跟手流畅`): keep full path FPS without stepping down FPS or
                // resolution on weak networks — adapt strictly by lowering bitrate.
                self.current_fps = path_fps_cap.max(self.min_fps);
                return AbrDecision {
                    target_bitrate_kbps: self.current_bitrate_kbps,
                    max_fps: self.current_fps,
                    fec_redundancy_ratio,
                    release_qp_cap: self.congested_qp_released,
                };
            }
            // `OfficeSharp` (`文字办公优先`): bitrate-tiered FPS ceilings prioritize sharp text
            // over high frame rate on weak links (stepping down toward 15 FPS under <1.8 Mbps).
            if self.current_bitrate_kbps < 1_800 {
                path_fps_cap = path_fps_cap.min(15);
            } else if self.current_bitrate_kbps < 2_600 {
                path_fps_cap = path_fps_cap.min(24);
            } else if self.current_bitrate_kbps < 5_000 {
                path_fps_cap = path_fps_cap.min(30);
            } else if self.current_bitrate_kbps < 25_000 {
                path_fps_cap = path_fps_cap.min(60);
            }
            let path_fps_cap = path_fps_cap.max(self.min_fps);

            // RustDesk #16082 multi-confirmation QoS rule: never drop FPS on a single 4K IDR or OS
            // scheduling spike (`congested_streak == 1`) or on non-congestive cross-ISP random loss
            // with low queuing delay; require confirmed multi-sample queue/RTT congestion.
            let fps_congested = (backlog || self.congested_streak >= 3)
                && (rtt_inflation_us > 25_000 || eff_qdelay_us > 25_000);
            if fps_congested {
                let can_down = self
                    .last_fps_down_at
                    .map_or(true, |t| since(t) >= FPS_BACKOFF_COOLDOWN);
                if can_down {
                    self.current_fps = prev_fps_tier(self.current_fps, self.min_fps);
                    self.last_fps_down_at = Some(now);
                }
            } else if (clean_link || clean_queue_lossy_link) && self.current_fps < path_fps_cap {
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
        } else {
            // Strict manual FPS passthrough (`auto_fps == false`): never override user's manual selection.
            self.configured_max_fps
        };

        AbrDecision {
            target_bitrate_kbps: self.current_bitrate_kbps,
            max_fps,
            fec_redundancy_ratio,
            release_qp_cap: self.congested_qp_released,
        }
    }
}

/// Bitrate-driven Dynamic Resolution Scaling (DRS) with hysteresis.
/// Clamps only the encoder output ceiling (`d3d11_csc` -> `max_output`) without touching the
/// host Virtual Display Driver (VDD), preventing desktop icon reshuffling while eliminating
/// macroblock artifacts on 1.5-5 Mbps links.
#[derive(Debug, Clone, Copy)]
pub struct DynamicResolutionScaler {
    /// 0 = 4K (3840x2160), 1 = 2K (2560x1440), 2 = 1080p (1920x1080), 3 = 720p (1280x720).
    tier: u8,
    last_change: Option<Instant>,
}

impl Default for DynamicResolutionScaler {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicResolutionScaler {
    const STEP_DOWN_HOLD: Duration = Duration::from_millis(1_000);
    const STEP_UP_HOLD: Duration = Duration::from_millis(3_000);

    pub fn new() -> Self {
        Self {
            tier: 0,
            last_change: None,
        }
    }

    /// Resets DRS back to Tier 0 (4K/native ceiling) when `OfficeSharp` or manual bitrate is active.
    pub fn reset(&mut self) {
        self.tier = 0;
        self.last_change = None;
    }

    pub fn max_dims_for_tier(tier: u8) -> (u32, u32) {
        match tier {
            0 => (3840, 2160),
            1 => (2560, 1440),
            2 => (1920, 1080),
            _ => (1280, 720),
        }
    }

    /// Updates the active DRS tier from the current ABR target bitrate and returns the
    /// recommended `(max_width, max_height)` encoder cap.
    pub fn update(&mut self, target_bitrate_kbps: u32, now: Instant) -> (u32, u32) {
        // Asymmetric thresholds (step down at 12M / 5M / 2M, step up with hysteresis at 13.5M / 6M / 2.5M).
        let desired_down: u8 = if target_bitrate_kbps < 2_000 {
            3
        } else if target_bitrate_kbps < 5_000 {
            2
        } else if target_bitrate_kbps < 12_000 {
            1
        } else {
            0
        };
        let desired_up: u8 = if target_bitrate_kbps >= 13_500 {
            0
        } else if target_bitrate_kbps >= 6_000 {
            1
        } else if target_bitrate_kbps >= 2_500 {
            2
        } else {
            3
        };

        let elapsed = self
            .last_change
            .map(|t| now.saturating_duration_since(t));
        if desired_down > self.tier {
            if elapsed.map_or(true, |d| d >= Self::STEP_DOWN_HOLD) {
                self.tier = desired_down;
                self.last_change = Some(now);
            }
        } else if desired_up < self.tier {
            if elapsed.map_or(true, |d| d >= Self::STEP_UP_HOLD) {
                self.tier = desired_up;
                self.last_change = Some(now);
            }
        }
        Self::max_dims_for_tier(self.tier)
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
    fn carrier_switch_resets_a_much_higher_new_baseline() {
        let mut abr = AbrController::new(20_000, 60);
        // Establish an 8ms floor on the old carrier.
        abr.on_network_sample(0, 1_000, 8_000);
        assert_eq!(abr.rtt_floor_us_for_test(), Some(8_000));
        // The new carrier's own baseline reads 20ms higher -- e.g. the arbiter handing the same
        // link from a fast-path probe-ACK RTT measurement to QUIC's own `srtt`. Without a reset,
        // this stale 8ms floor would make every future sample at ~28ms read as ~20ms of RTT
        // inflation (well past the 10ms moderate-congestion threshold) for up to 30s.
        abr.on_carrier_switch(28_000);
        assert_eq!(
            abr.rtt_floor_us_for_test(),
            None,
            "a >5ms higher new baseline must clear the stale floor"
        );
    }

    #[test]
    fn carrier_switch_is_a_no_op_for_a_small_delta() {
        let mut abr = AbrController::new(20_000, 60);
        abr.on_network_sample(0, 1_000, 8_000);
        // 3ms higher is within the 5ms threshold: the floor must survive untouched, so a later
        // sample back at the original 8ms still reads against the same history instead of
        // restarting from a freshly-cleared floor for no reason.
        abr.on_carrier_switch(11_000);
        assert_eq!(
            abr.rtt_floor_us_for_test(),
            Some(8_000),
            "a <=5ms higher new baseline must not clear the floor"
        );
    }

    #[test]
    fn carrier_switch_with_no_rtt_hint_is_a_no_op() {
        let mut abr = AbrController::new(20_000, 60);
        abr.on_network_sample(0, 1_000, 8_000);
        abr.on_carrier_switch(0);
        assert_eq!(
            abr.rtt_floor_us_for_test(),
            Some(8_000),
            "a hint of 0 (no RTT known yet) must never clear the floor"
        );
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
        // Relay sessions start at 15 Mbps and ramp from there.
        assert!(
            clean.target_bitrate_kbps >= RELAY_START_KBPS && clean.target_bitrate_kbps <= 20_000,
            "expected Relay auto bitrate ramp in [15000..=20000], got {}",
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
        assert_eq!(d.max_fps, 60);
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
        assert_eq!(
            initial.max_fps, 60,
            "Auto mode on clean LAN must stabilize at 60 FPS ({} fps)",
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
            after_backlog.target_bitrate_kbps >= 30_000,
            "clean-loss LAN must hold >=30 Mbps floor ({} kbps)",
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
        // x1.30 + 400 from 15 Mbps (19.9 Mbps), so 20 Mbps catches a regression to the cap.
        let d = abr.on_path_sample_at(t0, 0, 1_000, 40_000, false);
        assert!(
            d.target_bitrate_kbps >= RELAY_START_KBPS && d.target_bitrate_kbps <= 20_000,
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

    #[test]
    fn test_relay_ceiling_follows_the_advertised_session_cap() {
        let ramped = |rate: Option<u32>| {
            let mut abr = AbrController::new(15_000, 60);
            abr.set_auto_negotiation(true, true, 15, 60, 2_000, 1_000_000);
            abr.set_network_tier(NetworkTier::Tier4XdpRelay);
            abr.set_relay_rate_mbps(rate);
            let mut t = Instant::now();
            let mut kbps = 0;
            for _ in 0..40 {
                t += Duration::from_secs(1);
                abr.note_sent_rate_at(t, kbps);
                kbps = abr.on_path_sample_at(t, 0, 1_000, 30_000, false).target_bitrate_kbps;
            }
            kbps
        };
        assert_eq!(ramped(None), 80_000);
        assert_eq!(ramped(Some(60)), 51_000);
        assert_eq!(ramped(Some(200)), 100_000);
        assert_eq!(ramped(Some(30)), 25_500);
    }

    #[test]
    fn test_five_tier_classification_and_ceilings() {
        assert_eq!(NetworkTier::classify(true, "LAN", false), NetworkTier::Tier1Lan);
        assert_eq!(NetworkTier::classify(true, "VPN-Direct", false), NetworkTier::Tier1Lan);
        assert_eq!(
            NetworkTier::classify_with_rtt(true, "VPN-Direct", false, 8_000),
            NetworkTier::Tier1Lan
        );
        assert_eq!(
            NetworkTier::classify_with_rtt(true, "VPN-Direct", false, 45_000),
            NetworkTier::Tier3Ipv4P2p
        );
        assert_eq!(
            NetworkTier::classify_with_rtt(true, "LAN", false, 60_000),
            NetworkTier::Tier3Ipv4P2p
        );
        assert_eq!(NetworkTier::classify(true, "P2P-v6", false), NetworkTier::Tier2Ipv6Direct);
        assert_eq!(NetworkTier::classify(true, "P2P", false), NetworkTier::Tier3Ipv4P2p);
        assert_eq!(NetworkTier::classify(false, "Relay", true), NetworkTier::Tier4XdpRelay);
        assert_eq!(NetworkTier::classify(false, "Relay", false), NetworkTier::Tier5PublicRelay);

        assert_eq!(NetworkTier::Tier1Lan.ceiling_kbps(), 100_000);
        assert_eq!(NetworkTier::Tier2Ipv6Direct.ceiling_kbps(), 100_000);
        assert_eq!(NetworkTier::Tier3Ipv4P2p.ceiling_kbps(), 80_000);
        assert_eq!(NetworkTier::Tier4XdpRelay.ceiling_kbps(), 80_000);
        assert_eq!(NetworkTier::Tier5PublicRelay.ceiling_kbps(), 15_000);

        // Tier 5 public relay must clamp auto bitrate to 15 Mbps even on clean links
        let mut abr = AbrController::new(8_000, 60);
        abr.set_auto_negotiation(true, true, 24, 60, 1_500, 1_000_000);
        abr.set_network_tier(NetworkTier::Tier5PublicRelay);
        let mut t = Instant::now();
        let mut d = abr.on_path_sample_at(t, 0, 1_000, 35_000, false);
        for _ in 0..14 {
            t += Duration::from_secs(2);
            d = abr.on_path_sample_at(t, 0, 1_000, 35_000, false);
        }
        assert!(d.target_bitrate_kbps <= 15_000, "Tier 5 exceeded 15 Mbps: {}", d.target_bitrate_kbps);
        assert_eq!(
            NetworkTier::Tier4XdpRelay.max_inflight_frames(),
            5,
            "XDP relay in-flight cap balances 60 FPS fluidity and bounded standing queue"
        );
        assert_eq!(
            NetworkTier::Tier5PublicRelay.max_inflight_frames(),
            5,
            "Public relay in-flight cap avoids multi-frame TCP bufferbloat"
        );
    }

    #[test]
    fn test_idle_freeze_prevents_blind_ramp() {
        let mut abr = AbrController::new(15_000, 60);
        abr.set_auto_negotiation(false, true, 24, 60, 12_000, 80_000);
        abr.set_network_tier(NetworkTier::Tier3Ipv4P2p);
        let t0 = Instant::now();
        let d0 = abr.on_path_sample_at(t0, 0, 1_000, 20_000, true);
        let start_kbps = d0.target_bitrate_kbps;

        // Static desktop sending only 150 kbps (<25% of target): bitrate must stay frozen
        let mut t = t0;
        let mut d = d0;
        for _ in 0..6 {
            t += Duration::from_secs(2);
            abr.note_sent_rate_at(t, 150);
            d = abr.on_path_sample_at(t, 0, 1_000, 20_000, true);
        }
        assert_eq!(d.target_bitrate_kbps, start_kbps);
    }

    #[test]
    fn test_severe_congestion_releases_qp_cap_and_recovers() {
        let mut abr = AbrController::new(4_000, 60);
        abr.set_auto_negotiation(true, true, 24, 60, 1_500, 35_000);
        abr.set_network_tier(NetworkTier::Tier3Ipv4P2p);
        let mut t = Instant::now();
        let mut d = abr.on_path_sample_at(t, 0, 1_000, 20_000, true);
        assert!(!d.release_qp_cap);

        // Sustained severe congestion drives bitrate below 4 Mbps and releases QP cap
        for _ in 0..8 {
            t += Duration::from_millis(450);
            abr.note_sender_backlog();
            d = abr.on_path_sample_at(t, 30, 50_000, 80_000, true);
        }
        assert!(d.release_qp_cap, "expected QP cap release at {} kbps", d.target_bitrate_kbps);
        assert!(d.fec_redundancy_ratio >= 0.15);

        // Clean active link recovers above 6 Mbps and restores tight QP cap
        for _ in 0..14 {
            t += Duration::from_secs(2);
            abr.note_sent_rate_at(t, d.target_bitrate_kbps);
            d = abr.on_path_sample_at(t, 0, 1_000, 20_000, true);
        }
        assert!(!d.release_qp_cap, "expected QP cap restored at {} kbps", d.target_bitrate_kbps);
    }

    #[test]
    fn test_idle_delivery_rate_never_slashes_bitrate() {
        let mut abr = AbrController::new(20_000, 60);
        abr.set_auto_negotiation(false, true, 24, 60, 1_500, 100_000);
        abr.set_network_tier(NetworkTier::Tier4XdpRelay);
        let mut t = Instant::now();
        let d0 = abr.on_path_sample_at(t, 0, 1_000, 25_000, false);
        let start = d0.target_bitrate_kbps;

        // Desktop is idle (250 kbps << 65% of target), then a scroll burst triggers backlog.
        // measured_cap (250 kbps) must NOT slash the bitrate by 50% down to the floor!
        t += Duration::from_millis(500);
        abr.note_sent_rate_at(t, 250);
        abr.note_delivery_rate_at(t, 250);
        abr.note_sender_backlog();
        let d1 = abr.on_path_sample_at(t, 0, 26_000, 35_000, false);
        assert_eq!(
            d1.target_bitrate_kbps,
            (start as f32 * 0.70) as u32,
            "idle delivery rate must not override gradual 0.70 backoff"
        );
    }

    #[test]
    fn test_tier_upgrade_recovers_startup_tcp_scar() {
        let mut abr = AbrController::new(8_000, 60);
        abr.set_auto_negotiation(true, true, 24, 60, 1_500, 100_000);
        abr.set_network_tier(NetworkTier::Tier5PublicRelay);
        let mut t = Instant::now();
        // Simulate severe startup TCP congestion crushing bitrate & FPS
        for _ in 0..8 {
            t += Duration::from_millis(500);
            abr.note_sender_backlog();
            let _ = abr.on_path_sample_at(t, 40, 80_000, 120_000, false);
        }
        // Upgrade to Tier 4 XDP fast path -> must immediately wash away TCP scar
        abr.on_tier_upgrade(NetworkTier::Tier4XdpRelay);
        t += Duration::from_millis(200);
        let d = abr.on_path_sample_at(t, 0, 2_000, 25_000, false);
        assert!(d.target_bitrate_kbps >= 15_000, "got {}", d.target_bitrate_kbps);
        assert_eq!(d.max_fps, 60);
        assert!(!d.release_qp_cap);
    }

    #[test]
    fn test_low_bitrate_recovers_even_when_idle() {
        let mut abr = AbrController::new(2_000, 60);
        abr.set_auto_negotiation(false, true, 24, 60, 1_500, 45_000);
        abr.set_network_tier(NetworkTier::Tier4XdpRelay);
        // Simulate being stuck at 2 Mbps after startup congestion
        let mut t = Instant::now();
        for _ in 0..8 {
            t += Duration::from_millis(450);
            abr.note_sender_backlog();
            let _ = abr.on_path_sample_at(t, 30, 50_000, 80_000, false);
        }
        // Static desktop (600 kbps) on a now-clean link must still climb out of 2 Mbps back to >=15 Mbps
        let mut d = abr.on_path_sample_at(t, 0, 1_000, 25_000, false);
        for _ in 0..14 {
            t += Duration::from_secs(2);
            abr.note_sent_rate_at(t, 600);
            d = abr.on_path_sample_at(t, 0, 1_000, 25_000, false);
        }
        assert!(
            d.target_bitrate_kbps >= 15_000,
            "expected recovery out of 2 Mbps floor, got {}",
            d.target_bitrate_kbps
        );
    }

    #[test]
    fn test_office_sharp_steps_down_to_15fps_and_manual_fps_never_overrides() {
        // 1. OfficeSharp (`min_fps = 15`) steps FPS down to 15 FPS at <1.8 Mbps so native text stays sharp.
        let mut abr = AbrController::new(2_000, 60);
        abr.set_auto_negotiation(true, true, 15, 60, 1_500, 15_000);
        abr.set_network_tier(NetworkTier::Tier5PublicRelay);
        let mut t = Instant::now();
        let mut d = abr.on_path_sample_at(t, 0, 1_000, 40_000, false);
        for _ in 0..8 {
            t += Duration::from_millis(1_300);
            abr.note_delivery_rate_at(t, 1_600);
            abr.note_sender_backlog();
            d = abr.on_path_sample_at(t, 45, 50_000, 110_000, false);
        }
        assert_eq!(d.max_fps, 15, "OfficeSharp sub-1.8M should step down to 15 FPS, got {}", d.max_fps);

        // 2. FluidMotion (`fluid_motion = true`) on weak network lowers ONLY bitrate while keeping full FPS.
        let mut fluid = AbrController::new(15_000, 60);
        fluid.set_auto_negotiation(true, true, 30, 60, 2_000, 45_000);
        fluid.set_fluid_motion(true);
        fluid.set_network_tier(NetworkTier::Tier4XdpRelay);
        let mut tf = Instant::now();
        let mut df = fluid.on_path_sample_at(tf, 0, 1_000, 35_000, false);
        for _ in 0..6 {
            tf += Duration::from_millis(500);
            fluid.note_delivery_rate_at(tf, 3_200);
            fluid.note_sender_backlog();
            df = fluid.on_path_sample_at(tf, 35, 45_000, 85_000, false);
        }
        assert!(df.target_bitrate_kbps <= 4_000, "FluidMotion should lower bitrate on weak net, got {}", df.target_bitrate_kbps);
        assert_eq!(df.max_fps, 60, "FluidMotion must preserve 60 FPS while lowering bitrate");
        assert!(df.release_qp_cap, "FluidMotion should release QP cap at low bitrate to preserve native res");

        // 3. Manual 90/120 FPS (`auto_fps = false`) must never be overridden by ABR even under heavy loss.
        let mut manual = AbrController::new(50_000, 120);
        manual.set_auto_negotiation(false, false, 120, 120, 50_000, 50_000);
        let dm = manual.on_path_sample_at(t, 200, 90_000, 250_000, true);
        assert_eq!(dm.max_fps, 120);
        assert_eq!(dm.target_bitrate_kbps, 50_000);
    }

    #[test]
    fn test_dynamic_resolution_scaler_tiers_and_hysteresis() {
        let mut drs = DynamicResolutionScaler::new();
        let t0 = Instant::now();
        assert_eq!(drs.update(15_000, t0), (3840, 2160));
        // Drops to 2K below 12 Mbps
        assert_eq!(drs.update(8_000, t0 + ms(100)), (2560, 1440));
        // Drops to 1080p below 5 Mbps after step-down hold
        assert_eq!(drs.update(3_000, t0 + ms(1_200)), (1920, 1080));
        // Drops to 720p below 2 Mbps
        assert_eq!(drs.update(1_600, t0 + ms(2_500)), (1280, 720));
        // Hysteresis prevents immediate oscillation at 2.1 Mbps
        assert_eq!(drs.update(2_100, t0 + ms(6_000)), (1280, 720));
        // Recovers cleanly to 4K once bitrate exceeds 13.5 Mbps and hold elapses
        assert_eq!(drs.update(15_000, t0 + ms(6_000)), (3840, 2160));
    }

    #[test]
    fn test_zero_sent_rate_freezes_lan_above_15m_but_still_recovers_below_15m() {
        let mut abr = AbrController::new(15_000, 60);
        abr.set_auto_negotiation(false, true, 24, 60, 1_500, 1_000_000);
        abr.set_network_tier(NetworkTier::Tier1Lan);
        let mut t = Instant::now();
        let d0 = abr.on_path_sample_at(t, 0, 1_000, 4_000, true);
        // Clean LAN fast-starts at 40 Mbps, then idle 0 kbps must freeze at 40 Mbps (never 100M/1000M).
        assert_eq!(d0.target_bitrate_kbps, 40_000);
        let mut d = d0;
        for _ in 0..20 {
            t += Duration::from_secs(2);
            abr.note_sent_rate_at(t, 0);
            d = abr.on_path_sample_at(t, 0, 1_000, 4_000, true);
        }
        assert_eq!(d.target_bitrate_kbps, 40_000, "idle LAN ramped blindly to {}", d.target_bitrate_kbps);

        // Meanwhile, if a relay session drops to ~2 Mbps and goes idle (0 kbps), it MUST still recover to >=15 Mbps.
        let mut relay_abr = AbrController::new(2_000, 60);
        relay_abr.set_auto_negotiation(false, true, 24, 60, 1_500, 45_000);
        relay_abr.set_network_tier(NetworkTier::Tier4XdpRelay);
        let mut rt = Instant::now();
        for _ in 0..8 {
            rt += Duration::from_millis(450);
            relay_abr.note_sender_backlog();
            let _ = relay_abr.on_path_sample_at(rt, 30, 50_000, 80_000, false);
        }
        let mut rd = relay_abr.on_path_sample_at(rt, 0, 1_000, 25_000, false);
        for _ in 0..14 {
            rt += Duration::from_secs(2);
            relay_abr.note_sent_rate_at(rt, 0);
            rd = relay_abr.on_path_sample_at(rt, 0, 1_000, 25_000, false);
        }
        assert!(rd.target_bitrate_kbps >= 15_000, "idle 0 kbps locked cap at {}", rd.target_bitrate_kbps);
    }

    #[test]
    fn test_auto_4k_lan_ramps_to_100m_on_motion_and_drops_below_30m_on_bottleneck() {
        let mut abr = AbrController::new(15_000, 30);
        abr.set_auto_negotiation(true, true, 30, 120, 2_000, 1_000_000);
        abr.set_network_tier(NetworkTier::Tier1Lan);
        let mut t = Instant::now();

        // 1. Clean LAN fast-starts to 40M @ 60 FPS (never 120 FPS in Auto).
        let d0 = abr.on_path_sample_at(t, 0, 500, 2_000, true);
        assert_eq!(d0.target_bitrate_kbps, 40_000);
        assert_eq!(d0.max_fps, 60);

        // 2. Active 4K window motion (spending 6-25 Mbps VBR) must smoothly ramp past 80M to 100M.
        let mut d = d0;
        for step in 0..8 {
            t += Duration::from_millis(950);
            abr.note_sent_rate_at(t, 6_000 + step * 3_000);
            d = abr.on_path_sample_at(t, 0, 600, 2_200, true);
        }
        assert!(
            d.target_bitrate_kbps >= 80_000,
            "4K LAN motion stayed stuck at {} kbps instead of ramping to 80-100M",
            d.target_bitrate_kbps
        );
        assert_eq!(d.max_fps, 60);

        // 3. Real bandwidth bottleneck (12 Mbps constrained Wi-Fi with 35ms queue delay) must
        //    release the 30M soft LAN floor and drop below 15M to keep playback smooth.
        for _ in 0..10 {
            t += Duration::from_millis(400);
            abr.note_sent_rate_at(t, 12_000);
            abr.note_delivery_rate_at(t, 12_000);
            d = abr.on_path_sample_at(t, 25, 35_000, 40_000, true);
        }
        assert!(
            d.target_bitrate_kbps < 15_000,
            "constrained LAN stayed locked at {} kbps instead of prioritizing smoothness",
            d.target_bitrate_kbps
        );
    }

    #[test]
    fn test_startup_zero_baseline_rtt_and_single_4k_idr_spike_preserve_60fps() {
        let mut abr = AbrController::new(15_000, 60);
        abr.set_auto_negotiation(true, true, 15, 60, 2_000, 45_000);
        abr.set_network_tier(NetworkTier::Tier4XdpRelay);
        let mut t = Instant::now();

        // 1. Packet #1 arrives before first Pong (`baseline_rtt_us == 0` inside AbrController):
        //    must keep 60 FPS instead of slamming down to 30 FPS!
        let d0 = abr.on_path_sample_at(t, 0, 1_500, 0, false);
        assert_eq!(d0.max_fps, 60, "baseline_rtt_us == 0 falsely clamped startup to {} FPS", d0.max_fps);

        // 2. Establish 23ms RTT (matching user's 47.107.85.52:3340 Tier-4 XDP relay), then fire a
        //    SINGLE 4K IDR burst queue-delay spike (`32ms` qdelay, `congested_streak == 1`):
        //    RustDesk #16082 multi-confirmation rule must keep 60 FPS steady!
        t += Duration::from_millis(500);
        let d1 = abr.on_path_sample_at(t, 0, 1_500, 23_000, false);
        assert_eq!(d1.max_fps, 60);

        t += Duration::from_millis(500);
        let d_spike = abr.on_path_sample_at(t, 0, 32_000, 38_000, false);
        assert_eq!(
            d_spike.max_fps, 60,
            "single 4K IDR transient spike collapsed FPS to {}",
            d_spike.max_fps
        );

        // 3. Sustained confirmed congestion (>= 3 consecutive congested samples) DOES step down FPS,
        //    and clean link recovery steps back up to 60 FPS after the 1500ms ramp cooldown.
        let mut d_sustained = d_spike;
        for _ in 0..4 {
            t += Duration::from_millis(450);
            d_sustained = abr.on_path_sample_at(t, 35, 42_000, 68_000, false);
        }
        assert!(d_sustained.max_fps <= 30, "sustained congestion should step down FPS, got {}", d_sustained.max_fps);

        for _ in 0..12 {
            t += Duration::from_millis(300);
            d_sustained = abr.on_path_sample_at(t, 0, 1_200, 23_000, false);
        }
        assert_eq!(d_sustained.max_fps, 60, "clean XDP path must recover back to 60 FPS");
    }

    #[test]
    fn tier_downgrade_and_relay_idle_resume_clamp_post_idle_burst() {
        let mut abr = AbrController::new(15_000, 60);
        abr.set_auto_negotiation(true, true, 15, 60, 2_000, 100_000);
        abr.on_tier_upgrade(NetworkTier::Tier4XdpRelay);
        let t0 = Instant::now();
        for i in 1..=6u64 {
            let now = t0 + Duration::from_secs(i);
            abr.note_sent_rate_at(now, 30_000);
            let d = abr.on_path_sample_at(now, 0, 2_000, 45_000, false);
            assert!(d.target_bitrate_kbps >= 15_000);
        }
        // Fallback L4-XDP -> L5-Relay immediately clamps bitrate to <= 10 Mbps across the first RTT window
        let t_down = t0 + Duration::from_secs(8);
        abr.on_tier_downgrade_at(t_down, NetworkTier::Tier5PublicRelay);
        let d_down = abr.on_path_sample_at(t_down + Duration::from_millis(200), 0, 2_000, 48_000, false);
        assert!(d_down.target_bitrate_kbps <= 10_000);

        // Resuming after >= 12 s of 0-FPS idle on L5 TCP relay soft-starts at <= 10 Mbps, then ramps smoothly
        let t_idle = t0 + Duration::from_secs(20);
        abr.on_relay_idle_resume_at(t_idle);
        let d_idle = abr.on_path_sample_at(t_idle + Duration::from_millis(200), 0, 2_000, 48_000, false);
        assert!(d_idle.target_bitrate_kbps <= 10_000);
        abr.note_sent_rate_at(t_idle + Duration::from_secs(2), 10_000);
        let d_recovered = abr.on_path_sample_at(t_idle + Duration::from_secs(2), 0, 2_000, 48_000, false);
        assert!(d_recovered.target_bitrate_kbps > 10_000);
    }

    #[test]
    fn test_high_bitrate_queue_spike_releases_qp_cap_and_wan_idle_clamps_burst() {
        let mut abr = AbrController::new(15_000, 60);
        abr.set_auto_negotiation(true, true, 15, 60, 2_000, 45_000);
        abr.on_tier_upgrade(NetworkTier::Tier4XdpRelay);
        let mut t = Instant::now();
        let mut d = abr.on_path_sample_at(t, 0, 1_500, 25_000, false);
        for _ in 0..8 {
            t += Duration::from_secs(1);
            abr.note_sent_rate_at(t, d.target_bitrate_kbps);
            d = abr.on_path_sample_at(t, 0, 1_500, 25_000, false);
        }
        assert!(d.target_bitrate_kbps >= 30_000, "ramped to {}", d.target_bitrate_kbps);
        assert!(!d.release_qp_cap);

        // A single transient queue spike at >30 Mbps must NOT collapse text to QP 38/40.
        t += Duration::from_millis(400);
        let d_brief = abr.on_path_sample_at(t, 0, 40_000, 65_000, false);
        assert!(
            !d_brief.release_qp_cap,
            "single transient spike at {} kbps must preserve tight text QP cap",
            d_brief.target_bitrate_kbps
        );

        // Confirmed severe congestion (congested_streak >= 2) releases QP/VBV cap immediately to drain queue.
        t += Duration::from_millis(120);
        let d_cong = abr.on_path_sample_at(t, 0, 45_000, 70_000, false);
        assert!(
            d_cong.release_qp_cap,
            "confirmed severe queue congestion must release QP/VBV cap at {} kbps",
            d_cong.target_bitrate_kbps
        );

        // Once queue drains across clean samples, QP cap relocks cleanly.
        let mut d_clean = d_cong;
        for _ in 0..8 {
            t += Duration::from_millis(120);
            d_clean = abr.on_path_sample_at(t, 0, 1_000, 25_000, false);
        }
        assert!(!d_clean.release_qp_cap, "drained clean link must relock tight QP cap");

        // Resuming from >=20s static desktop idle on a clean XDP/WAN path preserves full optimal bitrate.
        t += Duration::from_secs(25);
        abr.on_wan_idle_resume_at(t);
        let d_resume = abr.on_path_sample_at(t + Duration::from_millis(100), 0, 1_500, 25_000, false);
        assert!(
            d_resume.target_bitrate_kbps >= 30_000,
            "WAN idle resume on clean link must preserve optimal bitrate, got {}",
            d_resume.target_bitrate_kbps
        );
    }

    #[test]
    fn test_mid_session_renegotiation_preserves_bitrate_and_low_res_motion_ramps() {
        // 1. Clean LAN session ramped to >= 40 Mbps must NOT reset back to 15 Mbps when a
        //    mid-session ConfigureStream + NegotiateStream pair arrives (e.g. FPS/policy change).
        let mut lan = AbrController::new(15_000, 60);
        lan.set_auto_negotiation(true, true, 15, 60, 2_000, 1_000_000);
        lan.set_network_tier(NetworkTier::Tier1Lan);
        let t0 = Instant::now();
        let d0 = lan.on_path_sample_at(t0, 0, 1_000, 3_000, true);
        assert_eq!(d0.target_bitrate_kbps, 40_000);

        lan.set_user_limits(40_000, 30);
        lan.set_auto_negotiation(false, true, 30, 30, 2_000, 1_000_000);
        assert_eq!(
            lan.current_bitrate_kbps(),
            40_000,
            "mid-session renegotiation dropped clean LAN bitrate"
        );

        // 2. Active 720p/1080p motion (~3 Mbps) on a clean Tier3 P2P link must ramp above 15 Mbps
        //    to optimal bitrate rather than freezing at the 15 Mbps startup value.
        let mut p2p = AbrController::new(15_000, 60);
        p2p.set_auto_negotiation(true, true, 15, 60, 2_000, 1_000_000);
        p2p.set_network_tier(NetworkTier::Tier3Ipv4P2p);
        let mut t = Instant::now();
        let mut d = p2p.on_path_sample_at(t, 0, 1_000, 22_000, true);
        for _ in 0..8 {
            t += Duration::from_secs(1);
            p2p.note_sent_rate_at(t, 3_000);
            d = p2p.on_path_sample_at(t, 0, 1_000, 22_000, true);
        }
        assert!(
            d.target_bitrate_kbps > 30_000,
            "active 720p/1080p motion on clean P2P stayed stuck at {} kbps",
            d.target_bitrate_kbps
        );
    }

    #[test]
    fn test_30pct_cross_isp_random_loss_keeps_high_fec_smooth_fps_and_crisp_bitrate() {
        let mut abr = AbrController::new(15_000, 60);
        abr.set_auto_negotiation(true, true, 15, 60, 2_000, 45_000);
        abr.set_network_tier(NetworkTier::Tier4XdpRelay);
        let mut t = Instant::now();

        // Establish 45ms cross-ISP baseline RTT cleanly first.
        let _ = abr.on_path_sample_at(t, 0, 2_000, 45_000, false);

        // Simulate sustained 25% -> 30% cross-ISP random packet loss with low queuing delay (<6ms).
        let mut d25 = abr.on_path_sample_at(t, 250, 4_000, 48_000, false);
        for _ in 0..8 {
            t += Duration::from_millis(500);
            d25 = abr.on_path_sample_at(t, 250, 4_000, 48_000, false);
        }
        assert!(
            d25.fec_redundancy_ratio >= 0.60,
            "25% loss needs >=60% RS-FEC, got {:.2}",
            d25.fec_redundancy_ratio
        );
        assert_eq!(d25.max_fps, 60, "non-congestive 25% loss must keep smooth 60 FPS");
        assert!(
            d25.target_bitrate_kbps >= 8_000 && d25.target_bitrate_kbps <= 15_000,
            "25% loss should hold FEC-budgeted crisp bitrate, got {} kbps",
            d25.target_bitrate_kbps
        );

        let mut d30 = d25;
        for _ in 0..10 {
            t += Duration::from_millis(500);
            d30 = abr.on_path_sample_at(t, 300, 5_000, 49_000, false);
        }
        assert!(
            d30.fec_redundancy_ratio >= 0.75,
            "30% loss needs >=75% RS-FEC to clear binomial variance, got {:.2}",
            d30.fec_redundancy_ratio
        );
        assert_eq!(d30.max_fps, 60, "non-congestive 30% loss must keep smooth 60 FPS");
        assert!(
            d30.target_bitrate_kbps >= 7_000 && d30.target_bitrate_kbps <= 13_000,
            "30% loss should hold FEC-budgeted crisp bitrate instead of 1.5M collapse, got {} kbps",
            d30.target_bitrate_kbps
        );
    }

    #[test]
    fn test_lan_keeps_fec_floor_and_only_tcp_relay_drops_it() {
        let t0 = Instant::now();

        // 1. Clean LAN (<5 ms, 0% loss) keeps the 15% floor, also after the direct-clean streak
        //    that lowers the WAN P2P floor.
        let mut lan = AbrController::new(40_000, 60);
        lan.set_network_tier(NetworkTier::Tier1Lan);
        let mut d_lan_clean = lan.on_path_sample_at(t0, 0, 500, 1_200, true);
        for i in 1..=250u64 {
            d_lan_clean = lan.on_path_sample_at(t0 + Duration::from_millis(16 * i), 0, 500, 1_200, true);
        }
        assert!((d_lan_clean.fec_redundancy_ratio - 0.15).abs() < 1e-6);
        let d_lan_loss = lan.on_path_sample_at(t0 + Duration::from_secs(5), 1, 500, 1_200, true);
        assert!(d_lan_loss.fec_redundancy_ratio >= 0.15 - 1e-6);

        // 2. Clean lossless TCP L5 Relay (0% loss) -> 0.0 FEC.
        let mut tcp_relay = AbrController::new(15_000, 60);
        tcp_relay.set_network_tier(NetworkTier::Tier5PublicRelay);
        let d_tcp_clean = tcp_relay.on_path_sample_at(t0, 0, 1_000, 35_000, false);
        assert_eq!(d_tcp_clean.fec_redundancy_ratio, 0.0);

        // 3. Clean WAN UDP / L4-XDP & WAN P2P (rtt >= 5 ms, 0% loss) retain proven 8% / 15%
        //    baselines to protect cold-start IDRs and high-RTT VPN tunnels against 0-RTT loss.
        let mut wan = AbrController::new(20_000, 60);
        wan.set_network_tier(NetworkTier::Tier4XdpRelay);
        let d_wan_clean = wan.on_path_sample_at(t0, 0, 1_000, 25_000, false);
        assert!((d_wan_clean.fec_redundancy_ratio - 0.08).abs() < 1e-6);

        let mut p2p_wan = AbrController::new(20_000, 60);
        p2p_wan.set_network_tier(NetworkTier::Tier3Ipv4P2p);
        let d_p2p_clean = p2p_wan.on_path_sample_at(t0, 0, 1_000, 22_000, true);
        assert!((d_p2p_clean.fec_redundancy_ratio - 0.15).abs() < 1e-6);
    }

    #[test]
    fn test_direct_clean_streak_drops_fec_floor_only_after_sustained_confirmation() {
        let t0 = Instant::now();
        let mut p2p_wan = AbrController::new(20_000, 60);
        p2p_wan.set_network_tier(NetworkTier::Tier3Ipv4P2p);

        // Calls 1..=199 (streak 1..=199): still below `DIRECT_CLEAN_STREAK_CONFIRM` (200), so the
        // full 0.15 floor must hold throughout -- this is exactly the cold-start window a
        // session's first IDR is sent in, and must never be under-protected just because the
        // very first samples happen to read as zero loss.
        let mut decision = p2p_wan.on_path_sample_at(t0, 0, 1_000, 22_000, true);
        assert!(
            (decision.fec_redundancy_ratio - 0.15).abs() < 1e-6,
            "call 1 (streak=1) must still be the full floor, got {}",
            decision.fec_redundancy_ratio
        );
        for call_num in 2u32..=199 {
            decision = p2p_wan.on_path_sample_at(
                t0 + Duration::from_millis(u64::from(call_num) * 16),
                0,
                1_000,
                22_000,
                true,
            );
            assert!(
                (decision.fec_redundancy_ratio - 0.15).abs() < 1e-6,
                "call {call_num} (streak={call_num}) must still be below the confirmation \
                 threshold, got {}",
                decision.fec_redundancy_ratio
            );
        }

        // Call 200 (streak=200): now confirmed, drops to the 1/16 floor.
        decision = p2p_wan.on_path_sample_at(
            t0 + Duration::from_millis(200 * 16),
            0,
            1_000,
            22_000,
            true,
        );
        assert!(
            (decision.fec_redundancy_ratio - 1.0 / 16.0).abs() < 1e-6,
            "the 200th consecutive clean sample must confirm the reduced 1/16 floor, got {}",
            decision.fec_redundancy_ratio
        );
    }

    #[test]
    fn test_direct_clean_streak_resets_on_any_loss_so_next_clean_sample_is_full_floor_again() {
        let t0 = Instant::now();
        let mut p2p_wan = AbrController::new(20_000, 60);
        p2p_wan.set_network_tier(NetworkTier::Tier3Ipv4P2p);

        // Reach the confirmed-clean state (200 consecutive clean samples).
        let mut decision = p2p_wan.on_path_sample_at(t0, 0, 1_000, 22_000, true);
        for call_num in 2u32..=200 {
            decision = p2p_wan.on_path_sample_at(
                t0 + Duration::from_millis(u64::from(call_num) * 16),
                0,
                1_000,
                22_000,
                true,
            );
        }
        assert!(
            (decision.fec_redundancy_ratio - 1.0 / 16.0).abs() < 1e-6,
            "setup: must be confirmed clean (1/16 floor) before testing the reset, got {}",
            decision.fec_redundancy_ratio
        );

        // A single lossy sample (0.1 permille) must immediately re-arm the full 0.15 floor --
        // `fec_floor.max(0.08)` with the un-confirmed `is_direct` floor (0.15), not 1/16.
        let after_loss =
            p2p_wan.on_path_sample_at(t0 + Duration::from_secs(10), 1, 1_000, 22_000, true);
        assert!(
            (after_loss.fec_redundancy_ratio - 0.15).abs() < 1e-6,
            "a single lossy sample must immediately re-arm the full 0.15 floor, got {}",
            after_loss.fec_redundancy_ratio
        );

        // The very next clean sample must still be the full floor, not instantly reconfirmed at
        // 1/16 -- proving the streak actually restarted from zero rather than merely pausing.
        let right_after = p2p_wan.on_path_sample_at(
            t0 + Duration::from_secs(10) + Duration::from_millis(16),
            0,
            1_000,
            22_000,
            true,
        );
        assert!(
            (right_after.fec_redundancy_ratio - 0.15).abs() < 1e-6,
            "expected the full 0.15 floor on the first clean sample after a reset, got {}",
            right_after.fec_redundancy_ratio
        );
    }
}
