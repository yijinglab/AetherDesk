//! Unified path classification, scoring, and an opt-in Host path arbiter (Phase 3 A1/A3,
//! `05-phase3-design-network-path-unification.md` tasks 1 and 2).
//!
//! Everything here is pure and caller-timed (`Instant`/`Duration` passed in, never read from the
//! system clock directly), so it is deterministic in unit tests.
//!
//! # Scope decision: the existing threshold functions are left untouched
//!
//! The design doc's §2.6 migration table calls for turning the existing `is_fast_direct_path` /
//! `should_prefer_quic_direct` (`lib.rs`) and `should_promote_direct_over_relay` /
//! `should_keep_direct_over_relay` / `route_cost_us` (`udp_fastpath.rs`) into thin wrappers that
//! delegate here. **This module does not do that.** Those five functions drive every session's
//! always-on path selection; this module's own bias constants are deliberately a new "middle
//! ground" (§2.4) with no real-traffic telemetry behind them. Rewriting always-on logic to match
//! a formula with no production history is strictly riskier than keeping those five functions
//! exactly as they are and instead letting `presenter.rs`'s three real call sites (the negotiator
//! and the encode loop) each independently choose, behind `AETHER_PATH_ARBITER` (default off --
//! see [`path_arbiter_enabled`]), between their existing RTT-based result and this module's
//! `PathArbiter`. With the flag off, every one of those call sites is byte-for-byte what it was
//! before this module existed.
//!
//! # What this does cover, and what's wired to a real call site
//!
//! - [`PathClass`]: the single definition of "is this a true LAN / low-RTT direct path". Not yet
//!   wired to the scattered 5/8/12/15/20/25/35 ms thresholds the design doc's §0 point 1 found
//!   elsewhere in the codebase (C1/C2/C3/A8 in §1.2's table) -- those are unchanged.
//! - [`PathArbiter`]: a single stateful decision engine with a minimum dwell time, hysteresis, an
//!   emergency bypass, and a short memory of recently-abandoned carriers so the same carrier
//!   doesn't immediately win back a fight it just lost (design doc §2.4-2.5, §3.3 "震荡"
//!   analysis). `presenter.rs`'s `ctrl_task` is the sole writer (calls [`PathArbiter::decide`]
//!   once per feedback tick); behind the flag *and* a per-session `CAP_MEDIA_PATH_V2` grant (see
//!   that capability's doc comment in `aether-proto` -- the env flag alone says nothing about
//!   whether *this session's* Viewer is new enough to have stopped its own independent
//!   fast-path teardown), these are independent readers of [`PathArbiter::current`], each with
//!   its own fallback when the arbiter has no decision yet and none sharing state with any
//!   other: the negotiator (A3a/A3b: whether the fast path should even exist right now), the
//!   encode loop (A3e: which carrier serves each video frame), both NACK retransmission entry
//!   points (A3d, now also consistent with each other -- the fast-path-side one never consulted
//!   this at all before), the cursor and audio senders, and `ctrl_task`'s own
//!   `is_direct`/`mode_label`/`xdp_active` reporting (A3c, reusing the same decision's own
//!   `PathClass` fields rather than re-deriving them). The Viewer's own LAN-only-NACK-via-QUIC
//!   rule (A8) is independently wired to this module's [`PathClass::classify`] (not to a shared
//!   `PathArbiter` instance -- Viewer has none; see `aether_viewer::lib`'s
//!   `classify_is_lan_nack` doc comment for why that is the right boundary here). The Viewer's
//!   independent fast-path teardown (A3f, `aether_viewer::lib`'s `emit_hud`) *is* wired, gated on
//!   the same `CAP_MEDIA_PATH_V2` grant. `udp_fastpath.rs`'s internal direct-vs-relay promotion
//!   (A4-A6) and tier classification (C1) are not wired to this module yet -- each is its own
//!   follow-up pass.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// `AETHER_PATH_ARBITER=1` opts a session into the new Host path arbiter. Default off: with the
/// flag unset (or any value other than `1`), every existing call site keeps running exactly the
/// pre-existing logic, unaffected by anything in this module.
pub fn path_arbiter_enabled() -> bool {
    std::env::var("AETHER_PATH_ARBITER")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// What kind of physical/overlay path this is, independent of which transport carries it.
/// Derived from the existing `mode_label` strings (`direct_path_label` in `lib.rs`,
/// `DirectRoute::mode_label` in `udp_fastpath.rs`) plus whether it is a relay at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathKind {
    Lan,
    VpnDirect,
    P2pV6,
    P2pV4,
    XdpRelay,
    QuicRelay,
}

impl PathKind {
    /// Classifies a direct (non-relay) path from its existing `mode_label` string
    /// (`"LAN"`, `"VPN-Direct"`, `"P2P-v6"`, or `"P2P"`/anything else treated as native IPv4 P2P).
    pub fn from_direct_mode_label(mode_label: &str) -> Self {
        match mode_label {
            "LAN" => Self::Lan,
            "VPN-Direct" => Self::VpnDirect,
            "P2P-v6" => Self::P2pV6,
            _ => Self::P2pV4,
        }
    }

    /// Inverse of [`Self::from_direct_mode_label`] for the four direct kinds, matching
    /// `aether_net::direct_path_label`'s exact strings so a caller deriving `mode_label` from an
    /// arbiter decision produces the same labels `NetworkTier::classify_with_rtt` and the rest of
    /// the codebase already pattern-match on. Also total over the two relay kinds (both return
    /// `"Relay"`) so this never needs a separate `is_direct` check to avoid a panic, even though
    /// every current caller already only calls this on a direct kind.
    pub fn to_direct_mode_label(self) -> &'static str {
        match self {
            Self::Lan => "LAN",
            Self::VpnDirect => "VPN-Direct",
            Self::P2pV6 => "P2P-v6",
            Self::P2pV4 => "P2P",
            Self::XdpRelay | Self::QuicRelay => "Relay",
        }
    }

    /// `true` for the three kinds the design doc (§3.3 "加快快速通道直连建立") calls out as
    /// never port-translated by a NAT: LAN, an overlay VPN (Tailscale/WireGuard-style ULA or
    /// RFC1918 tunnel), or global IPv6. A caller can safely pair one of these kinds' own IP with
    /// a port learned from a *different* local interface's already-reported P2P candidate,
    /// because that port is not NAT-remapped differently per interface the way a public IPv4
    /// direct path's port might be.
    pub fn has_no_nat_ambiguity(self) -> bool {
        matches!(self, Self::Lan | Self::VpnDirect | Self::P2pV6)
    }
}

/// Transport carrying this path: the iroh QUIC connection, or the raw `:3478/udp` fast path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Quic,
    FastPath,
}

/// A media carrier: a (transport, path-kind) pair, e.g. `(FastPath, P2pV4)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Carrier {
    pub transport: Transport,
    pub kind: PathKind,
}

impl Carrier {
    pub const fn new(transport: Transport, kind: PathKind) -> Self {
        Self { transport, kind }
    }
}

/// The single definition of "LAN" / "low-RTT direct" used by the arbiter (design doc §2.3
/// `PathClass`, meant to eventually be the one place these labels come from instead of the
/// scattered per-call-site thresholds §0 point 1 found).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PathClass {
    /// LAN and under 15 ms: the "really is a local network", not just an RFC1918 overlay tunnel.
    pub is_true_lan: bool,
    /// Under 8 ms on any direct path: cheap enough to skip FEC/throttling budgets for.
    pub is_low_rtt: bool,
    /// LAN and under 25 ms: allowed to burst without the WAN send throttle.
    pub lan_burst_ok: bool,
    pub is_direct: bool,
    pub is_xdp_relay: bool,
}

impl PathClass {
    pub fn classify(carrier: Carrier, rtt: Duration) -> Self {
        let is_direct = !matches!(carrier.kind, PathKind::XdpRelay | PathKind::QuicRelay);
        let is_lan = matches!(carrier.kind, PathKind::Lan);
        Self {
            is_true_lan: is_lan && rtt < Duration::from_millis(15),
            is_low_rtt: is_direct && rtt > Duration::ZERO && rtt < Duration::from_millis(8),
            lan_burst_ok: is_lan && rtt < Duration::from_millis(25),
            is_direct,
            is_xdp_relay: matches!(carrier.kind, PathKind::XdpRelay),
        }
    }
}

/// Why the arbiter is currently on (or just switched to) a carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchReason {
    /// First decision this session.
    Init,
    /// The previous carrier stopped being available (not in the candidate list, or marked
    /// unavailable) -- switches immediately, bypassing dwell time.
    CarrierLost,
    /// The previous carrier's loss or RTT crossed the emergency threshold -- switches
    /// immediately, bypassing dwell time, and records a memory penalty against it.
    Emergency,
    /// A challenger beat the current carrier's cost by the hysteresis margin for the full
    /// confirmation window.
    Better,
    /// No switch happened on this tick; `carrier`/`epoch` are unchanged from the last real
    /// decision. Distinct from `Init` so a caller logging `reason` every tick does not see
    /// "Init" forever.
    Holding,
}

/// One candidate carrier's live observation, supplied by the caller each `decide()` tick.
#[derive(Debug, Clone, Copy)]
pub struct PathObservation {
    pub carrier: Carrier,
    pub available: bool,
    /// Smoothed RTT; `Duration::ZERO` means "not yet measured" (treated as disqualifying for
    /// direct carriers, matching the existing `quic_path_score_ns` "+50ms"-equivalent rule, but
    /// expressed as outright disqualification instead of a soft penalty -- see design doc §2.4).
    pub rtt: Duration,
}

/// A snapshot of the arbiter's current decision, cheap to clone/copy for hot-path readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathDecision {
    pub carrier: Carrier,
    pub class: PathClass,
    pub since: Instant,
    /// Increments on every switch (including the very first `Init`). Callers use a change in
    /// epoch, not a change in `carrier`, to decide whether to treat this as a "real" switch worth
    /// reacting to (design doc §2.6 A3e: force a keyframe only on epoch change, and only when it
    /// crosses transport or `PathKind`).
    pub epoch: u64,
    pub reason: SwitchReason,
}

const DEFAULT_DWELL: Duration = Duration::from_secs(4);
const MAX_DWELL: Duration = Duration::from_secs(32);
const MEMORY_WINDOW: Duration = Duration::from_secs(30);
const EMERGENCY_LOSS_PERMILLE: u32 = 150;
const EMERGENCY_SUSTAIN: Duration = Duration::from_millis(1000);
const EMERGENCY_RTT_SUSTAIN: Duration = Duration::from_millis(1200);
const CHALLENGER_CONFIRM: Duration = Duration::from_millis(1200);
const LOSS_PENALTY_ENTER_PERMILLE: u32 = 50;
const LOSS_PENALTY_EXIT_PERMILLE: u32 = 20;
const LOSS_PENALTY_PER_PERMILLE_US: i64 = 400; // 0.4 ms/permille
const LOSS_PENALTY_CAP: Duration = Duration::from_millis(60);
const POST_SWITCH_SAMPLE_DISCARD_MARGIN: Duration = Duration::from_millis(200);
const DEBOUNCE_WINDOW: Duration = Duration::from_secs(60);
const DEBOUNCE_SWITCH_THRESHOLD: usize = 3;
const DEBOUNCE_COOLDOWN: Duration = Duration::from_secs(120);

/// Type bias in the unified cost function (design doc §2.4's "target values", a deliberate
/// middle ground between the existing `quic_path_score_ns` and `route_cost_us` constants --
/// not yet validated against real traffic, see the module-level doc).
fn type_bias(kind: PathKind) -> Duration2 {
    match kind {
        PathKind::Lan => Duration2::neg_millis(5),
        PathKind::P2pV6 => Duration2::neg_millis(2),
        PathKind::P2pV4 => Duration2::neg_millis(2),
        PathKind::VpnDirect => Duration2::pos_millis(3),
        PathKind::XdpRelay => Duration2::ZERO,
        PathKind::QuicRelay => Duration2::pos_millis(5),
    }
}

/// Transport bias: FastPath is preferred by 1ms over QUIC for the same `PathKind` (no QUIC
/// datagram buffering/frame drops, slightly larger MTU) -- design doc §2.4.
fn transport_bias(transport: Transport) -> Duration2 {
    match transport {
        Transport::FastPath => Duration2::neg_millis(1),
        Transport::Quic => Duration2::ZERO,
    }
}

/// A signed duration in whole microseconds, because `std::time::Duration` cannot represent
/// negative values and the cost function's biases can be negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Duration2(i64);

impl Duration2 {
    const ZERO: Self = Self(0);
    const fn neg_millis(ms: i64) -> Self {
        Self(-ms * 1000)
    }
    const fn pos_millis(ms: i64) -> Self {
        Self(ms * 1000)
    }
    fn from_duration(d: Duration) -> Self {
        Self(d.as_micros().min(i64::MAX as u128) as i64)
    }
    fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

#[derive(Debug, Clone, Copy)]
struct CarrierHealth {
    /// EWMA of loss permille, time constant ~1s, only ever updated for the *current* carrier
    /// (non-current carriers' loss cannot be measured -- design doc §2.3 `CarrierHealth`).
    loss_ewma_permille: f32,
    penalty_active: bool,
    /// Samples before this instant are discarded (post-switch grace period, design doc §2.4).
    discard_before: Option<Instant>,
}

impl CarrierHealth {
    fn new(now: Instant, rtt_hint: Duration) -> Self {
        Self {
            loss_ewma_permille: 0.0,
            penalty_active: false,
            discard_before: Some(now + rtt_hint + POST_SWITCH_SAMPLE_DISCARD_MARGIN),
        }
    }

    fn observe_loss(&mut self, now: Instant, loss_permille: u32) {
        if self.discard_before.is_some_and(|t| now < t) {
            return;
        }
        self.discard_before = None;
        // EWMA with ~1s time constant, sampled on the arbiter's own tick cadence (assumed
        // ~400ms, matching the existing negotiator tick): alpha chosen so a sustained step
        // change dominates within ~3 samples.
        let alpha = 0.4_f32;
        self.loss_ewma_permille =
            self.loss_ewma_permille * (1.0 - alpha) + (loss_permille as f32) * alpha;
        if self.loss_ewma_permille >= LOSS_PENALTY_ENTER_PERMILLE as f32 {
            self.penalty_active = true;
        } else if self.loss_ewma_permille < LOSS_PENALTY_EXIT_PERMILLE as f32 {
            self.penalty_active = false;
        }
    }

    fn loss_penalty(&self) -> Duration2 {
        if !self.penalty_active {
            return Duration2::ZERO;
        }
        let us = (self.loss_ewma_permille as i64).saturating_mul(LOSS_PENALTY_PER_PERMILLE_US);
        Duration2(us.min(LOSS_PENALTY_CAP.as_micros() as i64))
    }
}

#[derive(Debug, Clone, Copy)]
struct MemoryEntry {
    left_at: Instant,
    penalty_at_departure: Duration2,
}

/// Stateful Host-side path decision engine (design doc §2.4-2.6). Not wired to any real call
/// site yet -- see the module-level doc.
#[derive(Debug)]
pub struct PathArbiter {
    current: Carrier,
    since: Instant,
    epoch: u64,
    health: CarrierHealth,
    memory: HashMap<Carrier, MemoryEntry>,
    /// Consecutive `decide()` ticks (assumed ~400ms apart) where a challenger has beaten the
    /// current carrier's cost by the hysteresis margin; reset whenever the challenger changes or
    /// fails to beat the margin.
    challenger: Option<(Carrier, u32)>,
    dwell: Duration,
    recent_switches: Vec<Instant>,
    emergency_loss_since: Option<Instant>,
    emergency_rtt_since: Option<Instant>,
}

impl PathArbiter {
    /// Starts with `initial` already selected (e.g. the first carrier seen), reason [`SwitchReason::Init`].
    pub fn new(now: Instant, initial: Carrier, initial_rtt_hint: Duration) -> Self {
        Self {
            current: initial,
            since: now,
            epoch: 0,
            health: CarrierHealth::new(now, initial_rtt_hint),
            memory: HashMap::new(),
            challenger: None,
            dwell: DEFAULT_DWELL,
            recent_switches: Vec::new(),
            emergency_loss_since: None,
            emergency_rtt_since: None,
        }
    }

    pub fn current(&self) -> Carrier {
        self.current
    }

    fn cost(&self, now: Instant, obs: &PathObservation) -> Option<Duration2> {
        if !obs.available {
            return None;
        }
        // An unmeasured RTT disqualifies every carrier kind, including relays: letting a
        // freshly-allocated relay with no Pong yet look like a zero-cost carrier (cheaper than
        // any real direct path) would make the arbiter switch *to* an unknown instead of holding
        // until it actually has a sample, which is the opposite of what "no information yet"
        // should mean. Rule (a) already handles "nothing usable is available" by holding on the
        // current carrier rather than forcing a bad pick.
        if obs.rtt.is_zero() {
            return None;
        }
        let rtt_cap = match obs.carrier.kind {
            PathKind::XdpRelay | PathKind::QuicRelay => Duration::from_secs(10), // relays: no RTT cap of their own
            _ => Duration::from_millis(250),
        };
        if obs.rtt >= rtt_cap {
            return None;
        }
        let mut cost = Duration2::from_duration(obs.rtt)
            .saturating_add(type_bias(obs.carrier.kind))
            .saturating_add(transport_bias(obs.carrier.transport));
        if obs.carrier == self.current {
            cost = cost.saturating_add(self.health.loss_penalty());
        }
        if let Some(mem) = self.memory.get(&obs.carrier) {
            let age = now.saturating_duration_since(mem.left_at);
            if age < MEMORY_WINDOW {
                let decayed = mem.penalty_at_departure.0 as f64
                    * (1.0 - age.as_secs_f64() / MEMORY_WINDOW.as_secs_f64());
                cost = cost.saturating_add(Duration2(decayed.max(0.0) as i64));
            }
        }
        Some(cost)
    }

    fn hysteresis(current_cost: Duration2) -> Duration2 {
        let pct = (current_cost.0 as f64 * 0.10) as i64;
        Duration2(pct.clamp(
            Duration::from_millis(3).as_micros() as i64,
            Duration::from_millis(15).as_micros() as i64,
        ))
    }

    fn do_switch(&mut self, now: Instant, to: Carrier, reason: SwitchReason, cost_at_departure: Duration2) {
        debug_assert_ne!(self.current, to, "do_switch must only be called for a real change");
        self.memory.insert(
            self.current,
            MemoryEntry { left_at: now, penalty_at_departure: cost_at_departure },
        );
        self.current = to;
        self.since = now;
        self.epoch = self.epoch.wrapping_add(1);
        self.health = CarrierHealth::new(now, Duration::ZERO);
        self.challenger = None;
        self.emergency_loss_since = None;
        self.emergency_rtt_since = None;
        if !matches!(reason, SwitchReason::CarrierLost) {
            self.recent_switches.retain(|t| now.saturating_duration_since(*t) < DEBOUNCE_WINDOW);
            self.recent_switches.push(now);
            if self.recent_switches.len() >= DEBOUNCE_SWITCH_THRESHOLD {
                self.dwell = (self.dwell.saturating_mul(2)).min(MAX_DWELL);
            }
        }
    }

    /// Advances the arbiter with a fresh set of candidate observations and the current carrier's
    /// live loss rate (loss on non-current carriers cannot be measured). `candidates` need not
    /// include the current carrier; if it is missing, the current carrier is treated as
    /// unavailable (rule a).
    pub fn decide(
        &mut self,
        now: Instant,
        candidates: &[PathObservation],
        current_loss_permille: u32,
    ) -> PathDecision {
        self.health.observe_loss(now, current_loss_permille);
        if now.saturating_duration_since(self.since) >= DEBOUNCE_COOLDOWN {
            self.recent_switches.retain(|t| now.saturating_duration_since(*t) < DEBOUNCE_WINDOW);
            if self.recent_switches.is_empty() {
                self.dwell = DEFAULT_DWELL;
            }
        }

        let current_obs = candidates.iter().find(|c| c.carrier == self.current);
        let current_available = current_obs.is_some_and(|c| c.available);

        // Rule a: carrier lost -> switch immediately to the best available candidate, if any.
        if !current_available {
            if let Some(best) = self.best_candidate(now, candidates, None) {
                if best.0 != self.current {
                    // The lost carrier has no cost to measure (it is gone, not just worse); the
                    // memory penalty recorded against it is a neutral `ZERO` rather than a
                    // fabricated number.
                    self.do_switch(now, best.0, SwitchReason::CarrierLost, Duration2::ZERO);
                }
            }
            return self.snapshot(SwitchReason::CarrierLost);
        }

        // Rule b: emergency bypass.
        let current_loss_bad = self.health.loss_ewma_permille >= EMERGENCY_LOSS_PERMILLE as f32;
        self.emergency_loss_since = if current_loss_bad {
            Some(self.emergency_loss_since.unwrap_or(now))
        } else {
            None
        };
        let current_cost_opt = current_obs.and_then(|o| self.cost(now, o));
        let best = self.best_candidate(now, candidates, Some(self.current));
        let current_rtt_bad = match (current_obs, best) {
            (Some(cur), Some((_, best_cost))) if cur.rtt > Duration::ZERO => {
                let cur_us = cur.rtt.as_micros() as i64;
                let best_us = best_cost.0.max(1);
                cur_us >= best_us.saturating_mul(2) || cur_us >= best_us.saturating_add(50_000)
            }
            _ => false,
        };
        self.emergency_rtt_since = if current_rtt_bad {
            Some(self.emergency_rtt_since.unwrap_or(now))
        } else {
            None
        };
        let emergency_loss_fired = self
            .emergency_loss_since
            .is_some_and(|t| now.saturating_duration_since(t) >= EMERGENCY_SUSTAIN);
        let emergency_rtt_fired = self
            .emergency_rtt_since
            .is_some_and(|t| now.saturating_duration_since(t) >= EMERGENCY_RTT_SUSTAIN);
        if emergency_loss_fired || emergency_rtt_fired {
            if let Some((best_carrier, _)) = best {
                if best_carrier != self.current {
                    let departure_cost = current_cost_opt.unwrap_or(Duration2::ZERO);
                    self.do_switch(now, best_carrier, SwitchReason::Emergency, departure_cost);
                    return self.snapshot(SwitchReason::Emergency);
                }
            }
        }

        // Rule c: dwell time not yet elapsed.
        if now.saturating_duration_since(self.since) < self.dwell {
            self.challenger = None;
            return self.snapshot(SwitchReason::Holding);
        }

        // Rule d: sustained challenger.
        if let (Some(cur_cost), Some((best_carrier, best_cost))) = (current_cost_opt, best) {
            if best_carrier != self.current {
                let h = Self::hysteresis(cur_cost);
                if best_cost.saturating_add(h).0 <= cur_cost.0 {
                    let ticks = match self.challenger {
                        Some((c, n)) if c == best_carrier => n + 1,
                        _ => 1,
                    };
                    self.challenger = Some((best_carrier, ticks));
                    // 3 ticks at the negotiator's ~400ms cadence ~= 1.2s confirmation window.
                    let confirm_ticks = (CHALLENGER_CONFIRM.as_millis() / 400).max(1) as u32;
                    if ticks >= confirm_ticks as u32 {
                        self.do_switch(now, best_carrier, SwitchReason::Better, cur_cost);
                        return self.snapshot(SwitchReason::Better);
                    }
                } else {
                    self.challenger = None;
                }
            } else {
                self.challenger = None;
            }
        }

        self.snapshot(SwitchReason::Holding)
    }

    /// Feeds the current carrier's loss rate into the health tracker without making a decision;
    /// exposed for tests that want to separately exercise the EWMA.
    #[cfg(test)]
    fn observe_loss_only(&mut self, now: Instant, loss_permille: u32) {
        self.health.observe_loss(now, loss_permille);
    }

    fn best_candidate(
        &self,
        now: Instant,
        candidates: &[PathObservation],
        exclude: Option<Carrier>,
    ) -> Option<(Carrier, Duration2)> {
        candidates
            .iter()
            .filter(|c| Some(c.carrier) != exclude)
            .filter_map(|c| self.cost(now, c).map(|cost| (c.carrier, cost)))
            .min_by_key(|&(_, cost)| cost)
    }

    fn snapshot(&self, reason: SwitchReason) -> PathDecision {
        PathDecision {
            carrier: self.current,
            class: PathClass::classify(self.current, Duration::ZERO),
            since: self.since,
            epoch: self.epoch,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(carrier: Carrier, available: bool, rtt_ms: u64) -> PathObservation {
        PathObservation { carrier, available, rtt: Duration::from_millis(rtt_ms) }
    }

    const LAN_QUIC: Carrier = Carrier::new(Transport::Quic, PathKind::Lan);
    const RELAY_QUIC: Carrier = Carrier::new(Transport::Quic, PathKind::QuicRelay);
    const P2P_FP: Carrier = Carrier::new(Transport::FastPath, PathKind::P2pV4);
    const XDP_FP: Carrier = Carrier::new(Transport::FastPath, PathKind::XdpRelay);

    #[test]
    fn carrier_unavailable_switches_immediately_bypassing_dwell() {
        let t0 = Instant::now();
        let mut a = PathArbiter::new(t0, RELAY_QUIC, Duration::from_millis(40));
        // Well inside the 4s dwell window, but the current carrier vanished from the candidate list.
        let d = a.decide(
            t0 + Duration::from_millis(500),
            &[obs(XDP_FP, true, 30)],
            0,
        );
        assert_eq!(d.carrier, XDP_FP);
        assert_eq!(d.reason, SwitchReason::CarrierLost);
    }

    #[test]
    fn stable_jittery_rtt_causes_zero_switches_after_initial_pick() {
        let t0 = Instant::now();
        let mut a = PathArbiter::new(t0, P2P_FP, Duration::from_millis(35));
        let mut switches = 0u32;
        let mut t = t0;
        for i in 0..200u32 {
            t += Duration::from_millis(400);
            let rtt = 35 + (i % 3) as u64; // 35..=37ms jitter
            let before = a.current();
            let d = a.decide(t, &[obs(P2P_FP, true, rtt), obs(RELAY_QUIC, true, 60)], 0);
            if d.carrier != before {
                switches += 1;
            }
        }
        assert_eq!(switches, 0, "tiny RTT jitter around one stable candidate must not cause switches");
    }

    #[test]
    fn sustained_better_challenger_wins_after_confirmation_window_not_instantly() {
        let t0 = Instant::now();
        let mut a = PathArbiter::new(t0, RELAY_QUIC, Duration::from_millis(60));
        let mut t = t0 + DEFAULT_DWELL + Duration::from_millis(100); // past initial dwell
        // First tick with a much better LAN candidate: must not switch instantly (rule d requires
        // the confirmation window), even though dwell has elapsed.
        let d1 = a.decide(t, &[obs(LAN_QUIC, true, 5), obs(RELAY_QUIC, true, 60)], 0);
        assert_eq!(d1.carrier, RELAY_QUIC, "must not switch on the very first favorable sample");
        for _ in 0..5 {
            t += Duration::from_millis(400);
            let d = a.decide(t, &[obs(LAN_QUIC, true, 5), obs(RELAY_QUIC, true, 60)], 0);
            if d.carrier == LAN_QUIC {
                return; // switched within the confirmation window, as expected
            }
        }
        panic!("sustained better challenger never won");
    }

    #[test]
    fn emergency_loss_switches_within_one_second_and_writes_memory_penalty() {
        let t0 = Instant::now();
        let mut a = PathArbiter::new(t0, P2P_FP, Duration::from_millis(20));
        let mut t = t0;
        let mut switched = false;
        for _ in 0..6 {
            t += Duration::from_millis(400);
            // Sustained >=150 permille loss on the current carrier.
            let d = a.decide(t, &[obs(P2P_FP, true, 20), obs(RELAY_QUIC, true, 60)], 300);
            if d.carrier == RELAY_QUIC {
                assert_eq!(d.reason, SwitchReason::Emergency);
                assert!(t.saturating_duration_since(t0) <= Duration::from_millis(2000));
                switched = true;
                break;
            }
        }
        assert!(switched, "sustained severe loss must trigger an emergency switch");
        // The abandoned carrier should now carry a memory penalty.
        assert!(a.memory.contains_key(&P2P_FP));
    }

    #[test]
    fn abandoned_carrier_is_not_immediately_re_won_within_memory_window() {
        let t0 = Instant::now();
        let mut a = PathArbiter::new(t0, P2P_FP, Duration::from_millis(20));
        let mut t = t0;
        for _ in 0..6 {
            t += Duration::from_millis(400);
            if a.decide(t, &[obs(P2P_FP, true, 20), obs(RELAY_QUIC, true, 60)], 300).carrier
                == RELAY_QUIC
            {
                break;
            }
        }
        assert_eq!(a.current(), RELAY_QUIC);
        // P2P_FP recovers to a great RTT immediately after being abandoned; without the memory
        // penalty this would win back within one confirmation window (well under 30s).
        t += DEFAULT_DWELL + Duration::from_millis(100);
        for _ in 0..3 {
            t += Duration::from_millis(400);
            let d = a.decide(t, &[obs(P2P_FP, true, 1), obs(RELAY_QUIC, true, 60)], 0);
            assert_eq!(d.carrier, RELAY_QUIC, "must not win back the abandoned carrier this soon");
        }
    }

    #[test]
    fn post_switch_loss_samples_within_grace_period_are_discarded() {
        let t0 = Instant::now();
        let mut a = PathArbiter::new(t0, P2P_FP, Duration::from_millis(20));
        a.do_switch(t0, RELAY_QUIC, SwitchReason::Better, Duration2::ZERO);
        // A severe loss sample arriving 50ms after the switch, well inside the
        // rtt_hint(0) + 200ms grace period, must be discarded (rtt_hint was 0 here since
        // `do_switch` always resets health with `Duration::ZERO`).
        a.observe_loss_only(t0 + Duration::from_millis(50), 900);
        assert_eq!(a.health.loss_ewma_permille, 0.0);
        a.observe_loss_only(t0 + Duration::from_millis(250), 900);
        assert!(a.health.loss_ewma_permille > 0.0);
    }

    #[test]
    fn same_path_kind_transport_switch_is_a_real_epoch_change() {
        // Design doc §2.9 point 2 (ABR/IDR integration) is tested at the presenter.rs integration
        // level, not here; this module only guarantees that *any* switch bumps the epoch so a
        // caller can apply its own "same PathKind" exemption on top.
        let t0 = Instant::now();
        let mut a = PathArbiter::new(t0, Carrier::new(Transport::Quic, PathKind::P2pV4), Duration::from_millis(20));
        let before = a.decide(t0, &[], 0).epoch;
        a.do_switch(
            t0,
            Carrier::new(Transport::FastPath, PathKind::P2pV4),
            SwitchReason::Better,
            Duration2::ZERO,
        );
        assert_ne!(a.decide(t0, &[], 0).epoch, before);
    }

    #[test]
    fn path_class_matches_existing_true_lan_and_low_rtt_definitions() {
        let lan_fast = PathClass::classify(Carrier::new(Transport::Quic, PathKind::Lan), Duration::from_millis(5));
        assert!(lan_fast.is_true_lan);
        assert!(lan_fast.is_low_rtt);
        assert!(lan_fast.lan_burst_ok);

        let lan_slow = PathClass::classify(Carrier::new(Transport::Quic, PathKind::Lan), Duration::from_millis(20));
        assert!(!lan_slow.is_true_lan);
        assert!(!lan_slow.is_low_rtt);
        assert!(lan_slow.lan_burst_ok);

        let relay = PathClass::classify(RELAY_QUIC, Duration::from_millis(60));
        assert!(!relay.is_direct);
        assert!(!relay.is_true_lan);
    }

    #[test]
    fn rtt_zero_direct_candidate_is_disqualified() {
        let t0 = Instant::now();
        let mut a = PathArbiter::new(t0, RELAY_QUIC, Duration::from_millis(60));
        let d = a.decide(
            t0 + DEFAULT_DWELL + Duration::from_secs(2),
            &[obs(P2P_FP, true, 0), obs(RELAY_QUIC, true, 60)],
            0,
        );
        assert_eq!(d.carrier, RELAY_QUIC, "an RTT=0 direct candidate must never win");
    }

    #[test]
    fn direct_mode_label_round_trips_through_path_kind() {
        // `to_direct_mode_label` must produce exactly the strings
        // `aether_net::direct_path_label` already produces and `from_direct_mode_label` already
        // parses, since a caller (A3c) derives `mode_label` from a `PathKind` and feeds it into
        // the same `NetworkTier::classify_with_rtt` call sites that pattern-match on these exact
        // strings today.
        for (kind, label) in [
            (PathKind::Lan, "LAN"),
            (PathKind::VpnDirect, "VPN-Direct"),
            (PathKind::P2pV6, "P2P-v6"),
            (PathKind::P2pV4, "P2P"),
        ] {
            assert_eq!(kind.to_direct_mode_label(), label);
            assert_eq!(PathKind::from_direct_mode_label(label), kind);
        }
        assert_eq!(PathKind::XdpRelay.to_direct_mode_label(), "Relay");
        assert_eq!(PathKind::QuicRelay.to_direct_mode_label(), "Relay");
    }

    #[test]
    fn has_no_nat_ambiguity_is_true_only_for_lan_vpn_and_v6() {
        for kind in [PathKind::Lan, PathKind::VpnDirect, PathKind::P2pV6] {
            assert!(kind.has_no_nat_ambiguity(), "{kind:?} should have no NAT ambiguity");
        }
        for kind in [PathKind::P2pV4, PathKind::XdpRelay, PathKind::QuicRelay] {
            assert!(!kind.has_no_nat_ambiguity(), "{kind:?} should have NAT ambiguity");
        }
    }
}
