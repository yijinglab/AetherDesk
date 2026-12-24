//! Keyframe (IDR) request arbiter (Phase 3 / 06-phase3-design-keyframe-arbitration.md).
//!
//! This is pure logic driven entirely by caller-supplied timestamps and sequence numbers, so it
//! is deterministic in unit tests and carries no I/O, locking policy, or thread affinity of its
//! own (the caller decides how to share one instance, e.g. behind a `parking_lot::Mutex` kept
//! separate from any other shared session state -- see the design doc §3.1).
//!
//! # What this is for right now
//!
//! Per the design doc's phased plan (§4), every real keyframe-request call site in
//! `presenter.rs`'s `ctrl_task`/encode loop calls [`KeyframeArbiter::observe_request`]
//! unconditionally (stage A, shipped in Layer 2): the `would_suppress` verdict is counted, but by
//! default nothing real reads it. [`keyframe_arbiter_enabled`] (`AETHER_KF_ARBITER=1`, default
//! off) is stages C and D: it lets the arbiter's verdict actually replace each call site's own
//! pre-existing defense against repeated IDRs -- the PLI cooldown's ad-hoc RTT-only formula
//! (stage C), the fast-path-ready edge's unconditional force (there was no real gate there to
//! begin with -- the flag-off path is simply "always force", unchanged), and the IR-fallback's
//! flat 2000ms rate limit (both stage D, since neither has the PLI call site's own pre-existing
//! real cooldown to speak of). Every *other* request source (stall recovery, capture epoch,
//! config changes, ...) still only observes -- extending stage D to them is unstarted, each its
//! own follow-up gated on real data from what has shipped so far.
//!
//! # Causality rule (why sequence numbers, not just timers)
//!
//! The Viewer's reported `highest_frame_seq` is a monotonically advancing counter, including
//! frames it discarded while waiting for a keyframe. That makes two comparisons reliable
//! regardless of clock skew or RTT estimation error (see design doc §2.2):
//! - A PLI whose `pli_seq` is at-or-after an in-flight keyframe's `seq` proves that keyframe did
//!   not repair the reference chain (it was lost, or something after it broke again).
//! - A PLI whose `pli_seq` is strictly before an in-flight keyframe's `seq` was generated before
//!   the Viewer could have processed that keyframe, so it carries no new information.
//!
//! Only when neither comparison resolves anything (full loss with no further frames at all, e.g.
//! a static desktop) does this module fall back to a caller-computed deadline.
//!
//! # Known simplification (documented, not hidden)
//!
//! The design doc's §3.3 "C2 Recovery" row prescribes different hold/accept micro-rules per
//! source (stall-recovery cares whether the frames it just released contained the in-flight IDR;
//! fast-path-ready/XDP-trip care whether the in-flight IDR was sent on the route being abandoned
//! or replaced). Threading that per-source context through would require deep call-site surgery
//! for a shadow-mode-only stage. This module instead applies one generic C2 rule uniformly: hold
//! while an in-flight keyframe's deadline has not passed, accept once it has (or once there is no
//! in-flight keyframe at all). This is flagged in the design doc itself as acceptable for stage A
//! data-gathering; the exact per-source rules are stage D work, gated on stage A's findings.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Phase 3 A2 (design doc §4 stage C): `AETHER_KF_ARBITER=1` lets [`KeyframeArbiter::observe_request`]'s
/// `would_suppress` verdict actually withhold the real PLI-driven `force_keyframe` bit in
/// `presenter.rs`'s `ctrl_task`, instead of only being counted in shadow mode. Default OFF, for
/// the same reason `aether_net::path_policy::path_arbiter_enabled` defaults off: this module has
/// been running in shadow mode only since Layer 2, so there is no real-session baseline yet for
/// how often its rules would actually suppress a PLI compared to the ad-hoc RTT-only cooldown it
/// would replace. Every other request source (stall recovery, fast-path-ready, capture epoch,
/// ...) is unaffected either way -- this flag only changes the one PLI call site that already had
/// an existing real cooldown to compare against.
pub fn keyframe_arbiter_enabled() -> bool {
    std::env::var("AETHER_KF_ARBITER")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// Why a keyframe was requested. Maps to the design doc's source table (§1.2); sources that
/// funnel through the same presenter.rs call site collapse to one reason here (e.g. every
/// capture-thread "epoch bump" cause -- switch monitor, VDD, desktop-rect change, ... -- is
/// observed generically as [`KeyframeReason::CaptureEpoch`] at the one encode-loop call site that
/// notices the epoch changed, matching source B5 in the design doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyframeReason {
    /// Viewer PLI (`ReceiverFeedbackDatagram.request_keyframe`). Urgency is decided per-call from
    /// the reported `pli_seq`, not from this reason alone -- see [`KeyframeArbiter::observe_request`].
    Pli,
    /// `RequestIntraRefresh` falling back to a full IDR on a backend that cannot do IR.
    IrFallback,
    /// A codec/stream/viewport configuration message whose parameters actually changed.
    ConfigChanged,
    /// A codec/stream configuration message that re-sent the same parameters.
    ConfigUnchanged,
    /// `RequestVideoPipelineRestart`'s capture-unhealthy branch (Phase 1.1), which bumps the
    /// capture epoch and always needs a fresh IDR.
    WatchdogRestart,
    /// Resuming a paused video stream (`SetVideoPaused{false}` / pacer-side "was paused" edge).
    ResumeAfterPause,
    /// The pacer thread dropped a frame, breaking the reference chain for whatever depended on it.
    PacerDrop,
    /// In-flight credit window stall-recovery forcing progress.
    StallRecovery,
    /// The UDP fast path just became ready (edge-triggered).
    FastPathReady,
    /// Capture-thread epoch bump (covers every source in the design doc's Table C: monitor
    /// switch, VDD open/close/resize, desktop-rect change, DXGI re-acquire, ...).
    CaptureEpoch,
    /// Output/viewport max-dimensions changed.
    MaxOutputChanged,
    /// Static-desktop re-encode-last-frame retry after a failed attempt (already-pending request,
    /// not a new independent demand).
    StaticReencodeRetry,
    /// XDP severe-loss circuit breaker tripped.
    XdpTrip,
}

/// Urgency class from the design doc §3.3. Ordered so `max()` picks the most urgent of two
/// merged pending requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Urgency {
    /// C3: no new evidence. Held until the in-flight keyframe resolves one way or another.
    Advisory = 0,
    /// C2: a recovery mechanism with its own trigger. Held only until the in-flight keyframe's
    /// deadline passes (see module-level doc for the generic-rule simplification).
    Recovery = 1,
    /// C1: proof that the reference chain is broken. Only deduplicated within one frame interval
    /// of the most recent keyframe, otherwise always accepted.
    ProvenLoss = 2,
    /// C0: the picture source or encoding parameters themselves changed; any in-flight keyframe
    /// is already stale. Never suppressed.
    Structural = 3,
}

impl KeyframeReason {
    fn default_urgency(self) -> Urgency {
        use KeyframeReason::*;
        match self {
            CaptureEpoch | MaxOutputChanged | ConfigChanged | StaticReencodeRetry
            | WatchdogRestart => Urgency::Structural,
            PacerDrop => Urgency::ProvenLoss,
            StallRecovery | FastPathReady | XdpTrip | ResumeAfterPause => Urgency::Recovery,
            IrFallback | ConfigUnchanged => Urgency::Advisory,
            // Real urgency for `Pli` is always computed from `pli_seq` in `observe_request`; this
            // value is only used if a caller ever requests `Pli` without a sequence number.
            Pli => Urgency::Advisory,
        }
    }
}

/// How an in-flight (or previously in-flight) keyframe request was ultimately resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resolution {
    /// The Viewer reported a sequence at-or-after this keyframe with no proven-loss PLI.
    Delivered,
    /// A PLI at-or-after this keyframe's sequence proved it did not repair the reference chain,
    /// or the pacer thread dropped it before it ever reached the wire.
    Lost,
    /// Neither delivery nor loss was confirmed before the caller-computed deadline passed.
    Expired,
    /// A newer keyframe was emitted before this one resolved, making it moot.
    Superseded,
}

/// Parameters for [`KeyframeArbiter::observe_request`] that vary per call site.
#[derive(Debug, Clone, Copy)]
pub struct RequestParams {
    pub now: Instant,
    /// The Viewer-reported sequence carried by this specific request, for [`KeyframeReason::Pli`]
    /// only (`ReceiverFeedbackDatagram.highest_frame_seq` when `request_keyframe` is set). Ignored
    /// for every other reason.
    pub pli_seq: Option<u32>,
    /// Current estimated inter-frame interval (e.g. `1s / max_fps`), used to deduplicate repeated
    /// proven-loss (C1) requests that land within one frame of each other -- this is what absorbs
    /// the 1-3 duplicate feedback datagrams the design doc's §3.3 C1 row calls out.
    pub frame_interval: Duration,
}

/// Outcome of [`KeyframeArbiter::observe_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestDecision {
    pub urgency: Urgency,
    /// `true` if this module, running the arbiter's rules, would have withheld the keyframe this
    /// request asked for. Shadow mode: this does not affect real `force_keyframe` behavior.
    pub would_suppress: bool,
}

#[derive(Debug, Clone, Copy)]
enum State {
    Idle,
    /// A request has been accepted (by the shadow rules) but no keyframe has been emitted for it
    /// yet. `level` is the highest urgency among the requests merged into this pending slot.
    Pending { level: Urgency },
    InFlight {
        seq: u32,
        bytes: u32,
        encoded_at: Instant,
        sent_done_at: Option<Instant>,
        deadline: Option<Instant>,
    },
}

/// Wraparound-safe "is `a` at-or-after `b`" for `u32` frame sequence numbers (see design doc §5:
/// at 60 fps this only matters after ~2.2 years of continuous sequence growth, but the comparison
/// is free to get right).
#[inline]
fn seq_at_or_after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < (1u32 << 31)
}

#[derive(Debug, Default, Clone)]
pub struct CountersSnapshot {
    pub requests_by_reason: HashMap<KeyframeReason, u64>,
    pub suppressed_by_reason: HashMap<KeyframeReason, u64>,
    pub resolutions: HashMap<Resolution, u64>,
    pub emitted_total: u64,
    pub emitted_bytes_total: u64,
}

#[derive(Debug, Default)]
struct Counters {
    requests_by_reason: HashMap<KeyframeReason, u64>,
    suppressed_by_reason: HashMap<KeyframeReason, u64>,
    resolutions: HashMap<Resolution, u64>,
    emitted_total: u64,
    emitted_bytes_total: u64,
}

impl Counters {
    fn snapshot(&self) -> CountersSnapshot {
        CountersSnapshot {
            requests_by_reason: self.requests_by_reason.clone(),
            suppressed_by_reason: self.suppressed_by_reason.clone(),
            resolutions: self.resolutions.clone(),
            emitted_total: self.emitted_total,
            emitted_bytes_total: self.emitted_bytes_total,
        }
    }
}

/// Fallback upper bound for a keyframe's deadline before `on_keyframe_sent` has reported real
/// `sent_done_at`/byte-count data (design doc §3.2: "`sent_done_at`还没上报时...截止时间从
/// `encoded_at`起算"). Matches the real deadline formula's own upper clamp, which the design doc
/// treats as an accepted worst case (§3 risk table: "全丢IDR加静态桌面的极端情况下意味着最多2s不
/// 恢复"), so a keyframe that is emitted but never even reaches the pacer's send-completion
/// callback (e.g. stuck behind other work, or dropped before `on_keyframe_sent` fires) cannot
/// hold a `Recovery`-class request or `poll_deadline` caller open forever.
const PENDING_SEND_DEADLINE_FALLBACK: Duration = Duration::from_millis(2000);

/// Deadline formula from the design doc §3.2, clamped to `[120ms, 2000ms]`.
fn compute_deadline(
    sent_done_at: Instant,
    bytes: u32,
    min_ack_rtt: Duration,
    delivery_rate_bytes_per_sec: u64,
    nack_budget: Duration,
) -> Instant {
    let rtt_floor = min_ack_rtt.max(Duration::from_millis(30));
    let rate = delivery_rate_bytes_per_sec.max(1);
    let transit_us = (u64::from(bytes) * 8 * 1_000_000 / rate).saturating_mul(3) / 2; // ×1.5
    let raw = rtt_floor + Duration::from_micros(transit_us) + nack_budget;
    let clamped = raw.clamp(Duration::from_millis(120), Duration::from_millis(2000));
    sent_done_at + clamped
}

/// Pure, single-threaded keyframe request arbiter. See module docs for the intended shadow-mode
/// usage; callers own their own synchronization (one `parking_lot::Mutex<KeyframeArbiter>` per
/// session, never nested with other locks -- design doc §3.1/§5).
#[derive(Debug)]
pub struct KeyframeArbiter {
    state: State,
    /// Sequence of the most recently *emitted* keyframe, for classifying PLI urgency (§2.2).
    last_emitted_seq: Option<u32>,
    /// The most recent resolution reached for `last_emitted_seq`, so a later PLI that proves loss
    /// can flip a tentative `Delivered` to `Lost` even after the keyframe left `InFlight` (§5 risk
    /// table: "只把...当作暂定送达...之后出现pli_seq>=S立即翻转成Lost").
    last_resolution: Option<(u32, Resolution)>,
    /// `(pli_seq, accepted_at)` of the last PLI-sourced proven-loss request this module accepted,
    /// for exact-duplicate suppression (see `observe_request`). Keyed on the exact reported
    /// sequence, not on time-since-the-in-flight-keyframe's-own-encode: the 1-3 redundant
    /// datagram/reliable copies of *one* feedback snapshot always carry the identical
    /// `highest_frame_seq`, while a later, genuinely new report (even one arriving only a few ms
    /// after the first, e.g. the Viewer's 120ms periodic re-check) carries a different sequence
    /// and must not be swallowed by an unrelated timer.
    last_proven_loss: Option<(u32, Instant)>,
    counters: Counters,
}

impl Default for KeyframeArbiter {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyframeArbiter {
    pub fn new() -> Self {
        Self {
            state: State::Idle,
            last_emitted_seq: None,
            last_resolution: None,
            last_proven_loss: None,
            counters: Counters::default(),
        }
    }

    /// Records a keyframe request from any source and returns what the shadow arbiter would have
    /// decided. Does not mutate any real `force_keyframe` state -- see module docs.
    pub fn observe_request(&mut self, reason: KeyframeReason, params: RequestParams) -> RequestDecision {
        *self.counters.requests_by_reason.entry(reason).or_insert(0) += 1;

        let urgency = if reason == KeyframeReason::Pli {
            match (params.pli_seq, self.last_emitted_seq) {
                // No keyframe has ever been emitted this session: nothing to be "stale" against.
                (Some(_), None) => Urgency::ProvenLoss,
                (Some(p), Some(s)) if seq_at_or_after(p, s) => Urgency::ProvenLoss,
                (Some(_), Some(_)) => Urgency::Advisory,
                (None, _) => Urgency::Advisory,
            }
        } else {
            reason.default_urgency()
        };

        // Exact-duplicate suppression for PLI-sourced proven-loss reports (design doc §3.3 C1:
        // "只做最小间隔合并...用来吸收1-3份数据报副本加可靠副本"). Must happen before the main
        // urgency dispatch below, and must return early on a match: a duplicate never touches
        // `self.state`, including never clobbering a currently in-flight keyframe's own tracking.
        if urgency == Urgency::ProvenLoss {
            if let (KeyframeReason::Pli, Some(p)) = (reason, params.pli_seq) {
                let is_duplicate = self.last_proven_loss.is_some_and(|(last_seq, last_at)| {
                    last_seq == p
                        && params.now.saturating_duration_since(last_at) < params.frame_interval
                });
                if is_duplicate {
                    *self.counters.suppressed_by_reason.entry(reason).or_insert(0) += 1;
                    return RequestDecision { urgency, would_suppress: true };
                }
                self.last_proven_loss = Some((p, params.now));
            }
        }

        let would_suppress = match urgency {
            Urgency::Structural => {
                // Never suppressed; any in-flight keyframe is already stale.
                if let State::InFlight { seq, .. } = self.state {
                    self.resolve(seq, Resolution::Superseded);
                }
                self.merge_pending(urgency);
                false
            }
            Urgency::ProvenLoss => {
                // Already deduplicated above. A genuine (non-duplicate) proven-loss report is
                // always accepted -- unlike C0, it does not by itself invalidate a currently
                // in-flight keyframe, it just independently asks for another one on top. Only
                // touch `self.state` when there is actually a Pending/Idle slot to merge into;
                // an active `InFlight` entry is left alone so it can still resolve on its own via
                // `on_feedback` / `on_keyframe_dropped` / `poll_deadline` (previously this branch
                // unconditionally called `merge_pending`, which silently discarded that in-flight
                // keyframe's own `seq`/`deadline` tracking without ever resolving it -- a real bug
                // caught by manually tracing the "accept while something unrelated is in flight"
                // case, not by the tests alone).
                if !matches!(self.state, State::InFlight { .. }) {
                    self.merge_pending(urgency);
                }
                false
            }
            Urgency::Recovery => match self.state {
                State::InFlight { .. } if !self.inflight_deadline_passed(params.now) => true,
                State::InFlight { seq, .. } => {
                    // The in-flight keyframe's own deadline (or the `PENDING_SEND_DEADLINE_FALLBACK`
                    // stand-in for it) has already passed. Resolve it to `Expired` right now
                    // instead of silently overwriting it via `merge_pending` below (same class of
                    // bug as the `ProvenLoss` fix above) -- this also means the `Expired` counter
                    // is never skipped just because nothing happened to call `poll_deadline`
                    // between the deadline passing and this request arriving.
                    self.resolve(seq, Resolution::Expired);
                    self.merge_pending(urgency);
                    false
                }
                _ => {
                    self.merge_pending(urgency);
                    false
                }
            },
            Urgency::Advisory => match self.state {
                State::InFlight { .. } => true,
                _ => {
                    self.merge_pending(urgency);
                    false
                }
            },
        };

        if would_suppress {
            *self.counters.suppressed_by_reason.entry(reason).or_insert(0) += 1;
        }
        RequestDecision { urgency, would_suppress }
    }

    fn merge_pending(&mut self, urgency: Urgency) {
        self.state = match self.state {
            State::Pending { level } => State::Pending { level: level.max(urgency) },
            State::Idle => State::Pending { level: urgency },
            // Only reached via the Structural branch above, which already resolved InFlight first.
            State::InFlight { .. } => State::Pending { level: urgency },
        };
    }

    /// Whether the in-flight keyframe (if any) should be considered past its deadline right now.
    /// Falls back to [`PENDING_SEND_DEADLINE_FALLBACK`] from `encoded_at` when `on_keyframe_sent`
    /// has not landed yet (see its doc comment). Returns `false` when nothing is in flight.
    fn inflight_deadline_passed(&self, now: Instant) -> bool {
        match self.state {
            State::InFlight { deadline: Some(dl), .. } => now >= dl,
            State::InFlight { deadline: None, encoded_at, .. } => {
                now.saturating_duration_since(encoded_at) >= PENDING_SEND_DEADLINE_FALLBACK
            }
            _ => false,
        }
    }

    /// Returns `true` if there is currently a pending or in-flight keyframe obligation (shadow
    /// equivalent of the real `force_keyframe` bit being set), for callers that want to log it.
    pub fn has_pending_or_inflight(&self) -> bool {
        !matches!(self.state, State::Idle)
    }

    /// The encoder produced a keyframe. Call this for every emitted keyframe regardless of why it
    /// happened (including encoder-internal/periodic-GOP IDRs this module never saw a request
    /// for, per design doc §3.1: "不管IDR是哪个来源触发的...只要is_keyframe就上报").
    pub fn on_keyframe_emitted(&mut self, now: Instant, seq: u32, bytes: u32) {
        if let State::InFlight { seq: old_seq, .. } = self.state {
            self.resolve(old_seq, Resolution::Superseded);
        }
        self.last_emitted_seq = Some(seq);
        self.counters.emitted_total += 1;
        self.counters.emitted_bytes_total += u64::from(bytes);
        self.state = State::InFlight {
            seq,
            bytes,
            encoded_at: now,
            sent_done_at: None,
            deadline: None,
        };
    }

    /// The pacer thread finished writing this keyframe's shards to the wire. Computes the
    /// fallback deadline from the design doc §3.2 formula.
    pub fn on_keyframe_sent(
        &mut self,
        now: Instant,
        seq: u32,
        min_ack_rtt: Duration,
        delivery_rate_bytes_per_sec: u64,
        nack_budget: Duration,
    ) {
        if let State::InFlight { seq: s, bytes, sent_done_at, deadline, .. } = &mut self.state {
            if *s == seq {
                *sent_done_at = Some(now);
                *deadline = Some(compute_deadline(
                    now,
                    *bytes,
                    min_ack_rtt,
                    delivery_rate_bytes_per_sec,
                    nack_budget,
                ));
            }
        }
    }

    /// The pacer thread dropped this keyframe before it ever reached the wire.
    pub fn on_keyframe_dropped(&mut self, seq: u32) {
        self.resolve(seq, Resolution::Lost);
    }

    /// Every feedback datagram/message, whether or not it carries a PLI, advances delivery
    /// knowledge and must be observed (design doc §3.1): a plain ACK can prove delivery just as
    /// well as a PLI can prove loss.
    ///
    /// `pli_seq` is `Some` only when this specific feedback carried `request_keyframe` -- callers
    /// must keep this separate from the batch's merged max ACK sequence (this is the presenter.rs
    /// L3 fix the design doc calls for in §3.4: "批量合并分别保留 PLI 序号").
    pub fn on_feedback(&mut self, highest_seq: u32, pli_seq: Option<u32>) -> Option<Resolution> {
        let mut result = None;
        if let State::InFlight { seq, .. } = self.state {
            if let Some(p) = pli_seq {
                if seq_at_or_after(p, seq) {
                    self.resolve(seq, Resolution::Lost);
                    return Some(Resolution::Lost);
                }
            }
            if seq_at_or_after(highest_seq, seq) {
                self.resolve(seq, Resolution::Delivered);
                result = Some(Resolution::Delivered);
            }
        } else if let (Some(p), Some((last_seq, Resolution::Delivered))) =
            (pli_seq, self.last_resolution)
        {
            // A tentative Delivered verdict reached earlier (we already left `InFlight`) turns out
            // to have been wrong: a PLI at-or-after that sequence proves it, after all, did not
            // repair the reference chain.
            if seq_at_or_after(p, last_seq) {
                self.last_resolution = Some((last_seq, Resolution::Lost));
                *self.counters.resolutions.entry(Resolution::Lost).or_insert(0) += 1;
                result = Some(Resolution::Lost);
            }
        }
        result
    }

    /// Call periodically (e.g. once per `ctrl_task` tick) so a keyframe that was never confirmed
    /// delivered *or* lost (full loss with no further frames, per design doc §2.2) still resolves
    /// once its deadline passes.
    pub fn poll_deadline(&mut self, now: Instant) -> Option<Resolution> {
        if let State::InFlight { seq, .. } = self.state {
            if self.inflight_deadline_passed(now) {
                self.resolve(seq, Resolution::Expired);
                return Some(Resolution::Expired);
            }
        }
        None
    }

    fn resolve(&mut self, seq: u32, resolution: Resolution) {
        self.last_resolution = Some((seq, resolution));
        *self.counters.resolutions.entry(resolution).or_insert(0) += 1;
        self.state = State::Idle;
    }

    pub fn counters(&self) -> CountersSnapshot {
        self.counters.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(now: Instant, pli_seq: Option<u32>) -> RequestParams {
        RequestParams { now, pli_seq, frame_interval: Duration::from_millis(16) }
    }

    #[test]
    fn stale_pli_suppressed_until_deadline_then_accepted_once() {
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        // A real PLI (no prior keyframe this session) is always proven-loss and accepted.
        let d = a.observe_request(KeyframeReason::Pli, params(t0, Some(100)));
        assert!(!d.would_suppress);
        assert_eq!(d.urgency, Urgency::ProvenLoss);

        a.on_keyframe_emitted(t0, 100, 300_000);
        a.on_keyframe_sent(t0, 100, Duration::from_millis(60), 6_000_000, Duration::from_millis(120));

        // Stale PLIs (seq < 100) arriving while 100 is in flight: suppressed.
        for i in 1..=3u32 {
            let t = t0 + Duration::from_millis(100 * i64::from(i) as u64 / 1);
            let d = a.observe_request(KeyframeReason::Pli, params(t, Some(50 + i)));
            assert!(d.would_suppress, "stale PLI #{i} should be suppressed");
            assert_eq!(d.urgency, Urgency::Advisory);
        }

        // After the deadline passes with no resolution, the next stale PLI is accepted exactly
        // once (poll_deadline resolves the old one as Expired first, matching real ctrl_task
        // calling poll_deadline before processing the next feedback).
        let past_deadline = t0 + Duration::from_millis(2500);
        assert_eq!(a.poll_deadline(past_deadline), Some(Resolution::Expired));
        let d = a.observe_request(KeyframeReason::Pli, params(past_deadline, Some(55)));
        assert!(!d.would_suppress);
    }

    #[test]
    fn pli_at_or_after_inflight_seq_is_proven_loss_and_accepted() {
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        a.observe_request(KeyframeReason::Pli, params(t0, Some(10)));
        a.on_keyframe_emitted(t0, 10, 300_000);
        a.on_keyframe_sent(t0, 10, Duration::from_millis(60), 6_000_000, Duration::from_millis(120));

        // A PLI reporting a sequence >= 10, carrying a sequence different from the last accepted
        // one (so it is not an exact duplicate), proves 10 did not repair the chain: accepted
        // regardless of how soon after the encode it arrives.
        let d = a.observe_request(
            KeyframeReason::Pli,
            params(t0 + Duration::from_millis(5), Some(12)),
        );
        assert!(!d.would_suppress);
        assert_eq!(d.urgency, Urgency::ProvenLoss);
    }

    #[test]
    fn accepted_proven_loss_does_not_clobber_an_unrelated_in_flight_keyframes_own_tracking() {
        // Regression test for a real bug caught by manually tracing this module before trusting
        // the rest of the test suite: an accepted (non-duplicate) `ProvenLoss` request used to
        // unconditionally call `merge_pending`, which silently overwrote `self.state` out from
        // under a currently in-flight keyframe -- discarding its `seq`/`deadline` without ever
        // resolving it, so a later feedback for that keyframe would silently do nothing and its
        // fate would never be counted.
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        a.on_keyframe_emitted(t0, 5, 300_000);
        a.on_keyframe_sent(t0, 5, Duration::from_millis(60), 6_000_000, Duration::from_millis(120));

        // A fresh (non-duplicate) proven-loss PLI arrives well outside the dedup window, while 5
        // is still in flight and nowhere near its own deadline.
        let d = a.observe_request(
            KeyframeReason::Pli,
            params(t0 + Duration::from_millis(500), Some(6)),
        );
        assert!(!d.would_suppress);

        // Keyframe 5's own tracking must still be intact: a later feedback for it still resolves.
        let outcome = a.on_feedback(6, None);
        assert_eq!(
            outcome,
            Some(Resolution::Delivered),
            "keyframe 5 must still be resolvable after an unrelated accepted request"
        );
    }

    #[test]
    fn duplicate_feedback_copies_within_one_frame_interval_collapse_to_one_accept() {
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        let first = a.observe_request(KeyframeReason::Pli, params(t0, Some(1)));
        assert!(!first.would_suppress);
        a.on_keyframe_emitted(t0, 1, 300_000);

        // 3 copies of the *same* feedback report (identical reported sequence) arriving within
        // one frame interval of each other: only the first is new evidence and gets accepted, the
        // rest are exact-duplicate copies of it and get suppressed -- not three more accepts.
        let suppressed: Vec<bool> = [2u64, 4, 6]
            .into_iter()
            .map(|dt_ms| {
                a.observe_request(KeyframeReason::Pli, params(t0 + Duration::from_millis(dt_ms), Some(2)))
                    .would_suppress
            })
            .collect();
        assert_eq!(
            suppressed,
            vec![false, true, true],
            "only the first of 3 identical-sequence copies should be a fresh accept"
        );
    }

    #[test]
    fn structural_request_always_accepted_and_invalidates_in_flight() {
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        a.observe_request(KeyframeReason::Pli, params(t0, Some(1)));
        a.on_keyframe_emitted(t0, 1, 300_000);
        a.on_keyframe_sent(t0, 1, Duration::from_millis(30), 6_000_000, Duration::from_millis(60));

        let d = a.observe_request(
            KeyframeReason::CaptureEpoch,
            params(t0 + Duration::from_millis(1), None),
        );
        assert!(!d.would_suppress);
        assert_eq!(d.urgency, Urgency::Structural);
        let snap = a.counters();
        assert_eq!(snap.resolutions.get(&Resolution::Superseded), Some(&1));
    }

    #[test]
    fn plain_ack_without_pli_resolves_delivery() {
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        a.observe_request(KeyframeReason::Pli, params(t0, Some(1)));
        a.on_keyframe_emitted(t0, 5, 300_000);
        a.on_keyframe_sent(t0, 5, Duration::from_millis(30), 6_000_000, Duration::from_millis(60));

        // A plain periodic feedback with highest_seq >= 5 and no PLI: tentatively Delivered.
        let outcome = a.on_feedback(6, None);
        assert_eq!(outcome, Some(Resolution::Delivered));
        assert!(!a.has_pending_or_inflight());
    }

    #[test]
    fn late_pli_flips_tentative_delivery_to_lost() {
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        a.on_keyframe_emitted(t0, 5, 300_000);
        a.on_keyframe_sent(t0, 5, Duration::from_millis(30), 6_000_000, Duration::from_millis(60));
        assert_eq!(a.on_feedback(6, None), Some(Resolution::Delivered));

        // A later feedback proves seq 5 actually never repaired the chain after all.
        let flipped = a.on_feedback(6, Some(6));
        assert_eq!(flipped, Some(Resolution::Lost));
    }

    #[test]
    fn recovery_request_holds_until_deadline_then_accepts() {
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        a.observe_request(KeyframeReason::CaptureEpoch, params(t0, None));
        a.on_keyframe_emitted(t0, 1, 300_000);
        a.on_keyframe_sent(t0, 1, Duration::from_millis(30), 6_000_000, Duration::from_millis(60));

        let held = a.observe_request(
            KeyframeReason::StallRecovery,
            params(t0 + Duration::from_millis(50), None),
        );
        assert!(held.would_suppress);

        let past_deadline = t0 + Duration::from_millis(2500);
        a.poll_deadline(past_deadline);
        let accepted = a.observe_request(KeyframeReason::StallRecovery, params(past_deadline, None));
        assert!(!accepted.would_suppress);
    }

    #[test]
    fn recovery_request_self_expires_an_overdue_in_flight_keyframe_without_poll_deadline() {
        // Same scenario as `recovery_request_holds_until_deadline_then_accepts`, but without ever
        // calling `poll_deadline` first -- regression test for the matching bug fixed alongside
        // the `ProvenLoss` one: this used to silently overwrite the overdue in-flight keyframe's
        // tracking via `merge_pending` instead of resolving it, so the `Expired` counter was only
        // ever incremented if something else happened to call `poll_deadline` at the right time.
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        a.on_keyframe_emitted(t0, 1, 300_000);
        a.on_keyframe_sent(t0, 1, Duration::from_millis(30), 6_000_000, Duration::from_millis(60));

        let past_deadline = t0 + Duration::from_millis(2500);
        let accepted = a.observe_request(KeyframeReason::StallRecovery, params(past_deadline, None));
        assert!(!accepted.would_suppress);
        assert_eq!(a.counters().resolutions.get(&Resolution::Expired), Some(&1));
    }

    #[test]
    fn recovery_request_falls_back_to_encoded_at_when_never_sent() {
        // `on_keyframe_sent` never runs (e.g. the pacer never got to it), so `deadline` stays
        // `None`; `PENDING_SEND_DEADLINE_FALLBACK` must still eventually let a `Recovery` request
        // through instead of holding forever.
        let mut a = KeyframeArbiter::new();
        let t0 = Instant::now();
        a.on_keyframe_emitted(t0, 1, 300_000);

        let still_held = a.observe_request(
            KeyframeReason::StallRecovery,
            params(t0 + Duration::from_millis(500), None),
        );
        assert!(still_held.would_suppress);

        let after_fallback = a.observe_request(
            KeyframeReason::StallRecovery,
            params(t0 + PENDING_SEND_DEADLINE_FALLBACK + Duration::from_millis(1), None),
        );
        assert!(!after_fallback.would_suppress);
    }

    #[test]
    fn wraparound_safe_sequence_comparison() {
        assert!(seq_at_or_after(5, u32::MAX - 2));
        assert!(!seq_at_or_after(u32::MAX - 2, 5));
        assert!(seq_at_or_after(10, 10));
    }
}
