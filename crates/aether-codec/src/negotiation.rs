//! Closed-loop dual-end codec probing, hardware warm-up/fault isolation, transient Host
//! self-healing, and monotonic degradation state machine:
//! `Tier 0: HevcHardware` -> `Tier 1: AvcHardware` -> `Tier 2: OpenH264Software`.
//!
//! Guarantees:
//! 1. **Never Black-Screens (`永不黑屏优先`)**: Both `Auto` and manual `Hevc`/`H264` preferences
//!    automatically step down along the DAG whenever data-plane probing proves a tier broken
//!    (repeated hard IDR decode errors, poisoned zero-filled green surfaces, 12-packet silent
//!    hardware stalls, or >850 ms probe timeout after packets arrive without a decoded frame),
//!    surfacing an explicit HUD badge and warning toast.
//! 2. **Warm-Up vs. Hard-Fault Isolation (No Ping-Pong Teardown)**: Initial DPB buffering (`Ok(None)`
//!    before frame #1 on synchronous MFT / SPS reorder streams) is never misclassified as a dead
//!    decoder; P-frames are allowed through to flush the DPB, and hardware backend failover is
//!    strictly one-way (`Vendor Direct -> MF-DXVA`, never `MF <-> Vendor` ping-pong).
//! 3. **Transient Host Self-Healing (`瞬态自愈保硬编`)**: Temporary Host DXGI interruptions (UAC
//!    secure desktop, lock screen, virtual display mode switches, or 2 s cooldowns) bridge
//!    seamlessly without latching the session to `OpenH264Software`, automatically resuming
//!    hardware H.265/H.264 (`AMF` / `NVENC` / `oneVPL`) as soon as the desktop GPU surface recovers.
//! 4. **CABAC Trap Elimination & 1080p Software Ceiling (`保流畅跟手优先`)**: Stepping down to
//!    `OpenH264Software` signals the Host to emit Constrained-Baseline CAVLC clamped to `<= 1080p`
//!    (aspect ratio preserved, physical/virtual desktop untouched) for 30-60 FPS CPU responsiveness.

use crate::{CodecPreference, VideoCodec};
use std::time::{Duration, Instant};

/// Stream output ceiling applied when running on the `OpenH264` CPU fallback tier so 2K/4K
/// desktops stay responsive at 30-60 FPS instead of dropping to 10-15 FPS or hitting OpenH264's
/// 36,864-macroblock frame limit.
pub const OPENH264_FALLBACK_MAX_DIMS: (u32, u32) = (1920, 1080);

/// Maximum wait after undecoded packets/keyframes arrive for a hardware tier before automatically
/// stepping down to the next tier. Sized to 1100 ms (paired with `>=3` keyframes or `>=36` packets)
/// so cold GPU wake + initial window resize complete cleanly without stalling the user for 2.5 s.
pub const CODEC_PROBE_TIMEOUT: Duration = Duration::from_millis(1_100);

/// Maximum consecutive packets accepted by a hardware decoder with `0` output surfaces before
/// declaring a silent hardware stall.
pub const HW_DECODE_MAX_EMPTY_STREAK: u8 = 12;

/// Number of consecutive full hardware-encoder open failure cycles on the same D3D11 device
/// generation before declaring hardware encoding permanently unavailable on that adapter.
pub const HOST_HW_MAX_OPEN_FAILURES: u8 = 3;

/// Monotonic 4-tier codec negotiation ladder (`Av1Hardware < HevcHardware < AvcHardware < OpenH264Software`).
///
/// Wire tags preserve full backward compatibility with v0.2.153 peers:
/// `0 = HevcHardware`, `1 = AvcHardware`, `2 = OpenH264Software`, `3 = Av1Hardware`
/// (only negotiated when both peers advertise `CAP_AV1_CODEC`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecTier {
    /// Tier 1 (default high-efficiency): Hardware H.265 / HEVC encode + decode.
    HevcHardware = 0,
    /// Tier 2: Hardware H.264 / AVC (High/Main) encode + decode.
    AvcHardware = 1,
    /// Tier 3: Cisco OpenH264 Constrained-Baseline (CAVLC) encode/decode clamped to <= 1080p.
    OpenH264Software = 2,
    /// Tier 0 (next-gen highest efficiency): Hardware AV1 encode + decode.
    Av1Hardware = 3,
}

impl CodecTier {
    /// Monotonic degradation rank (`0` = highest efficiency, `3` = safest software fallback).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Av1Hardware => 0,
            Self::HevcHardware => 1,
            Self::AvcHardware => 2,
            Self::OpenH264Software => 3,
        }
    }

    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::HevcHardware,
            1 => Self::AvcHardware,
            3 => Self::Av1Hardware,
            _ => Self::OpenH264Software,
        }
    }

    pub const fn uses_av1(self) -> bool {
        matches!(self, Self::Av1Hardware)
    }

    pub const fn uses_hevc(self) -> bool {
        matches!(self, Self::HevcHardware)
    }

    pub const fn forces_openh264(self) -> bool {
        matches!(self, Self::OpenH264Software)
    }

    pub const fn clamps_to_1080p(self) -> bool {
        matches!(self, Self::OpenH264Software)
    }

    pub const fn next_lower(self) -> Option<Self> {
        match self {
            Self::Av1Hardware => Some(Self::HevcHardware),
            Self::HevcHardware => Some(Self::AvcHardware),
            Self::AvcHardware => Some(Self::OpenH264Software),
            Self::OpenH264Software => None,
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Av1Hardware => "AV1硬解",
            Self::HevcHardware => "HEVC硬解",
            Self::AvcHardware => "H.264硬解",
            Self::OpenH264Software => "OpenH264软兜底(1080P)",
        }
    }
}

impl PartialOrd for CodecTier {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CodecTier {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

/// Weak-network recovery action selected between gradual Intra-Refresh wave vs. full IDR spike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakNetRecoveryAction {
    /// Link is clean or recovery cooldown is still active; no extra refresh needed.
    None,
    /// Spread intra macroblocks/CTUs across `wave_frames` consecutive P-frames to heal minor
    /// packet loss without triggering a 10x IDR bitrate spike on Wi-Fi/WAN links.
    IntraRefresh { wave_frames: u16 },
    /// Decoder has lost reference state or loss is extreme (`> 35%`); emit a full IDR keyframe.
    FullIdr,
}

/// Pure deterministic weak-network recovery policy shared by Viewer feedback and headless tests.
pub fn decide_weak_net_recovery(
    loss_rate_permille: u16,
    decoder_awaiting_keyframe: bool,
    peer_supports_intra_refresh: bool,
    frames_since_last_refresh: u32,
) -> WeakNetRecoveryAction {
    if decoder_awaiting_keyframe {
        return WeakNetRecoveryAction::FullIdr;
    }
    if loss_rate_permille > 350 {
        return WeakNetRecoveryAction::FullIdr;
    }
    if peer_supports_intra_refresh
        && (15..=350).contains(&loss_rate_permille)
        && frames_since_last_refresh >= 15
    {
        let wave_frames = if loss_rate_permille >= 150 {
            8
        } else if loss_rate_permille >= 60 {
            10
        } else {
            15
        };
        return WeakNetRecoveryAction::IntraRefresh { wave_frames };
    }
    WeakNetRecoveryAction::None
}

/// Clamps `(max_w, max_h)` to [`OPENH264_FALLBACK_MAX_DIMS`] when `tier` is [`CodecTier::OpenH264Software`].
pub fn clamp_max_dims_for_tier(max_w: u32, max_h: u32, tier: CodecTier) -> (u32, u32) {
    if tier.clamps_to_1080p() {
        (
            max_w.min(OPENH264_FALLBACK_MAX_DIMS.0).max(2),
            max_h.min(OPENH264_FALLBACK_MAX_DIMS.1).max(2),
        )
    } else {
        (max_w, max_h)
    }
}

/// Classification of an `Ok(None)` return from a hardware decoder backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwDecodeEmptyOutcome {
    /// Decoder accepted the packet during initial DPB warm-up (`emitted_any == false`); keep
    /// `awaiting_keyframe = false` so subsequent P-frames enter the decoder and flush frame #1.
    WarmupBuffering,
    /// Decoder had already emitted frames earlier; `Ok(None)` indicates a corrupted/dropped access
    /// unit in steady state, so request a fresh IDR without destroying the hardware decoder.
    SteadyPacketDropped,
    /// Decoder accepted [`HW_DECODE_MAX_EMPTY_STREAK`] consecutive packets with 0 output surfaces.
    SilentStallFault,
}

/// Per-codec hardware decoder slot health tracker (decouples normal DPB warm-up from hard faults
/// and enforces strictly one-way `Vendor Direct -> MF-DXVA` failover without ping-pong teardown).
#[derive(Debug, Clone, Default)]
pub struct HwDecodeSlotTracker {
    emitted_any: bool,
    empty_streak: u8,
    empty_keyframes: u8,
    hard_idr_errors: u8,
    on_secondary_backend: bool,
    tried_backends_mask: u8,
    active_backend_bit: u8,
}

impl HwDecodeSlotTracker {
    pub fn on_stream_reset(&mut self) {
        // Only reset `empty_streak` if this backend previously proved healthy (`emitted_any`);
        // preserving `empty_keyframes` across pre-first-frame window resizes prevents a broken
        // primary decoder from resetting its stall counter on resize and bypassing GPU failover!
        if self.emitted_any {
            self.emitted_any = false;
            self.empty_streak = 0;
            self.empty_keyframes = 0;
        }
    }

    pub fn on_frame_emitted(&mut self) {
        self.emitted_any = true;
        self.empty_streak = 0;
        self.empty_keyframes = 0;
        self.hard_idr_errors = 0;
    }

    pub fn on_empty_output_packet(&mut self, is_keyframe: bool) -> HwDecodeEmptyOutcome {
        self.empty_streak = self.empty_streak.saturating_add(1);
        if is_keyframe && !self.emitted_any {
            self.empty_keyframes = self.empty_keyframes.saturating_add(1);
        }
        if self.empty_streak >= HW_DECODE_MAX_EMPTY_STREAK
            || (!self.emitted_any && self.empty_keyframes >= 3)
        {
            HwDecodeEmptyOutcome::SilentStallFault
        } else if !self.emitted_any {
            HwDecodeEmptyOutcome::WarmupBuffering
        } else {
            HwDecodeEmptyOutcome::SteadyPacketDropped
        }
    }

    pub fn on_empty_output(&mut self) -> HwDecodeEmptyOutcome {
        self.on_empty_output_packet(false)
    }

    pub fn record_backend_opened(&mut self, bit: u8) {
        self.tried_backends_mask |= bit;
        self.active_backend_bit = bit;
    }

    pub fn tried_backends_mask(&self) -> u8 {
        self.tried_backends_mask
    }

    pub fn can_failover_to_secondary(&self) -> bool {
        !self.on_secondary_backend
    }

    pub fn mark_switched_to_secondary(&mut self) {
        self.on_secondary_backend = true;
        self.emitted_any = false;
        self.empty_streak = 0;
        self.empty_keyframes = 0;
    }

    pub fn note_backend_failover(&mut self, bit: u8) {
        self.tried_backends_mask |= bit;
        self.active_backend_bit = bit;
        self.emitted_any = false;
        self.empty_streak = 0;
        self.empty_keyframes = 0;
    }

    /// Prepares a clean destroy-and-reopen cycle on single-GPU systems (e.g. AMD RX 480 / Ryzen APU
    /// without paid Microsoft Store HEVC MFT, or single Intel/NVIDIA GPU) where no untried
    /// secondary HEVC hardware backend exists: clears `active_backend_bit` from `tried_backends_mask`
    /// and resets warm-up counters while preserving `hard_idr_errors`, so the recovery IDR creates
    /// a fresh hardware decoder session instead of feeding a wedged instance.
    pub fn prepare_clean_primary_reopen(&mut self) {
        if self.active_backend_bit != 0 {
            self.tried_backends_mask &= !self.active_backend_bit;
        } else {
            self.tried_backends_mask = 0;
        }
        self.emitted_any = false;
        self.empty_streak = 0;
        self.empty_keyframes = 0;
    }

    /// Resets backend exclusion & health counters when a healthy decoder is intentionally
    /// dropped to save memory (mid-session codec switch or idle pause teardown), so the next
    /// IDR keyframe can reopen the exact same healthy vendor backend (AMF/VPL/NVDEC/DXVA)
    /// instead of skipping it via a stale `tried_backends_mask` bit.
    pub fn reset_for_reopen(&mut self) {
        *self = Self::default();
    }

    /// Records a genuine hardware decode fault (driver error, Studio-Zero green-screen canary, or
    /// 12-packet silent stall). Returns `true` when this codec's hardware tier must be retired.
    pub fn on_hard_fault(&mut self, counts_toward_tier_retire: bool) -> bool {
        self.empty_streak = 0;
        if counts_toward_tier_retire {
            self.hard_idr_errors = self.hard_idr_errors.saturating_add(1);
            let retire_threshold = if self.on_secondary_backend { 2 } else { 3 };
            self.hard_idr_errors >= retire_threshold
        } else {
            false
        }
    }
}

/// Host-side hardware encoder health tracker enforcing transient self-healing (`瞬态自愈保硬编`):
/// UAC prompts, lock screens, virtual display mode switches, and single-frame resets never weld
/// the session to `OpenH264Software`; permanent downgrade is reported only when the adapter is a
/// software rasterizer, hardware encoding is disabled, or all hardware backends fail across
/// [`HOST_HW_MAX_OPEN_FAILURES`] consecutive open cycles on the same D3D11 device generation.
#[derive(Debug, Clone, Default)]
pub struct HostHwHealthTracker {
    open_failure_cycles: u8,
    permanently_unavailable: bool,
}

impl HostHwHealthTracker {
    pub fn on_device_rebuilt(&mut self, hw_allowed: bool, is_software_adapter: bool) {
        self.open_failure_cycles = 0;
        self.permanently_unavailable = !hw_allowed || is_software_adapter;
    }

    pub fn on_hw_packet_emitted(&mut self) {
        self.open_failure_cycles = 0;
        self.permanently_unavailable = false;
    }

    pub fn on_all_hw_backends_failed(&mut self) {
        self.open_failure_cycles = self.open_failure_cycles.saturating_add(1);
        if self.open_failure_cycles >= HOST_HW_MAX_OPEN_FAILURES {
            self.permanently_unavailable = true;
        }
    }

    pub fn is_permanently_unavailable(&self) -> bool {
        self.permanently_unavailable
    }

    /// Returns a permanent tier floor ONLY when hardware encoding (or HEVC specifically) is
    /// genuinely unavailable — returning `None` during transient UAC/GDI/cooldown bridges so the
    /// Host automatically self-heals back to hardware H.265/H.264 upon desktop recovery.
    pub fn permanent_tier_floor(
        &self,
        force_openh264: bool,
        hw_allowed: bool,
        hevc_requested: bool,
        hevc_failed: bool,
    ) -> Option<CodecTier> {
        if force_openh264 || !hw_allowed || self.permanently_unavailable {
            Some(CodecTier::OpenH264Software)
        } else if hevc_requested && hevc_failed {
            Some(CodecTier::AvcHardware)
        } else {
            None
        }
    }
}

/// Transition emitted whenever [`CodecNegotiator`] steps down to a safer codec tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierDegradeTransition {
    pub from: CodecTier,
    pub to: CodecTier,
    /// True when the transition was reported by the Host (`ReportActiveCodecTier`) rather than
    /// initiated by a Viewer-side decoder failure (prevents echoing `RequestCodecTier` back to Host).
    pub from_host: bool,
    /// Concise persistent badge shown on HUD line 2 so testers immediately see a downgrade happened.
    pub hud_badge: String,
    /// Prominent HUD toast explanation shown for 6 seconds upon transition.
    pub hud_alert: String,
    /// Wire reason string sent to peer.
    pub wire_reason: String,
}

/// Viewer-side closed-loop probing & monotonic codec degradation tracker.
#[derive(Debug, Clone)]
pub struct CodecNegotiator {
    initial_requested: CodecTier,
    active_tier: CodecTier,
    hud_badge: Option<String>,
    keyframes_in_tier: u32,
    packets_in_tier: u32,
    decoded_in_tier: u32,
    probe_started_at: Option<Instant>,
}

impl CodecNegotiator {
    /// Initializes the negotiator from user preference and local hardware probe availability
    /// (legacy 3-tier entrypoint assuming AV1 is not selected).
    pub fn from_capabilities(
        pref: CodecPreference,
        hevc_hw_available: bool,
        hw_decode_allowed: bool,
    ) -> (Self, Option<String>) {
        Self::from_capabilities_with_av1(pref, false, hevc_hw_available, hw_decode_allowed)
    }

    /// Initializes the 4-tier negotiator (`AV1 -> HEVC -> H.264 -> OpenH264`) from user preference
    /// and local hardware decoder probes.
    pub fn from_capabilities_with_av1(
        pref: CodecPreference,
        av1_hw_available: bool,
        hevc_hw_available: bool,
        hw_decode_allowed: bool,
    ) -> (Self, Option<String>) {
        let desired = match pref {
            CodecPreference::Av1 => CodecTier::Av1Hardware,
            CodecPreference::Auto | CodecPreference::Hevc => CodecTier::HevcHardware,
            CodecPreference::H264 => CodecTier::AvcHardware,
        };

        if !hw_decode_allowed {
            let badge = if matches!(desired, CodecTier::Av1Hardware | CodecTier::HevcHardware) {
                Some("已降级OpenH264·1080P".to_string())
            } else {
                Some("OpenH264·1080P兜底".to_string())
            };
            let note = Some("硬解已关闭，已自动切换至 OpenH264 (1080P 流畅兜底)".to_string());
            return (
                Self {
                    initial_requested: desired,
                    active_tier: CodecTier::OpenH264Software,
                    hud_badge: badge,
                    keyframes_in_tier: 0,
                    packets_in_tier: 0,
                    decoded_in_tier: 0,
                    probe_started_at: None,
                },
                note,
            );
        }

        if desired == CodecTier::Av1Hardware && !av1_hw_available {
            if hevc_hw_available {
                return (
                    Self {
                        initial_requested: desired,
                        active_tier: CodecTier::HevcHardware,
                        hud_badge: Some("AV1→HEVC降级".to_string()),
                        keyframes_in_tier: 0,
                        packets_in_tier: 0,
                        decoded_in_tier: 0,
                        probe_started_at: None,
                    },
                    Some("本机无可用 AV1 硬解，已自动协商为 HEVC 硬解".to_string()),
                );
            }
            return (
                Self {
                    initial_requested: desired,
                    active_tier: CodecTier::AvcHardware,
                    hud_badge: Some("AV1→H.264降级".to_string()),
                    keyframes_in_tier: 0,
                    packets_in_tier: 0,
                    decoded_in_tier: 0,
                    probe_started_at: None,
                },
                Some("本机无可用 AV1/HEVC 硬解，已自动协商为 H.264 硬解".to_string()),
            );
        }

        if desired == CodecTier::HevcHardware && !hevc_hw_available {
            let badge = if pref == CodecPreference::Hevc {
                Some("HEVC→H.264降级".to_string())
            } else {
                None
            };
            let note = Some("本机无可用 HEVC 硬解，已自动协商为 H.264 硬解".to_string());
            return (
                Self {
                    initial_requested: desired,
                    active_tier: CodecTier::AvcHardware,
                    hud_badge: badge,
                    keyframes_in_tier: 0,
                    packets_in_tier: 0,
                    decoded_in_tier: 0,
                    probe_started_at: None,
                },
                note,
            );
        }

        (
            Self {
                initial_requested: desired,
                active_tier: desired,
                hud_badge: None,
                keyframes_in_tier: 0,
                packets_in_tier: 0,
                decoded_in_tier: 0,
                probe_started_at: None,
            },
            None,
        )
    }

    pub fn active_tier(&self) -> CodecTier {
        self.active_tier
    }

    pub fn initial_requested(&self) -> CodecTier {
        self.initial_requested
    }

    pub fn hud_badge(&self) -> Option<&str> {
        self.hud_badge.as_deref()
    }

    fn reset_probe_counters(&mut self) {
        self.keyframes_in_tier = 0;
        self.packets_in_tier = 0;
        self.decoded_in_tier = 0;
        self.probe_started_at = None;
    }

    /// Records that a video frame in the active codec tier was decoded and verified non-poisoned.
    pub fn on_frame_decoded(&mut self, packet_codec: Option<VideoCodec>) {
        if let Some(c) = packet_codec {
            // Ignore late/in-flight packets from a codec that doesn't match the tier we're probing.
            let expected = match self.active_tier {
                CodecTier::Av1Hardware => VideoCodec::Av1,
                CodecTier::HevcHardware => VideoCodec::Hevc,
                CodecTier::AvcHardware | CodecTier::OpenH264Software => VideoCodec::H264,
            };
            if c != expected {
                return;
            }
        }
        self.decoded_in_tier = self.decoded_in_tier.saturating_add(1);
        self.probe_started_at = None;
    }

    /// Records an incoming AV1/H.265/H.264 packet attempt before or after decode and triggers probe
    /// timeout degradation if hardware silently swallows keyframes/packets without producing images.
    pub fn on_packet_observed(
        &mut self,
        codec: VideoCodec,
        is_keyframe: bool,
        yuv444_active: bool,
        now: Instant,
    ) -> Option<TierDegradeTransition> {
        if yuv444_active || self.active_tier == CodecTier::OpenH264Software {
            return None;
        }
        let matches_tier = match self.active_tier {
            CodecTier::Av1Hardware => codec == VideoCodec::Av1,
            CodecTier::HevcHardware => codec == VideoCodec::Hevc,
            CodecTier::AvcHardware => codec == VideoCodec::H264,
            CodecTier::OpenH264Software => false,
        };
        if !matches_tier {
            return None;
        }
        self.packets_in_tier = self.packets_in_tier.saturating_add(1);
        if is_keyframe {
            self.keyframes_in_tier = self.keyframes_in_tier.saturating_add(1);
        }
        if self.decoded_in_tier == 0 {
            let _ = *self.probe_started_at.get_or_insert(now);
            return self.poll_probe_timeout(yuv444_active, now);
        }
        None
    }

    /// Periodic 10ms timer check ensuring the 850ms first-frame probe timeout fires even if
    /// multiple keyframes arrived within <200ms on a LAN and the sender then paused for ACKs.
    pub fn poll_probe_timeout(
        &mut self,
        yuv444_active: bool,
        now: Instant,
    ) -> Option<TierDegradeTransition> {
        if yuv444_active
            || self.active_tier == CodecTier::OpenH264Software
            || self.decoded_in_tier > 0
        {
            return None;
        }
        let started = self.probe_started_at?;
        let elapsed = now.saturating_duration_since(started);
        if elapsed >= CODEC_PROBE_TIMEOUT
            && (self.keyframes_in_tier >= 3 || self.packets_in_tier >= 36)
        {
            let codec_lbl = match self.active_tier {
                CodecTier::Av1Hardware => VideoCodec::Av1.label(),
                CodecTier::HevcHardware => VideoCodec::Hevc.label(),
                CodecTier::AvcHardware | CodecTier::OpenH264Software => VideoCodec::H264.label(),
            };
            let next = self.active_tier.next_lower()?;
            return self.apply_degrade(
                next,
                &format!("{codec_lbl} 首帧探测超时({}ms不出图)", elapsed.as_millis()),
                false,
            );
        }
        None
    }

    /// Immediately degrades past `failed_codec`'s hardware tier when all local hardware decoders
    /// failed or emitted poisoned all-zero green frames.
    pub fn on_local_hw_failure(
        &mut self,
        failed_codec: VideoCodec,
        detail: &str,
    ) -> Option<TierDegradeTransition> {
        let target = match failed_codec {
            VideoCodec::Av1 => CodecTier::HevcHardware,
            VideoCodec::Hevc => CodecTier::AvcHardware,
            VideoCodec::H264 => CodecTier::OpenH264Software,
        };
        if target <= self.active_tier {
            return None;
        }
        self.apply_degrade(target, detail, false)
    }

    /// Monotonically advances to `host_tier` when the Host reports a permanent encoder-side
    /// downgrade (e.g. Host has no HEVC hardware encoder -> `AvcHardware`, or headless VM without
    /// GPU hardware encoder -> `OpenH264Software`).
    pub fn on_host_reported_tier(
        &mut self,
        host_tier: CodecTier,
        reason: &str,
    ) -> Option<TierDegradeTransition> {
        if host_tier <= self.active_tier {
            return None;
        }
        self.apply_degrade(host_tier, reason, true)
    }

    fn apply_degrade(
        &mut self,
        target: CodecTier,
        detail: &str,
        from_host: bool,
    ) -> Option<TierDegradeTransition> {
        if target <= self.active_tier {
            return None;
        }
        let from = self.active_tier;
        self.active_tier = target;
        self.reset_probe_counters();

        let side = if from_host { "被控端" } else { "主控端" };
        let (badge, alert) = match (from, target) {
            (CodecTier::Av1Hardware, CodecTier::HevcHardware) => (
                "AV1→HEVC降级".to_string(),
                format!("告警: {side} AV1 不可用({detail})，已自动降级 HEVC 硬解"),
            ),
            (CodecTier::Av1Hardware, CodecTier::AvcHardware) => (
                "AV1→H.264降级".to_string(),
                format!("告警: {side} AV1/HEVC 不可用({detail})，已自动降级 H.264 硬解"),
            ),
            (CodecTier::HevcHardware, CodecTier::AvcHardware) => (
                "HEVC→H.264降级".to_string(),
                format!("告警: {side} HEVC 不可用({detail})，已自动降级 H.264 硬解"),
            ),
            (_, CodecTier::OpenH264Software) => (
                "OpenH264·1080P兜底".to_string(),
                format!("告警: {side}硬编解异常({detail})，已降级 OpenH264 1080P 流畅兜底"),
            ),
            _ => (
                target.short_label().to_string(),
                format!("告警: 已自动降级至 {} ({detail})", target.short_label()),
            ),
        };
        self.hud_badge = Some(badge.clone());
        Some(TierDegradeTransition {
            from,
            to: target,
            from_host,
            hud_badge: badge,
            hud_alert: alert,
            wire_reason: detail.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monotonic_three_tier_degradation_hevc_to_avc_to_openh264() {
        let (mut neg, init_note) =
            CodecNegotiator::from_capabilities(CodecPreference::Hevc, true, true);
        assert!(init_note.is_none());
        assert_eq!(neg.active_tier(), CodecTier::HevcHardware);
        assert_eq!(
            clamp_max_dims_for_tier(3840, 2160, neg.active_tier()),
            (3840, 2160)
        );

        let t1 = neg
            .on_local_hw_failure(VideoCodec::Hevc, "poisoned zero NV12 surface")
            .expect("must degrade HEVC -> AVC");
        assert_eq!(
            (t1.from, t1.to, t1.from_host),
            (CodecTier::HevcHardware, CodecTier::AvcHardware, false)
        );
        assert_eq!(neg.active_tier(), CodecTier::AvcHardware);
        assert_eq!(neg.hud_badge(), Some("HEVC→H.264降级"));
        assert!(neg.on_local_hw_failure(VideoCodec::Hevc, "duplicate").is_none());
        assert!(neg
            .on_host_reported_tier(CodecTier::HevcHardware, "host wants hevc")
            .is_none());

        let t2 = neg
            .on_local_hw_failure(VideoCodec::H264, "DXVA IDR failure")
            .expect("must degrade AVC -> OpenH264");
        assert_eq!(
            (t2.from, t2.to, t2.from_host),
            (CodecTier::AvcHardware, CodecTier::OpenH264Software, false)
        );
        assert_eq!(neg.active_tier(), CodecTier::OpenH264Software);
        assert_eq!(neg.hud_badge(), Some("OpenH264·1080P兜底"));
        assert_eq!(
            clamp_max_dims_for_tier(3840, 2160, neg.active_tier()),
            (1920, 1080)
        );
    }

    #[test]
    fn test_silent_probe_timeout_degrades_only_after_real_packets_arrive_without_frames() {
        let (mut neg, _) = CodecNegotiator::from_capabilities(CodecPreference::Auto, true, true);
        let t0 = Instant::now();

        assert!(neg
            .on_packet_observed(VideoCodec::Hevc, true, true, t0)
            .is_none());

        assert!(neg
            .on_packet_observed(VideoCodec::Hevc, true, false, t0)
            .is_none());
        // Must NOT prematurely assassinate 4K HEVC at 900 ms while initial resize is settling.
        assert!(neg
            .on_packet_observed(VideoCodec::Hevc, true, false, t0 + Duration::from_millis(900))
            .is_none());
        let degraded = neg
            .on_packet_observed(VideoCodec::Hevc, true, false, t0 + Duration::from_millis(1_150))
            .expect("silent HEVC black-screen must auto-degrade after >=3 keyframes & >1100ms");
        assert_eq!(degraded.to, CodecTier::AvcHardware);

        // Pre-first-frame window resize (`on_stream_reset` before `emitted_any`) must preserve
        // `empty_keyframes` so a broken primary HEVC decoder triggers GPU failover on keyframe #3!
        let mut tracker = HwDecodeSlotTracker::default();
        assert_eq!(
            tracker.on_empty_output_packet(true),
            HwDecodeEmptyOutcome::WarmupBuffering
        );
        tracker.on_stream_reset();
        assert_eq!(
            tracker.on_empty_output_packet(true),
            HwDecodeEmptyOutcome::WarmupBuffering
        );
        tracker.on_stream_reset();
        assert_eq!(
            tracker.on_empty_output_packet(true),
            HwDecodeEmptyOutcome::SilentStallFault
        );

        let t1 = t0 + Duration::from_secs(3);
        assert!(neg
            .on_packet_observed(VideoCodec::H264, true, false, t1)
            .is_none());
        neg.on_frame_decoded(Some(VideoCodec::H264));
        assert!(neg
            .on_packet_observed(VideoCodec::H264, true, false, t1 + Duration::from_secs(5))
            .is_none());
        assert_eq!(neg.active_tier(), CodecTier::AvcHardware);
    }

    #[test]
    fn test_host_side_downgrade_marks_from_host_and_clamps_monotonically() {
        let (mut neg, _) = CodecNegotiator::from_capabilities(CodecPreference::Auto, true, true);
        let tr = neg
            .on_host_reported_tier(CodecTier::OpenH264Software, "Host headless VM without GPU")
            .expect("must adopt Host OpenH264 fallback");
        assert!(tr.from_host);
        assert_eq!(tr.to, CodecTier::OpenH264Software);
        assert!(tr.hud_alert.contains("被控端"));
        assert_eq!(
            clamp_max_dims_for_tier(2560, 1440, neg.active_tier()),
            (1920, 1080)
        );
    }

    #[test]
    fn test_hw_decode_slot_tracker_allows_dpb_warmup_and_prevents_ping_pong() {
        let mut tracker = HwDecodeSlotTracker::default();

        // Counterexample 1 proof: 3-frame SPS DPB reorder warm-up (`Ok(None)` on IDR #1 + P #2 + P #3)
        // stays in `WarmupBuffering` without destroying the decoder or triggering hard errors!
        assert_eq!(
            tracker.on_empty_output(),
            HwDecodeEmptyOutcome::WarmupBuffering
        );
        assert_eq!(
            tracker.on_empty_output(),
            HwDecodeEmptyOutcome::WarmupBuffering
        );
        assert_eq!(
            tracker.on_empty_output(),
            HwDecodeEmptyOutcome::WarmupBuffering
        );
        tracker.on_frame_emitted();

        // Once steady-state frames have emitted, a dropped corrupted P-frame (`Ok(None)`) requests
        // an IDR (`SteadyPacketDropped`) without retiring hardware decode.
        assert_eq!(
            tracker.on_empty_output(),
            HwDecodeEmptyOutcome::SteadyPacketDropped
        );
        tracker.on_frame_emitted();

        // Hard error failover is strictly one-way (`Vendor Direct -> MF-DXVA`), never ping-pong!
        assert!(tracker.can_failover_to_secondary());
        tracker.mark_switched_to_secondary();
        assert!(!tracker.can_failover_to_secondary());

        // Secondary backend ALSO gets clean warm-up on IDR #1, and retires tier only after 2 hard faults.
        assert_eq!(
            tracker.on_empty_output(),
            HwDecodeEmptyOutcome::WarmupBuffering
        );
        assert!(!tracker.on_hard_fault(true));
        assert!(tracker.on_hard_fault(true));
    }

    #[test]
    fn test_hw_decode_slot_tracker_multi_gpu_bitmask_cascade() {
        let mut tracker = HwDecodeSlotTracker::default();
        assert_eq!(tracker.tried_backends_mask(), 0);

        // Hybrid Optimus laptop: primary NVDEC opens (bit 1), fails on IDR -> cascades to Intel
        // oneVPL iGPU (bit 4) -> AMD AMF (bit 2) -> MF-DXVA (bit 8) without ever revisiting tried GPUs!
        tracker.record_backend_opened(0b0001);
        assert_eq!(tracker.tried_backends_mask(), 0b0001);
        let _ = tracker.on_hard_fault(true);

        tracker.note_backend_failover(0b0100);
        assert_eq!(tracker.tried_backends_mask(), 0b0101);
        // Warm-up buffering must reset cleanly on the newly selected iGPU hardware decoder:
        assert_eq!(
            tracker.on_empty_output(),
            HwDecodeEmptyOutcome::WarmupBuffering
        );
        tracker.on_frame_emitted();

        tracker.note_backend_failover(0b1000);
        tracker.mark_switched_to_secondary();
        assert_eq!(tracker.tried_backends_mask(), 0b1101);
        assert!(!tracker.can_failover_to_secondary());

        // Mid-session stream reset (e.g. window resize) MUST preserve `tried_backends_mask` so
        // dual-GPU machines never ping-pong back to a previously faulted GPU backend!
        tracker.on_stream_reset();
        assert_eq!(tracker.tried_backends_mask(), 0b1101);
        assert!(!tracker.can_failover_to_secondary());
    }

    #[test]
    fn test_hw_decode_slot_tracker_catches_12_packet_silent_stall() {
        let mut tracker = HwDecodeSlotTracker::default();
        for _ in 0..(HW_DECODE_MAX_EMPTY_STREAK - 1) {
            assert_eq!(
                tracker.on_empty_output(),
                HwDecodeEmptyOutcome::WarmupBuffering
            );
        }
        assert_eq!(
            tracker.on_empty_output(),
            HwDecodeEmptyOutcome::SilentStallFault
        );
    }

    #[test]
    fn test_host_hw_health_tracker_self_heals_transient_uac_without_locking_openh264() {
        // Counterexample 2 proof: RX 480 Host experiences transient UAC / mode-switch / single open
        // glitch — `permanent_tier_floor` remains `None` so session NEVER locks to OpenH264!
        let mut host = HostHwHealthTracker::default();
        host.on_device_rebuilt(true, false);
        assert_eq!(host.permanent_tier_floor(false, true, true, false), None);

        // 1 or 2 transient open/cooldown glitches do NOT permanently disable hardware encoding.
        host.on_all_hw_backends_failed();
        host.on_all_hw_backends_failed();
        assert!(!host.is_permanently_unavailable());
        assert_eq!(host.permanent_tier_floor(false, true, true, false), None);

        // Desktop recovers and RX 480 AMF emits a packet -> failure counter resets to 0!
        host.on_hw_packet_emitted();
        assert_eq!(host.permanent_tier_floor(false, true, true, false), None);

        // Only 3 consecutive full hardware-open failure cycles (or a software adapter) report OpenH264.
        host.on_all_hw_backends_failed();
        host.on_all_hw_backends_failed();
        host.on_all_hw_backends_failed();
        assert!(host.is_permanently_unavailable());
        assert_eq!(
            host.permanent_tier_floor(false, true, true, false),
            Some(CodecTier::OpenH264Software)
        );

        // And if D3D11Device later rebuilds onto a real hardware GPU (`device_generation + 1`),
        // hardware encoding automatically self-heals!
        host.on_device_rebuilt(true, false);
        assert!(!host.is_permanently_unavailable());
        assert_eq!(host.permanent_tier_floor(false, true, true, false), None);
    }

    #[test]
    fn test_single_gpu_primary_clean_reopen_self_heals_transient_stall() {
        let mut tracker = HwDecodeSlotTracker::default();
        tracker.record_backend_opened(0b0010); // e.g. DEC_BIT_AMF on single-GPU AMD PC
        assert_eq!(tracker.tried_backends_mask(), 0b0010);

        // Fault #1: does NOT retire HEVC; `prepare_clean_primary_reopen` unmasks bit 0b0010 so
        // `ScreenDecoder` drops the wedged instance and reopens a fresh hardware decoder on recovery IDR!
        assert!(!tracker.on_hard_fault(true));
        tracker.prepare_clean_primary_reopen();
        assert_eq!(tracker.tried_backends_mask(), 0);

        // Reopened fresh AMF decoder emits recovery IDR -> `hard_idr_errors` resets to 0!
        tracker.record_backend_opened(0b0010);
        tracker.on_frame_emitted();

        // Later isolated glitches still require 3 consecutive unrecovered hard faults to retire HEVC.
        assert!(!tracker.on_hard_fault(true));
        tracker.prepare_clean_primary_reopen();
        tracker.record_backend_opened(0b0010);
        assert!(!tracker.on_hard_fault(true));
        tracker.prepare_clean_primary_reopen();
        tracker.record_backend_opened(0b0010);
        assert!(tracker.on_hard_fault(true));
    }

    #[test]
    fn test_four_tier_av1_degradation_and_wire_tag_compatibility() {
        // Wire compatibility check with v0.2.153 peers:
        assert_eq!(CodecTier::HevcHardware.to_u8(), 0);
        assert_eq!(CodecTier::AvcHardware.to_u8(), 1);
        assert_eq!(CodecTier::OpenH264Software.to_u8(), 2);
        assert_eq!(CodecTier::Av1Hardware.to_u8(), 3);
        assert_eq!(CodecTier::from_u8(0), CodecTier::HevcHardware);
        assert_eq!(CodecTier::from_u8(1), CodecTier::AvcHardware);
        assert_eq!(CodecTier::from_u8(2), CodecTier::OpenH264Software);
        assert_eq!(CodecTier::from_u8(3), CodecTier::Av1Hardware);
        // Monotonic rank order: AV1 < HEVC < AVC < OpenH264
        assert!(CodecTier::Av1Hardware < CodecTier::HevcHardware);
        assert!(CodecTier::HevcHardware < CodecTier::AvcHardware);
        assert!(CodecTier::AvcHardware < CodecTier::OpenH264Software);

        let (mut neg, note) =
            CodecNegotiator::from_capabilities_with_av1(CodecPreference::Av1, true, true, true);
        assert!(note.is_none());
        assert_eq!(neg.active_tier(), CodecTier::Av1Hardware);

        let t0 = neg
            .on_local_hw_failure(VideoCodec::Av1, "AV1 decoder rejected OBU")
            .expect("must degrade AV1 -> HEVC");
        assert_eq!((t0.from, t0.to), (CodecTier::Av1Hardware, CodecTier::HevcHardware));
        assert_eq!(neg.hud_badge(), Some("AV1→HEVC降级"));

        let t1 = neg
            .on_local_hw_failure(VideoCodec::Hevc, "HEVC stall")
            .expect("must degrade HEVC -> AVC");
        assert_eq!((t1.from, t1.to), (CodecTier::HevcHardware, CodecTier::AvcHardware));

        let t2 = neg
            .on_local_hw_failure(VideoCodec::H264, "AVC stall")
            .expect("must degrade AVC -> OpenH264");
        assert_eq!((t2.from, t2.to), (CodecTier::AvcHardware, CodecTier::OpenH264Software));
    }

    #[test]
    fn test_weak_net_intra_refresh_policy_prefers_wave_on_moderate_loss() {
        // Clean link -> None
        assert_eq!(
            decide_weak_net_recovery(5, false, true, 60),
            WeakNetRecoveryAction::None
        );
        // Moderate loss (4%) with Intra-Refresh support -> 15-frame wave
        assert_eq!(
            decide_weak_net_recovery(40, false, true, 20),
            WeakNetRecoveryAction::IntraRefresh { wave_frames: 15 }
        );
        // Elevated loss (9%) with Intra-Refresh support -> faster 10-frame wave
        assert_eq!(
            decide_weak_net_recovery(90, false, true, 20),
            WeakNetRecoveryAction::IntraRefresh { wave_frames: 10 }
        );
        // Cooldown prevents spamming waves back-to-back
        assert_eq!(
            decide_weak_net_recovery(40, false, true, 8),
            WeakNetRecoveryAction::None
        );
        // Cross-ISP high loss (18%-30%) with Intra-Refresh support -> fast 8-frame wave (avoids 10x IDR storms)
        assert_eq!(
            decide_weak_net_recovery(180, false, true, 60),
            WeakNetRecoveryAction::IntraRefresh { wave_frames: 8 }
        );
        assert_eq!(
            decide_weak_net_recovery(300, false, true, 20),
            WeakNetRecoveryAction::IntraRefresh { wave_frames: 8 }
        );
        // Catastrophic loss (>35%) or decoder missing reference -> FullIdr
        assert_eq!(
            decide_weak_net_recovery(380, false, true, 60),
            WeakNetRecoveryAction::FullIdr
        );
        assert_eq!(
            decide_weak_net_recovery(30, true, true, 60),
            WeakNetRecoveryAction::FullIdr
        );
    }
}
