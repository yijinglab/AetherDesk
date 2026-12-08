//! Closed-loop dual-end codec probing & monotonic degradation state machine:
//! `Tier 0: HevcHardware` -> `Tier 1: AvcHardware` -> `Tier 2: OpenH264Software`.
//!
//! Guarantees:
//! 1. **Never Black-Screens (`永不黑屏优先`)**: Both `Auto` and manual `Hevc`/`H264` preferences
//!    automatically step down along the DAG whenever data-plane probing proves a tier broken
//!    (repeated IDR decode errors, poisoned zero-filled green surfaces, or >850 ms silent probe
//!    timeout after packets arrive without a single decoded frame), surfacing an explicit HUD
//!    badge and warning toast so users and testers always see what degraded and why.
//! 2. **CABAC Trap Elimination**: Stepping down to `OpenH264Software` signals the Host to switch
//!    from H.264 High-Profile CABAC hardware encoding to Cisco `OpenH264` Constrained-Baseline
//!    CAVLC encoding so the Viewer's `OpenH264` software decoder can decode every NAL unit.
//! 3. **Responsive 1080p Software Ceiling (`保流畅跟手优先`)**: Whenever `OpenH264Software` is
//!    active on either end, stream encoding dimensions are clamped to `<= 1920x1080` (aspect ratio
//!    preserved, Host physical/virtual desktop resolution untouched) for smooth 30-60 FPS CPU
//!    operation without hitting OpenH264's macroblock ceiling on 4K desktops.
//! 4. **Monotonic Anti-Flapping**: Within a session, `active_tier` only moves monotonically
//!    (`0 -> 1 -> 2`), preventing `HEVC <-> AVC` oscillation flashes on window resizes or toolbar
//!    updates.

use crate::{CodecPreference, VideoCodec};
use std::time::{Duration, Instant};

/// Stream output ceiling applied when running on the `OpenH264` CPU fallback tier so 2K/4K
/// desktops stay responsive at 30-60 FPS instead of dropping to 10-15 FPS or hitting OpenH264's
/// 36,864-macroblock frame limit.
pub const OPENH264_FALLBACK_MAX_DIMS: (u32, u32) = (1920, 1080);

/// Maximum wait after undecoded packets/keyframes arrive for a hardware tier before automatically
/// stepping down to the next tier.
pub const CODEC_PROBE_TIMEOUT: Duration = Duration::from_millis(850);

/// Monotonic 3-tier codec negotiation ladder (`0 < 1 < 2`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodecTier {
    /// Tier 0: Hardware H.265 / HEVC encode + Hardware HEVC decode.
    HevcHardware = 0,
    /// Tier 1: Hardware H.264 / AVC (High/Main) encode + Hardware AVC decode.
    AvcHardware = 1,
    /// Tier 2: Cisco OpenH264 Constrained-Baseline (CAVLC) encode/decode clamped to <= 1080p.
    OpenH264Software = 2,
}

impl CodecTier {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::HevcHardware,
            1 => Self::AvcHardware,
            _ => Self::OpenH264Software,
        }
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
            Self::HevcHardware => Some(Self::AvcHardware),
            Self::AvcHardware => Some(Self::OpenH264Software),
            Self::OpenH264Software => None,
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::HevcHardware => "HEVC硬解",
            Self::AvcHardware => "H.264硬解",
            Self::OpenH264Software => "OpenH264软兜底(1080P)",
        }
    }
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

/// Transition emitted whenever [`CodecNegotiator`] steps down to a safer codec tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierDegradeTransition {
    pub from: CodecTier,
    pub to: CodecTier,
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
    /// Initializes the negotiator from user preference and local hardware probe availability.
    pub fn from_capabilities(
        pref: CodecPreference,
        hevc_hw_available: bool,
        hw_decode_allowed: bool,
    ) -> (Self, Option<String>) {
        let desired = match pref {
            CodecPreference::Auto | CodecPreference::Hevc => CodecTier::HevcHardware,
            CodecPreference::H264 => CodecTier::AvcHardware,
        };

        if !hw_decode_allowed {
            let badge = if desired == CodecTier::HevcHardware {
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
            if self.active_tier == CodecTier::HevcHardware && c != VideoCodec::Hevc {
                return;
            }
            if self.active_tier != CodecTier::HevcHardware && c == VideoCodec::Hevc {
                return;
            }
        }
        self.decoded_in_tier = self.decoded_in_tier.saturating_add(1);
        self.probe_started_at = None;
    }

    /// Records an incoming H.265/H.264 packet attempt before or after decode and triggers probe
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
            && (self.keyframes_in_tier >= 2 || self.packets_in_tier >= 18)
        {
            let codec_lbl = if self.active_tier == CodecTier::HevcHardware {
                VideoCodec::Hevc.label()
            } else {
                VideoCodec::H264.label()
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
            VideoCodec::Hevc => CodecTier::AvcHardware,
            VideoCodec::H264 => CodecTier::OpenH264Software,
        };
        if target <= self.active_tier {
            return None;
        }
        self.apply_degrade(target, detail, false)
    }

    /// Monotonically advances to `host_tier` when the Host reports an encoder-side downgrade
    /// (e.g. Host has no HEVC hardware encoder -> `AvcHardware`, or Host fell back to `OpenH264`).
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
        // Starts at HevcHardware even when manually selecting Hevc, and degrades safely without black screen.
        let (mut neg, init_note) =
            CodecNegotiator::from_capabilities(CodecPreference::Hevc, true, true);
        assert!(init_note.is_none());
        assert_eq!(neg.active_tier(), CodecTier::HevcHardware);
        assert_eq!(clamp_max_dims_for_tier(3840, 2160, neg.active_tier()), (3840, 2160));

        // Step 1: AMD HEVC hardware decode fails / green-frame canary trips -> degrades to AvcHardware!
        let t1 = neg
            .on_local_hw_failure(VideoCodec::Hevc, "poisoned zero NV12 surface")
            .expect("must degrade HEVC -> AVC");
        assert_eq!((t1.from, t1.to), (CodecTier::HevcHardware, CodecTier::AvcHardware));
        assert_eq!(neg.active_tier(), CodecTier::AvcHardware);
        assert_eq!(neg.hud_badge(), Some("HEVC→H.264降级"));
        // Duplicate HEVC failure or stale packet cannot re-trigger or regress backwards.
        assert!(neg.on_local_hw_failure(VideoCodec::Hevc, "duplicate").is_none());
        assert!(neg
            .on_host_reported_tier(CodecTier::HevcHardware, "host wants hevc")
            .is_none());

        // Step 2: H.264 hardware decode ALSO fails -> degrades to OpenH264Software + 1080p clamp!
        let t2 = neg
            .on_local_hw_failure(VideoCodec::H264, "DXVA IDR failure")
            .expect("must degrade AVC -> OpenH264");
        assert_eq!((t2.from, t2.to), (CodecTier::AvcHardware, CodecTier::OpenH264Software));
        assert_eq!(neg.active_tier(), CodecTier::OpenH264Software);
        assert_eq!(neg.hud_badge(), Some("OpenH264·1080P兜底"));
        assert_eq!(
            clamp_max_dims_for_tier(3840, 2160, neg.active_tier()),
            (1920, 1080),
            "OpenH264 fallback tier MUST clamp 4K stream output to 1080p for 30-60 FPS fluidity"
        );
    }

    #[test]
    fn test_silent_probe_timeout_degrades_only_after_real_packets_arrive_without_frames() {
        let (mut neg, _) =
            CodecNegotiator::from_capabilities(CodecPreference::Auto, true, true);
        let t0 = Instant::now();

        // YUV444 mode pauses H.265/H.264 hardware probe timeout so lossless mode never false-degrades.
        assert!(neg
            .on_packet_observed(VideoCodec::Hevc, true, true, t0)
            .is_none());

        // First HEVC keyframe arrives at t0, second at t0 + 900ms with 0 decoded frames -> degrades!
        assert!(neg
            .on_packet_observed(VideoCodec::Hevc, true, false, t0)
            .is_none());
        let degraded = neg
            .on_packet_observed(VideoCodec::Hevc, true, false, t0 + Duration::from_millis(900))
            .expect("silent HEVC black-screen must auto-degrade after >850ms");
        assert_eq!(degraded.to, CodecTier::AvcHardware);

        // Once AVC decodes even 1 valid frame, probe timeout is permanently disarmed for that tier.
        let t1 = t0 + Duration::from_secs(1);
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
    fn test_host_side_downgrade_syncs_viewer_tier_monotonically() {
        let (mut neg, _) =
            CodecNegotiator::from_capabilities(CodecPreference::Auto, true, true);
        let tr = neg
            .on_host_reported_tier(CodecTier::OpenH264Software, "Host headless VM without GPU")
            .expect("must adopt Host OpenH264 fallback");
        assert_eq!(tr.to, CodecTier::OpenH264Software);
        assert!(tr.hud_alert.contains("被控端"));
        assert_eq!(clamp_max_dims_for_tier(2560, 1440, neg.active_tier()), (1920, 1080));
    }
}
