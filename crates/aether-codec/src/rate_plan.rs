//! NVENC rate-control plan for desktop streaming, kept free of FFI types so it is unit-testable
//! on any platform.
//!
//! Two profiles:
//! * [`NvencProfile::Quality`]: controlled VBR with spatial adaptive quantization and a QP floor
//!   (min/max QP). Desktop content is mostly static or locally changing: static frames cost ~0
//!   bits, a typed character costs a few kbit at a sharp QP, and only a full-screen change (window
//!   switch, scroll) produces a short burst. AQ (computed per frame on the GPU, zero frame delay)
//!   moves bits from flat wallpaper to text and icon edges, which a plain CBR does not.
//! * [`NvencProfile::Safe`]: the previous conservative CBR configuration, used if the driver
//!   rejects the quality profile at encoder initialization.

/// Scales an H.264 target bitrate down to an equivalent-quality H.265/HEVC budget (~35% savings),
/// lowering both WAN bandwidth usage and QUIC datagram serialization latency.
pub fn hevc_target_bitrate_kbps(h264_kbps: u32) -> u32 {
    ((u64::from(h264_kbps) * 65) / 100)
        .max(1_500)
        .min(u64::from(h264_kbps)) as u32
}

/// Computes the Media Foundation peak bitrate (`CODECAPI_AVEncCommonMaxBitRate`).
/// HEVC uses a tighter 1.4x peak ceiling (vs 2.0x for H.264) to avoid oversized burst frames
/// that inflate QUIC queuing delay on high-res 2K/4K virtual displays.
pub fn mf_peak_bitrate_bps(bitrate_bps: u32, is_hevc: bool) -> u32 {
    let mult_num = if is_hevc { 14 } else { 20 };
    ((u64::from(bitrate_bps) * mult_num) / 10).min(u64::from(u32::MAX)) as u32
}

/// Whether a Media Foundation encoder's friendly name identifies an AMD (VCE/VCN) MFT.
pub fn is_amd_mft(friendly_name: &str) -> bool {
    let lower = friendly_name.to_ascii_lowercase();
    lower.contains("amd") || lower.contains("radeon")
}

/// Whether a Media Foundation encoder's friendly name identifies an Intel Quick Sync MFT.
pub fn is_intel_mft(friendly_name: &str) -> bool {
    let lower = friendly_name.to_ascii_lowercase();
    lower.contains("intel") || lower.contains("quick sync") || lower.contains("qsv")
}

/// Selects `CODECAPI_AVEncCommonQualityVsSpeed` (0 = fastest/lowest-latency TU7, 100 = slowest).
/// Intel QSV MFTs jump from ~4 ms to 30-50 ms when set to 40 (TU4), so Intel defaults to 0.
pub fn choose_mf_quality_vs_speed(friendly_name: &str, override_raw: Option<&str>) -> u32 {
    if let Some(v) = override_raw.and_then(|s| s.trim().parse::<u32>().ok()) {
        return v.min(100);
    }
    if is_intel_mft(friendly_name) {
        0
    } else {
        40
    }
}

/// Rate-control mode requested from a Media Foundation encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfRateControl {
    LowDelayVbr,
    PeakConstrainedVbr,
    Cbr,
}

impl MfRateControl {
    pub fn label(self) -> &'static str {
        match self {
            Self::LowDelayVbr => "ldVBR",
            Self::PeakConstrainedVbr => "pcVBR",
            Self::Cbr => "CBR",
        }
    }

    /// Parses `AETHER_MF_RATE_CONTROL` (`ld_vbr`, `pc_vbr`, `cbr`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ld_vbr" | "ldvbr" | "lowdelay" => Some(Self::LowDelayVbr),
            "pc_vbr" | "pcvbr" | "peak" => Some(Self::PeakConstrainedVbr),
            "cbr" => Some(Self::Cbr),
            _ => None,
        }
    }
}

/// Chooses the rate-control mode for an MFT.
///
/// Measured on an AMD RX 480 (VCE 3.4) through the real Media Foundation MFT on dense, fully
/// redrawn dark-terminal text, with identical mean/peak/VBV settings, `PeakConstrainedVBR`
/// spent *fewer* bits than `LowDelayVBR` for *better* quality (9 Mbps: 8.8 Mbps at SSIM 0.890 vs
/// 9.1 Mbps at 0.879; 5 Mbps: 4.8 vs 5.1 Mbps at 0.865 vs 0.861). Other vendors keep
/// `LowDelayVBR` because no equivalent measurement exists for them. `override_raw` (the
/// `AETHER_MF_RATE_CONTROL` variable) wins over both.
pub fn choose_mf_rate_control(friendly_name: &str, override_raw: Option<&str>) -> MfRateControl {
    if let Some(forced) = override_raw.and_then(MfRateControl::parse) {
        return forced;
    }
    if is_amd_mft(friendly_name) {
        MfRateControl::PeakConstrainedVbr
    } else {
        MfRateControl::LowDelayVbr
    }
}

/// QP limits for intra and inter-predicted pictures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QpLimits {
    pub inter_p: u32,
    pub intra: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvencProfile {
    Quality,
    Safe,
}

/// `NV_ENC_RC_PARAMS` bitfield positions (see `nvEncodeAPI.h`).
const RC_ENABLE_MIN_QP: u32 = 1 << 0;
const RC_ENABLE_MAX_QP: u32 = 1 << 1;
const RC_ENABLE_AQ: u32 = 1 << 3;
const RC_ENABLE_LOOKAHEAD: u32 = 1 << 5;
const RC_ENABLE_TEMPORAL_AQ: u32 = 1 << 8;
const RC_ZERO_REORDER_DELAY: u32 = 1 << 9;
const RC_AQ_STRENGTH_SHIFT: u32 = 12;
const RC_AQ_STRENGTH_MASK: u32 = 0xF << RC_AQ_STRENGTH_SHIFT;

/// Spatial AQ strength (1 = weak .. 15 = aggressive).
pub const AQ_STRENGTH: u32 = 7;
/// Lowest QP the Quality profile will spend bits on (prevents near-lossless static VBR waste).
pub const MIN_QP: QpLimits = QpLimits {
    inter_p: 21,
    intra: 18,
};
/// Normal sharpness floor: QP stays <= 24/26 while the link keeps up (paired with `-2` chroma QP
/// offset so Cb/Cr stays <= 22/24 for razor-sharp 4K ClearType & colored terminal text).
pub const MAX_QP: QpLimits = QpLimits {
    inter_p: 26,
    intra: 24,
};
/// Hard weak-network QP ceiling (HP Anyware / Amazon DCV readability floor): even under confirmed
/// congestion, cap QP at 29/31 so rapid window switches remain legible without macroblock mosaic.
pub const MAX_QP_RELAXED: QpLimits = QpLimits {
    inter_p: 31,
    intra: 29,
};
/// Stop-motion text sharpening QP ceiling applied to settle P-frames after window switches/scrolls.
pub const MAX_QP_SHARP: QpLimits = QpLimits {
    inter_p: 19,
    intra: 18,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatePlan {
    pub profile: NvencProfile,
    /// `true` = VBR, `false` = CBR.
    pub vbr: bool,
    pub average_bps: u32,
    pub max_bps: u32,
    pub vbv_bits: u32,
    pub aq_strength: Option<u32>,
    pub min_qp: Option<QpLimits>,
    /// `None` = the encoder may raise QP as far as needed to obey the bitrate.
    pub max_qp: Option<QpLimits>,
}

/// Single-frame-VBV size in bits: 3 average frames with a resolution based floor so a 2.8K/4K
/// keyframe or VBR scroll/drag P-frame stays crisp without overflowing router buffers.
pub fn single_frame_vbv_bits(bitrate_bps: u32, fps: u32, width: u32, height: u32) -> u32 {
    let rc_fps = u64::from(fps.clamp(15, 60));
    let per_frame = u64::from(bitrate_bps) / rc_fps;
    let pixel_floor =
        (u64::from(width) * u64::from(height) / 2).clamp(512 * 1024, 16 * 1024 * 1024);
    (per_frame * 3).clamp(pixel_floor, 32 * 1024 * 1024) as u32
}

impl RatePlan {
    /// Builds the plan. `qp_cap_released` lifts the QP ceiling so the encoder can obey a lowered
    /// bitrate on a congested link instead of overshooting it to protect sharpness.
    pub fn new(
        profile: NvencProfile,
        bitrate_bps: u32,
        fps: u32,
        width: u32,
        height: u32,
        qp_cap_released: bool,
    ) -> Self {
        let rc_fps = u64::from(fps.clamp(15, 60));
        let vbv_bits = if qp_cap_released {
            // Scene-cut-safe congestion VBV (HP Anyware / Amazon DCV): keep >= 3 frames and a
            // resolution-scaled scene-cut floor (768 kbit..2.5 Mbit) so Alt+Tab window switches
            // never starve VBV into QP 48-51 macroblock mosaic while still bounding queue bursts.
            let scene_cut_floor =
                (u64::from(width) * u64::from(height) / 4).clamp(768 * 1024, 2_500_000);
            ((u64::from(bitrate_bps) / rc_fps) * 3).clamp(scene_cut_floor, 6 * 1024 * 1024) as u32
        } else {
            single_frame_vbv_bits(bitrate_bps, fps, width, height)
        };
        match profile {
            NvencProfile::Safe => Self {
                profile,
                vbr: false,
                average_bps: bitrate_bps,
                max_bps: bitrate_bps,
                vbv_bits,
                aq_strength: None,
                min_qp: None,
                max_qp: None,
            },
            NvencProfile::Quality => Self {
                profile,
                vbr: true,
                average_bps: bitrate_bps,
                // Controlled 1.2x scene-cut burst headroom when congested; 1.5x VBR headroom on clean links.
                max_bps: if qp_cap_released {
                    (u64::from(bitrate_bps) * 12 / 10).min(u64::from(u32::MAX)) as u32
                } else {
                    (u64::from(bitrate_bps) * 15 / 10).min(u64::from(u32::MAX)) as u32
                },
                vbv_bits,
                aq_strength: Some(AQ_STRENGTH),
                min_qp: Some(MIN_QP),
                max_qp: Some(if qp_cap_released { MAX_QP_RELAXED } else { MAX_QP }),
            },
        }
    }
}

/// Computes the `NV_ENC_RC_PARAMS` bitfield word for `plan`, preserving unrelated bits.
/// Always forces `zeroReorderDelay` on and lookahead / temporal AQ off (both add frame latency).
pub fn rc_bitfields(existing: u32, plan: &RatePlan) -> u32 {
    let mut bits = existing;
    bits &= !(RC_ENABLE_MIN_QP
        | RC_ENABLE_MAX_QP
        | RC_ENABLE_AQ
        | RC_ENABLE_LOOKAHEAD
        | RC_ENABLE_TEMPORAL_AQ
        | RC_AQ_STRENGTH_MASK);
    bits |= RC_ZERO_REORDER_DELAY;
    if plan.min_qp.is_some() {
        bits |= RC_ENABLE_MIN_QP;
    }
    if plan.max_qp.is_some() {
        bits |= RC_ENABLE_MAX_QP;
    }
    if let Some(strength) = plan.aq_strength {
        bits |= RC_ENABLE_AQ | ((strength.clamp(1, 15)) << RC_AQ_STRENGTH_SHIFT);
    }
    bits
}

/// Whether an NVENC initialization error is about the *configuration* (so retrying with the Safe
/// profile can help) rather than the environment (non-NVIDIA adapter, missing driver DLL, old
/// driver, no session slots), where a retry would fail identically and only add log noise.
pub fn is_profile_rejection(error: &str) -> bool {
    error.starts_with("nvEncGetEncodePresetConfigEx") || error.starts_with("nvEncInitializeEncoder")
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: u32 = 3840;
    const H: u32 = 2160;

    #[test]
    fn test_hevc_bitrate_savings_and_tighter_peak() {
        assert_eq!(hevc_target_bitrate_kbps(10_000), 6_500);
        assert_eq!(hevc_target_bitrate_kbps(2_000), 1_500);
        assert_eq!(mf_peak_bitrate_bps(10_000_000, true), 14_000_000);
        assert_eq!(mf_peak_bitrate_bps(10_000_000, false), 20_000_000);
    }

    #[test]
    fn test_amd_mft_gets_peak_constrained_vbr_and_others_keep_low_delay() {
        assert_eq!(
            choose_mf_rate_control("AMDh264Encoder", None),
            MfRateControl::PeakConstrainedVbr
        );
        assert_eq!(
            choose_mf_rate_control("AMD H.264 Encoder MFT", None),
            MfRateControl::PeakConstrainedVbr
        );
        assert_eq!(
            choose_mf_rate_control("NVIDIA H.264 Encoder MFT", None),
            MfRateControl::LowDelayVbr
        );
        assert_eq!(
            choose_mf_rate_control("Intel\u{ae} Quick Sync Video H.264 Encoder MFT", None),
            MfRateControl::LowDelayVbr
        );
    }

    #[test]
    fn test_environment_override_wins_and_bad_values_are_ignored() {
        assert_eq!(
            choose_mf_rate_control("AMDh264Encoder", Some("ld_vbr")),
            MfRateControl::LowDelayVbr
        );
        assert_eq!(
            choose_mf_rate_control("NVIDIA H.264 Encoder MFT", Some(" PC_VBR ")),
            MfRateControl::PeakConstrainedVbr
        );
        assert_eq!(
            choose_mf_rate_control("AMDh264Encoder", Some("cbr")),
            MfRateControl::Cbr
        );
        assert_eq!(
            choose_mf_rate_control("AMDh264Encoder", Some("turbo")),
            MfRateControl::PeakConstrainedVbr,
            "an unknown override must not disable the default"
        );
        assert_eq!(MfRateControl::PeakConstrainedVbr.label(), "pcVBR");
        assert!(is_intel_mft("Intel® Hardware H265 Encoder MFT"));
        assert_eq!(choose_mf_quality_vs_speed("Intel® Hardware H265 Encoder MFT", None), 0);
        assert_eq!(choose_mf_quality_vs_speed("NVIDIA H.264 Encoder MFT", None), 40);
        assert_eq!(choose_mf_quality_vs_speed("Intel® Hardware H265 Encoder MFT", Some("25")), 25);
    }

    #[test]
    fn test_only_configuration_errors_trigger_the_safe_retry() {
        assert!(is_profile_rejection("nvEncInitializeEncoder: status 8 (invalid param)"));
        assert!(is_profile_rejection("nvEncGetEncodePresetConfigEx(P4/ULL): status 8"));
        assert!(!is_profile_rejection("D3D11 adapter vendor 0x8086 is not NVIDIA"));
        assert!(!is_profile_rejection("LoadLibraryW(nvEncodeAPI64.dll) failed: not found"));
        assert!(!is_profile_rejection("NVIDIA driver NVENC 12.0 < 13.0"));
        assert!(!is_profile_rejection("nvEncOpenEncodeSessionEx: status 2"));
    }

    #[test]
    fn test_quality_plan_is_vbr_with_aq_and_qp_floor() {
        let plan = RatePlan::new(NvencProfile::Quality, 10_000_000, 60, W, H, false);
        assert!(plan.vbr);
        assert_eq!(plan.average_bps, 10_000_000);
        assert_eq!(plan.max_bps, 15_000_000);
        assert_eq!(plan.aq_strength, Some(AQ_STRENGTH));
        assert_eq!(AQ_STRENGTH, 7);
        assert_eq!(plan.min_qp, Some(MIN_QP));
        assert_eq!(plan.max_qp, Some(MAX_QP));
        assert_eq!(MAX_QP.inter_p, 26);
        assert_eq!(MAX_QP.intra, 24);
        assert_eq!(MAX_QP_SHARP.inter_p, 19);
        assert_eq!(MAX_QP_SHARP.intra, 18);
        assert!(plan.vbv_bits >= 4_000_000, "4K VBV floor, got {}", plan.vbv_bits);
    }

    #[test]
    fn test_releasing_the_cap_relaxes_max_qp_and_tightens_vbv_for_congestion() {
        let held = RatePlan::new(NvencProfile::Quality, 10_000_000, 60, W, H, false);
        let released = RatePlan::new(NvencProfile::Quality, 10_000_000, 60, W, H, true);
        assert_eq!(released.max_qp, Some(MAX_QP_RELAXED));
        assert_eq!(released.max_qp.unwrap().inter_p, 31);
        assert_eq!(released.max_qp.unwrap().intra, 29);
        assert_eq!(released.max_bps, 12_000_000);
        assert!(
            released.vbv_bits >= 768 * 1024 && released.vbv_bits < held.vbv_bits,
            "congested 4K VBV must stay scene-cut safe (>=768 kbit) yet tighter than clean VBV, got {}",
            released.vbv_bits
        );
        assert_eq!(released.min_qp, held.min_qp);
        assert_eq!(released.aq_strength, held.aq_strength);
        assert_eq!(released.average_bps, held.average_bps);
    }

    #[test]
    fn test_safe_plan_is_the_old_cbr_without_aq_or_qp_limits() {
        let plan = RatePlan::new(NvencProfile::Safe, 8_000_000, 30, 1920, 1080, false);
        assert!(!plan.vbr);
        assert_eq!(plan.average_bps, plan.max_bps);
        assert_eq!(plan.aq_strength, None);
        assert_eq!(plan.min_qp, None);
        assert_eq!(plan.max_qp, None);
    }

    #[test]
    fn test_bitfields_enable_aq_strength_and_qp_limits() {
        let plan = RatePlan::new(NvencProfile::Quality, 10_000_000, 60, W, H, false);
        let bits = rc_bitfields(0, &plan);
        assert_ne!(bits & RC_ENABLE_AQ, 0, "spatial AQ must be on");
        assert_ne!(bits & RC_ENABLE_MIN_QP, 0);
        assert_ne!(bits & RC_ENABLE_MAX_QP, 0);
        assert_ne!(bits & RC_ZERO_REORDER_DELAY, 0, "zero reorder delay must stay on");
        assert_eq!((bits & RC_AQ_STRENGTH_MASK) >> RC_AQ_STRENGTH_SHIFT, AQ_STRENGTH);
    }

    #[test]
    fn test_bitfields_always_clear_latency_features_and_keep_unrelated_bits() {
        let dirty = RC_ENABLE_LOOKAHEAD | RC_ENABLE_TEMPORAL_AQ | (1 << 20);
        for profile in [NvencProfile::Quality, NvencProfile::Safe] {
            let plan = RatePlan::new(profile, 10_000_000, 60, W, H, false);
            let bits = rc_bitfields(dirty, &plan);
            assert_eq!(bits & RC_ENABLE_LOOKAHEAD, 0, "{profile:?}: lookahead adds latency");
            assert_eq!(bits & RC_ENABLE_TEMPORAL_AQ, 0, "{profile:?}: temporal AQ adds latency");
            assert_ne!(bits & (1 << 20), 0, "{profile:?}: unrelated bit must be preserved");
        }
        let safe = rc_bitfields(0, &RatePlan::new(NvencProfile::Safe, 8_000_000, 30, 1920, 1080, false));
        assert_eq!(safe & (RC_ENABLE_AQ | RC_ENABLE_MIN_QP | RC_ENABLE_MAX_QP), 0);
    }

    #[test]
    fn test_released_plan_keeps_max_qp_enabled_with_relaxed_ceiling() {
        let held = rc_bitfields(0, &RatePlan::new(NvencProfile::Quality, 10_000_000, 60, W, H, false));
        let released = rc_bitfields(0, &RatePlan::new(NvencProfile::Quality, 10_000_000, 60, W, H, true));
        assert_eq!(held, released);
        assert_ne!(released & RC_ENABLE_MAX_QP, 0);
    }

    #[test]
    fn test_vbv_has_resolution_floor_and_ceiling() {
        // 1080p @ 8 Mbps / 30 fps: 3 frames = 800 kbit, floor = 1080p/2 px = ~1 Mbit.
        assert!(single_frame_vbv_bits(8_000_000, 30, 1920, 1080) >= 1_000_000);
        // Absurd rates are capped at 32 Mbit.
        assert_eq!(single_frame_vbv_bits(u32::MAX, 15, W, H), 32 * 1024 * 1024);
    }
}

/// Computes Intel oneVPL / MediaSDK `(BRCParamMultiplier, TargetKbps, MaxKbps)` so bitrates above
/// 65.5 Mbps (e.g. 80-100 Mbps 4K60 LAN) never wrap or saturate 16-bit `mfxInfoMFX` fields.
pub fn vpl_scaled_brc_kbps(target_kbps: u32, peak_kbps: u32, vbv_kb: u32) -> (u16, u16, u16, u16) {
    let max_val = target_kbps.max(peak_kbps).max(vbv_kb);
    let mult = ((max_val / 60_000) + 1).clamp(1, 100) as u16;
    let m = u32::from(mult);
    let t = ((target_kbps + m / 2) / m).clamp(1, u16::MAX as u32) as u16;
    let p = ((peak_kbps + m / 2) / m).clamp(u32::from(t), u16::MAX as u32) as u16;
    let v = ((vbv_kb + m / 2) / m).clamp(16, u16::MAX as u32) as u16;
    (mult, t, p, v)
}

#[cfg(test)]
mod vpl_polaris_tests {
    use super::vpl_scaled_brc_kbps;

    #[test]
    fn test_vpl_brc_multiplier_prevents_u16_overflow_at_100mbps() {
        let (mult, target_u16, peak_u16, _vbv) = vpl_scaled_brc_kbps(100_000, 130_000, 12_000);
        assert!(mult >= 3);
        let reconstructed_target = u32::from(mult) * u32::from(target_u16);
        let reconstructed_peak = u32::from(mult) * u32::from(peak_u16);
        assert!((99_900..=100_100).contains(&reconstructed_target));
        assert!((129_900..=130_100).contains(&reconstructed_peak));
    }
}
