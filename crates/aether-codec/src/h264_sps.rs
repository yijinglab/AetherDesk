//! Reads the profile and level an H.264 encoder actually produced out of its SPS.
//!
//! `SetOutputType(.., profile)` succeeding on a Media Foundation encoder only means the *type* was
//! accepted; some hardware MFTs then emit Constrained Baseline anyway (no CABAC, no 8x8 transform),
//! which costs 20-30% more bits for the same text sharpness. The only way to know what is really
//! being produced is to look at the stream, so this stays platform independent and unit-tested.

/// Profile and level of an H.264 stream, as signalled in its sequence parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H264Profile {
    pub profile_idc: u8,
    pub constraint_flags: u8,
    pub level_idc: u8,
}

impl H264Profile {
    /// Human readable name, e.g. `High`, `Main`, `Constrained Baseline`.
    pub fn name(&self) -> &'static str {
        match self.profile_idc {
            66 if self.constraint_flags & 0x40 != 0 => "Constrained Baseline",
            66 => "Baseline",
            77 => "Main",
            88 => "Extended",
            100 => "High",
            110 => "High 10",
            122 => "High 4:2:2",
            244 => "High 4:4:4",
            _ => "Unknown",
        }
    }

    /// `true` for profiles that include CABAC and the 8x8 transform (the useful tools for text).
    pub fn has_cabac(&self) -> bool {
        // Baseline (66) and Extended (88) have no CABAC; Main (77) and the High family do.
        !matches!(self.profile_idc, 66 | 88)
    }

    /// Compact label for the HUD, e.g. `High L4.0`.
    pub fn label(&self) -> String {
        format!(
            "{} L{}.{}",
            self.name(),
            self.level_idc / 10,
            self.level_idc % 10
        )
    }
}

/// Finds the first SPS NAL unit in an Annex-B byte stream and returns its profile and level.
pub fn h264_sps_profile(annexb: &[u8]) -> Option<H264Profile> {
    let mut i = 0usize;
    while i + 4 <= annexb.len() {
        let code_len = if annexb[i] == 0 && annexb[i + 1] == 0 && annexb[i + 2] == 1 {
            3
        } else if i + 5 <= annexb.len()
            && annexb[i] == 0
            && annexb[i + 1] == 0
            && annexb[i + 2] == 0
            && annexb[i + 3] == 1
        {
            4
        } else {
            i += 1;
            continue;
        };
        let nal = i + code_len;
        // nal header, then profile_idc, constraint flags, level_idc
        if nal + 4 <= annexb.len() && annexb[nal] & 0x1F == 7 {
            return Some(H264Profile {
                profile_idc: annexb[nal + 1],
                constraint_flags: annexb[nal + 2],
                level_idc: annexb[nal + 3],
            });
        }
        i = nal;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Head of the stream the AMD hardware MFT (RX 480) produced on this project's host.
    const AMD_MFT_HEAD: [u8; 24] = [
        0x00, 0x00, 0x00, 0x01, 0x09, 0x10, // access unit delimiter
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x40, 0x28, 0x93, 0x28, 0x0c, 0x60, 0xe3, 0xcd, 0x3f,
        0xfe, 0x00, 0x02,
    ];
    /// x264 `-profile:v high` and `-profile:v main` SPS heads.
    const X264_HIGH: [u8; 12] = [
        0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x1e, 0xac, 0xb4, 0x05, 0x01,
    ];
    const X264_MAIN: [u8; 12] = [
        0x00, 0x00, 0x00, 0x01, 0x67, 0x4d, 0x40, 0x1e, 0xda, 0x02, 0x80, 0xbf,
    ];

    #[test]
    fn test_amd_mft_output_is_constrained_baseline_level_4_0() {
        let p = h264_sps_profile(&AMD_MFT_HEAD).expect("SPS after the AUD");
        assert_eq!(p.profile_idc, 66);
        assert_eq!(p.name(), "Constrained Baseline");
        assert!(!p.has_cabac());
        assert_eq!(p.label(), "Constrained Baseline L4.0");
    }

    #[test]
    fn test_high_and_main_profiles_are_recognised() {
        let high = h264_sps_profile(&X264_HIGH).unwrap();
        assert_eq!((high.name(), high.has_cabac()), ("High", true));
        assert_eq!(high.label(), "High L3.0");
        let main = h264_sps_profile(&X264_MAIN).unwrap();
        assert_eq!((main.name(), main.has_cabac()), ("Main", true));
    }

    #[test]
    fn test_three_byte_start_codes_and_missing_sps() {
        let three = [0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28];
        assert_eq!(h264_sps_profile(&three).unwrap().label(), "High L4.0");
        // PPS / slice only: no SPS.
        assert_eq!(h264_sps_profile(&[0, 0, 0, 1, 0x68, 0xce, 0x38, 0x80]), None);
        assert_eq!(h264_sps_profile(&[]), None);
        assert_eq!(h264_sps_profile(&[0, 0, 0, 1, 0x67]), None, "truncated SPS");
    }
}
