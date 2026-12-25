//! Minimal HEVC (H.265) SPS reader for the VUI facts needed by Phase 3 telemetry.
//!
//! The reader walks the SPS syntax all the way to `vui_parameters()` so bit alignment is correct,
//! then keeps only `chroma_format_idc`, `video_full_range_flag`, and `matrix_coeffs`. It is not a
//! general purpose HEVC parser: every field that is not needed is consumed and discarded.
//!
//! `None` inside [`HevcSpsVui`] means the corresponding VUI syntax was absent, not that the field
//! had a default value. In particular a missing `video_signal_type_present_flag` leaves
//! `video_full_range_flag` unknown instead of silently reporting "limited range".

/// Colorimetry facts read from an HEVC SPS VUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HevcSpsVui {
    /// `0` = monochrome, `1` = 4:2:0, `2` = 4:2:2, `3` = 4:4:4.
    pub chroma_format_idc: u8,
    /// `None` when `video_signal_type_present_flag` is 0.
    pub video_full_range_flag: Option<bool>,
    /// ITU-T H.273 matrix coefficients; `None` when `colour_description_present_flag` is 0.
    pub matrix_coeffs: Option<u8>,
}

/// Finds the first HEVC SPS NAL unit in an Annex-B byte stream and reads the VUI facts.
///
/// Both 3-byte and 4-byte start codes are accepted. Returns `None` when no SPS is present or the
/// SPS cannot be parsed.
pub fn parse_hevc_sps_vui(annexb: &[u8]) -> Option<HevcSpsVui> {
    parse_sps_rbsp(find_sps_payload(annexb)?)
}

/// `CtbSizeY` (16, 32 or 64) from the first HEVC SPS NAL unit in an Annex-B byte stream.
pub fn parse_hevc_sps_ctb_size(annexb: &[u8]) -> Option<u32> {
    let mut r = RbspReader::from_ebsp(find_sps_payload(annexb)?);
    let log2 = read_sps_head(&mut r)?.ctb_log2_size;
    (4..=6).contains(&log2).then(|| 1 << log2)
}

/// Payload (after the two-byte NAL header) of the first SPS NAL unit.
fn find_sps_payload(annexb: &[u8]) -> Option<&[u8]> {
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
        let nal_start = i + code_len;
        let mut nal_end = annexb.len();
        let mut j = nal_start;
        while j + 3 <= annexb.len() {
            if annexb[j] == 0
                && annexb[j + 1] == 0
                && (annexb[j + 2] == 1
                    || (j + 4 <= annexb.len() && annexb[j + 2] == 0 && annexb[j + 3] == 1))
            {
                nal_end = j;
                break;
            }
            j += 1;
        }
        // HEVC NAL header is two bytes: forbidden_zero_bit(1), nal_unit_type(6), ...
        if nal_start + 2 <= nal_end && ((annexb[nal_start] >> 1) & 0x3F) == 33 {
            return Some(&annexb[nal_start + 2..nal_end]);
        }
        i = nal_end;
    }
    None
}

/// The SPS fields up to and including the coding and transform block sizes.
struct SpsHead {
    chroma_format_idc: u32,
    log2_max_pic_order_cnt_lsb_minus4: u32,
    ctb_log2_size: u32,
}

fn read_sps_head(r: &mut RbspReader) -> Option<SpsHead> {
    r.skip_bits(4)?; // sps_video_parameter_set_id
    let max_sub_layers_minus1 = r.read_bits(3)?;
    if max_sub_layers_minus1 > 6 {
        return None;
    }
    r.skip_bits(1)?; // sps_temporal_id_nesting_flag
    skip_profile_tier_level(r, true, max_sub_layers_minus1)?;

    r.read_ue()?; // sps_seq_parameter_set_id
    let chroma_format_idc = r.read_ue()?;
    if chroma_format_idc > 3 {
        return None;
    }
    if chroma_format_idc == 3 {
        r.read_bit()?; // separate_colour_plane_flag
    }
    r.read_ue()?; // pic_width_in_luma_samples
    r.read_ue()?; // pic_height_in_luma_samples
    if r.read_bit()? == 1 {
        // conformance_window_flag
        for _ in 0..4 {
            r.read_ue()?;
        }
    }
    r.read_ue()?; // bit_depth_luma_minus8
    r.read_ue()?; // bit_depth_chroma_minus8
    let log2_max_pic_order_cnt_lsb_minus4 = r.read_ue()?;
    if log2_max_pic_order_cnt_lsb_minus4 > 12 {
        return None;
    }
    let sub_layer_ordering_info_present = r.read_bit()?;
    let first_sub_layer = if sub_layer_ordering_info_present == 1 {
        0
    } else {
        max_sub_layers_minus1
    };
    for _ in first_sub_layer..=max_sub_layers_minus1 {
        r.read_ue()?; // sps_max_dec_pic_buffering_minus1
        r.read_ue()?; // sps_max_num_reorder_pics
        r.read_ue()?; // sps_max_latency_increase_plus1
    }
    let log2_min_cb_size_minus3 = r.read_ue()?;
    let log2_diff_max_min_cb_size = r.read_ue()?;
    for _ in 0..4 {
        // log2_min_luma_transform_block_size_minus3,
        // log2_diff_max_min_luma_transform_block_size,
        // max_transform_hierarchy_depth_inter,
        // max_transform_hierarchy_depth_intra
        r.read_ue()?;
    }
    Some(SpsHead {
        chroma_format_idc,
        log2_max_pic_order_cnt_lsb_minus4,
        ctb_log2_size: log2_min_cb_size_minus3
            .saturating_add(log2_diff_max_min_cb_size)
            .saturating_add(3),
    })
}

fn parse_sps_rbsp(sps_payload: &[u8]) -> Option<HevcSpsVui> {
    let mut r = RbspReader::from_ebsp(sps_payload);
    let SpsHead {
        chroma_format_idc,
        log2_max_pic_order_cnt_lsb_minus4,
        ..
    } = read_sps_head(&mut r)?;
    if r.read_bit()? == 1 {
        // scaling_list_enabled_flag
        if r.read_bit()? == 1 {
            // sps_scaling_list_data_present_flag
            skip_scaling_list_data(&mut r)?;
        }
    }
    r.read_bit()?; // amp_enabled_flag
    r.read_bit()?; // sample_adaptive_offset_enabled_flag
    if r.read_bit()? == 1 {
        // pcm_enabled_flag
        r.skip_bits(4)?; // pcm_sample_bit_depth_luma_minus1
        r.skip_bits(4)?; // pcm_sample_bit_depth_chroma_minus1
        r.read_ue()?; // log2_min_pcm_luma_coding_block_size_minus3
        r.read_ue()?; // log2_diff_max_min_pcm_luma_coding_block_size
        r.read_bit()?; // pcm_loop_filter_disabled_flag
    }

    let num_short_term_ref_pic_sets = r.read_ue()?;
    if num_short_term_ref_pic_sets > 64 {
        return None;
    }
    // Only the counts are needed to stay aligned through later inter-predicted RPS entries.
    let mut num_delta_pocs = Vec::with_capacity(num_short_term_ref_pic_sets as usize);
    for idx in 0..num_short_term_ref_pic_sets {
        num_delta_pocs.push(parse_st_ref_pic_set(
            &mut r,
            idx,
            num_short_term_ref_pic_sets,
            &num_delta_pocs,
        )?);
    }

    if r.read_bit()? == 1 {
        // long_term_ref_pics_present_flag
        let num_long_term_ref_pics_sps = r.read_ue()?;
        if num_long_term_ref_pics_sps > 32 {
            return None;
        }
        let poc_lsb_bits = (log2_max_pic_order_cnt_lsb_minus4 + 4) as usize;
        for _ in 0..num_long_term_ref_pics_sps {
            r.skip_bits(poc_lsb_bits)?; // lt_ref_pic_poc_lsb_sps
            r.read_bit()?; // used_by_curr_pic_lt_sps_flag
        }
    }
    r.read_bit()?; // sps_temporal_mvp_enabled_flag
    r.read_bit()?; // strong_intra_smoothing_enabled_flag

    if r.read_bit()? == 0 {
        // vui_parameters_present_flag == 0
        return Some(HevcSpsVui {
            chroma_format_idc: chroma_format_idc as u8,
            video_full_range_flag: None,
            matrix_coeffs: None,
        });
    }

    parse_vui(&mut r, chroma_format_idc as u8)
}

fn parse_vui(r: &mut RbspReader, chroma_format_idc: u8) -> Option<HevcSpsVui> {
    if r.read_bit()? == 1 {
        // aspect_ratio_info_present_flag
        if r.read_bits(8)? == 255 {
            // aspect_ratio_idc == Extended_SAR
            r.skip_bits(16)?; // sar_width
            r.skip_bits(16)?; // sar_height
        }
    }
    if r.read_bit()? == 1 {
        // overscan_info_present_flag
        r.read_bit()?; // overscan_appropriate_flag
    }

    let mut video_full_range_flag = None;
    let mut matrix_coeffs = None;
    if r.read_bit()? == 1 {
        // video_signal_type_present_flag
        r.skip_bits(3)?; // video_format
        video_full_range_flag = Some(r.read_bit()? == 1);
        if r.read_bit()? == 1 {
            // colour_description_present_flag
            r.skip_bits(8)?; // colour_primaries
            r.skip_bits(8)?; // transfer_characteristics
            matrix_coeffs = Some(r.read_bits(8)? as u8);
        }
    }
    // Stop here on purpose. `chroma_loc_info`, timing, bitstream restriction and the remaining VUI
    // fields do not affect the range/matrix telemetry this parser exists for, and every field that
    // precedes the ones above has already been consumed with the correct width.

    Some(HevcSpsVui {
        chroma_format_idc,
        video_full_range_flag,
        matrix_coeffs,
    })
}

fn skip_profile_tier_level(
    r: &mut RbspReader,
    profile_present: bool,
    max_sub_layers_minus1: u32,
) -> Option<()> {
    if profile_present {
        r.skip_bits(2)?; // general_profile_space
        r.skip_bits(1)?; // general_tier_flag
        r.skip_bits(5)?; // general_profile_idc
        r.skip_bits(32)?; // general_profile_compatibility_flag[32]
        r.skip_bits(4)?; // progressive/interlaced/non_packed/frame_only constraint flags
        r.skip_bits(44)?; // general_reserved_zero_44bits / inbld flags
        r.skip_bits(8)?; // general_level_idc
    }

    let mut sub_profile_present = [false; 8];
    let mut sub_level_present = [false; 8];
    for i in 0..max_sub_layers_minus1 as usize {
        sub_profile_present[i] = r.read_bit()? == 1;
        sub_level_present[i] = r.read_bit()? == 1;
    }
    if max_sub_layers_minus1 > 0 {
        for _ in max_sub_layers_minus1..8 {
            r.skip_bits(2)?; // reserved_zero_2bits
        }
    }
    for i in 0..max_sub_layers_minus1 as usize {
        if sub_profile_present[i] {
            r.skip_bits(2 + 1 + 5 + 32 + 4 + 44)?; // sub_layer_profile_tier_level
        }
        if sub_level_present[i] {
            r.skip_bits(8)?; // sub_layer_level_idc
        }
    }
    Some(())
}

fn skip_scaling_list_data(r: &mut RbspReader) -> Option<()> {
    for size_id in 0..4usize {
        let matrix_step = if size_id == 3 { 3 } else { 1 };
        let mut matrix_id = 0usize;
        while matrix_id < 6 {
            if r.read_bit()? == 0 {
                // scaling_list_pred_mode_flag == 0
                r.read_ue()?; // scaling_list_pred_matrix_id_delta
            } else {
                let coef_num = 64usize.min(1usize << (4 + (size_id << 1)));
                if size_id > 1 {
                    r.skip_se()?; // scaling_list_dc_coef_minus8
                }
                for _ in 0..coef_num {
                    r.skip_se()?; // scaling_list_delta_coef
                }
            }
            matrix_id += matrix_step;
        }
    }
    Some(())
}

/// Parses one short-term reference picture set and returns its `NumDeltaPocs`.
fn parse_st_ref_pic_set(
    r: &mut RbspReader,
    idx: u32,
    num_short_term_ref_pic_sets: u32,
    num_delta_pocs: &[u32],
) -> Option<u32> {
    let inter_prediction = idx != 0 && r.read_bit()? == 1;
    if !inter_prediction {
        let num_negative_pics = r.read_ue()?;
        let num_positive_pics = r.read_ue()?;
        // Valid streams stay well below this; the cap only prevents a corrupt ue(v) from looping.
        if num_negative_pics > 64 || num_positive_pics > 64 {
            return None;
        }
        for _ in 0..num_negative_pics {
            r.read_ue()?; // delta_poc_s0_minus1
            r.read_bit()?; // used_by_curr_pic_s0_flag
        }
        for _ in 0..num_positive_pics {
            r.read_ue()?; // delta_poc_s1_minus1
            r.read_bit()?; // used_by_curr_pic_s1_flag
        }
        return Some(num_negative_pics + num_positive_pics);
    }

    let ref_idx = if idx == num_short_term_ref_pic_sets {
        let delta_idx_minus1 = r.read_ue()?;
        idx.checked_sub(delta_idx_minus1.checked_add(1)?)?
    } else {
        idx - 1
    };
    let ref_num_delta_pocs = *num_delta_pocs.get(ref_idx as usize)?;
    r.read_bit()?; // delta_rps_sign
    r.read_ue()?; // abs_delta_rps_minus1
    let mut count = 0u32;
    for _ in 0..=ref_num_delta_pocs {
        let used_by_curr = r.read_bit()? == 1;
        let use_delta = if used_by_curr {
            true
        } else {
            r.read_bit()? == 1 // use_delta_flag
        };
        if use_delta {
            count = count.saturating_add(1);
        }
    }
    Some(count)
}

/// Bit reader over an EBSP NAL payload with emulation-prevention bytes removed.
struct RbspReader {
    data: Vec<u8>,
    bit_pos: usize,
}

impl RbspReader {
    fn from_ebsp(nal_payload: &[u8]) -> Self {
        let mut rbsp = Vec::with_capacity(nal_payload.len());
        let mut zeros = 0u8;
        for &b in nal_payload {
            if zeros >= 2 && b == 0x03 {
                // emulation_prevention_three_byte
                zeros = 0;
                continue;
            }
            rbsp.push(b);
            if b == 0 {
                zeros = zeros.saturating_add(1).min(2);
            } else {
                zeros = 0;
            }
        }
        Self {
            data: rbsp,
            bit_pos: 0,
        }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte_idx = self.bit_pos >> 3;
        if byte_idx >= self.data.len() {
            return None;
        }
        let bit_idx = 7 - (self.bit_pos & 7);
        self.bit_pos += 1;
        Some(u32::from((self.data[byte_idx] >> bit_idx) & 1))
    }

    fn read_bits(&mut self, n: usize) -> Option<u32> {
        if n > 32 {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.read_bit()?;
        }
        Some(v)
    }

    fn skip_bits(&mut self, mut n: usize) -> Option<()> {
        while n > 0 {
            let take = n.min(32);
            self.read_bits(take)?;
            n -= take;
        }
        Some(())
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut zeros = 0usize;
        while self.read_bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let rest = self.read_bits(zeros)?;
        Some(((1u32 << zeros) - 1).checked_add(rest)?)
    }

    fn skip_se(&mut self) -> Option<()> {
        self.read_ue()?;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitWriter {
        bits: Vec<u8>,
    }

    impl BitWriter {
        fn new() -> Self {
            Self { bits: Vec::new() }
        }

        fn bit(&mut self, bit: u8) {
            self.bits.push(bit & 1);
        }

        fn bits(&mut self, value: u32, n: usize) {
            for i in (0..n).rev() {
                self.bit(((value >> i) & 1) as u8);
            }
        }

        fn zeros(&mut self, n: usize) {
            self.bits.extend(std::iter::repeat(0).take(n));
        }

        fn ue(&mut self, value: u32) {
            let code_num = value as u64 + 1;
            let leading_zeros = 63 - code_num.leading_zeros() as usize;
            self.zeros(leading_zeros);
            self.bits(code_num as u32, leading_zeros + 1);
        }

        fn se(&mut self, value: i32) {
            let code_num = if value <= 0 {
                ((-value) as u32) * 2
            } else {
                (value as u32) * 2 - 1
            };
            self.ue(code_num);
        }

        fn into_bytes(self) -> Vec<u8> {
            let mut out = vec![0u8; self.bits.len().div_ceil(8)];
            for (i, &bit) in self.bits.iter().enumerate() {
                out[i / 8] |= bit << (7 - (i % 8));
            }
            out
        }
    }

    fn rbsp_to_ebsp(rbsp: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut zeros = 0u8;
        for &b in rbsp {
            if zeros >= 2 && b <= 0x03 {
                out.push(0x03);
                zeros = 0;
            }
            out.push(b);
            if b == 0 {
                zeros += 1;
            } else {
                zeros = 0;
            }
        }
        out
    }

    fn annexb_sps(rbsp: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0, 0, 1, 0x42, 0x01]; // NAL type 33 (SPS), nuh_temporal_id_plus1 = 1
        out.extend_from_slice(&rbsp_to_ebsp(rbsp));
        out
    }

    fn write_profile_tier_level(w: &mut BitWriter, max_sub_layers_minus1: u8) {
        w.bits(0, 2); // general_profile_space
        w.bit(0); // general_tier_flag
        w.bits(1, 5); // general_profile_idc = Main
        w.bits(0xFFFF_FFFF, 32); // general_profile_compatibility_flag
        w.bits(0, 4); // progressive/interlaced/non_packed/frame_only
        w.zeros(44);
        w.bits(120, 8); // general_level_idc = 4.0

        let mut sub_profile = [false; 8];
        let mut sub_level = [false; 8];
        for i in 0..max_sub_layers_minus1 as usize {
            sub_profile[i] = i == 0;
            sub_level[i] = i == 0;
            w.bit(sub_profile[i] as u8);
            w.bit(sub_level[i] as u8);
        }
        if max_sub_layers_minus1 > 0 {
            for _ in max_sub_layers_minus1..8 {
                w.bits(0, 2); // reserved_zero_2bits
            }
        }
        for i in 0..max_sub_layers_minus1 as usize {
            if sub_profile[i] {
                w.bits(0, 2);
                w.bit(0);
                w.bits(1, 5);
                w.bits(0xFFFF_FFFF, 32);
                w.bits(0, 4);
                w.zeros(44);
            }
            if sub_level[i] {
                w.bits(93, 8); // sub_layer_level_idc
            }
        }
    }

    fn write_scaling_list_data(w: &mut BitWriter) {
        for size_id in 0..4usize {
            let matrix_step = if size_id == 3 { 3 } else { 1 };
            let mut matrix_id = 0usize;
            while matrix_id < 6 {
                if size_id == 0 && matrix_id == 0 {
                    w.bit(0); // scaling_list_pred_mode_flag
                    w.ue(0); // scaling_list_pred_matrix_id_delta
                } else {
                    w.bit(1); // scaling_list_pred_mode_flag
                    let coef_num = 64usize.min(1usize << (4 + (size_id << 1)));
                    if size_id > 1 {
                        w.se(-8); // scaling_list_dc_coef_minus8
                    }
                    for _ in 0..coef_num {
                        w.se(0); // scaling_list_delta_coef
                    }
                }
                matrix_id += matrix_step;
            }
        }
    }

    fn build_sps(full_range: bool, matrix_coeffs: u8, chroma_format_idc: u32, complex: bool) -> Vec<u8> {
        let mut w = BitWriter::new();
        w.bits(0, 4); // sps_video_parameter_set_id
        let max_sub_layers_minus1 = if complex { 1u32 } else { 0 };
        w.bits(max_sub_layers_minus1, 3);
        w.bit(1); // sps_temporal_id_nesting_flag
        write_profile_tier_level(&mut w, max_sub_layers_minus1 as u8);

        w.ue(0); // sps_seq_parameter_set_id
        w.ue(chroma_format_idc);
        if chroma_format_idc == 3 {
            w.bit(0); // separate_colour_plane_flag
        }
        w.ue(256); // pic_width_in_luma_samples
        w.ue(256); // pic_height_in_luma_samples
        w.bit(1); // conformance_window_flag
        w.ue(0);
        w.ue(0);
        w.ue(0);
        w.ue(8); // conf_win_bottom_offset -> 256 luma rows for 4:2:0
        w.ue(0); // bit_depth_luma_minus8
        w.ue(0); // bit_depth_chroma_minus8
        w.ue(4); // log2_max_pic_order_cnt_lsb_minus4 -> 8-bit POC LSBs
        w.bit(1); // sps_sub_layer_ordering_info_present_flag
        for _ in 0..=max_sub_layers_minus1 {
            w.ue(1); // sps_max_dec_pic_buffering_minus1
            w.ue(0); // sps_max_num_reorder_pics
            w.ue(0); // sps_max_latency_increase_plus1
        }
        w.ue(0); // log2_min_luma_coding_block_size_minus3 -> 8px
        w.ue(2); // log2_diff_max_min_luma_coding_block_size -> 32px CTB
        for _ in 0..4 {
            w.ue(0);
        }

        if complex {
            w.bit(1); // scaling_list_enabled_flag
            w.bit(1); // sps_scaling_list_data_present_flag
            write_scaling_list_data(&mut w);
        } else {
            w.bit(0); // scaling_list_enabled_flag
        }
        w.bit(1); // amp_enabled_flag
        w.bit(1); // sample_adaptive_offset_enabled_flag
        if complex {
            w.bit(1); // pcm_enabled_flag
            w.bits(7, 4);
            w.bits(7, 4);
            w.ue(0);
            w.ue(0);
            w.bit(1); // pcm_loop_filter_disabled_flag
        } else {
            w.bit(0); // pcm_enabled_flag
        }

        if complex {
            w.ue(2); // num_short_term_ref_pic_sets
            // Set 0: 2 negative pictures, 1 positive picture.
            w.ue(2);
            w.ue(1);
            w.ue(0);
            w.bit(1);
            w.ue(1);
            w.bit(0);
            w.ue(0);
            w.bit(1);
            // Set 1: inter-predicted from set 0, 4 delta flags.
            w.bit(1); // inter_ref_pic_set_prediction_flag
            w.bit(0); // delta_rps_sign
            w.ue(0); // abs_delta_rps_minus1
            w.bit(1); // used_by_curr_pic_flag[0]
            w.bit(0); // used_by_curr_pic_flag[1]
            w.bit(1); // use_delta_flag[1]
            w.bit(0); // used_by_curr_pic_flag[2]
            w.bit(0); // use_delta_flag[2]
            w.bit(1); // used_by_curr_pic_flag[3]
        } else {
            w.ue(0); // num_short_term_ref_pic_sets
        }

        if complex {
            w.bit(1); // long_term_ref_pics_present_flag
            w.ue(1); // num_long_term_ref_pics_sps
            w.bits(0, 8); // lt_ref_pic_poc_lsb_sps
            w.bit(1); // used_by_curr_pic_lt_sps_flag
        } else {
            w.bit(0); // long_term_ref_pics_present_flag
        }
        w.bit(1); // sps_temporal_mvp_enabled_flag
        w.bit(0); // strong_intra_smoothing_enabled_flag

        w.bit(1); // vui_parameters_present_flag
        w.bit(0); // aspect_ratio_info_present_flag
        w.bit(0); // overscan_info_present_flag
        w.bit(1); // video_signal_type_present_flag
        w.bits(5, 3); // video_format
        w.bit(full_range as u8);
        w.bit(1); // colour_description_present_flag
        w.bits(1, 8); // colour_primaries
        w.bits(1, 8); // transfer_characteristics
        w.bits(matrix_coeffs as u32, 8);
        w.into_bytes()
    }

    #[test]
    fn parses_limited_range_bt709_420_sps() {
        let sps = build_sps(false, 1, 1, false);
        let info = parse_hevc_sps_vui(&annexb_sps(&sps)).expect("SPS should parse");
        assert_eq!(info.chroma_format_idc, 1);
        assert_eq!(info.video_full_range_flag, Some(false));
        assert_eq!(info.matrix_coeffs, Some(1));
    }

    #[test]
    fn parses_full_range_bt2020_444_sps_with_scaling_lists_and_rps() {
        let sps = build_sps(true, 9, 3, true);
        let info = parse_hevc_sps_vui(&annexb_sps(&sps)).expect("SPS should parse");
        assert_eq!(info.chroma_format_idc, 3);
        assert_eq!(info.video_full_range_flag, Some(true));
        assert_eq!(info.matrix_coeffs, Some(9));
    }

    #[test]
    fn reads_the_coding_tree_block_size() {
        for complex in [false, true] {
            let sps = build_sps(false, 1, 1, complex);
            assert_eq!(parse_hevc_sps_ctb_size(&annexb_sps(&sps)), Some(32));
        }
        assert_eq!(parse_hevc_sps_ctb_size(&[]), None);
    }

    #[test]
    fn returns_none_without_sps_or_with_truncated_payload() {
        assert!(parse_hevc_sps_vui(&[]).is_none());
        assert!(parse_hevc_sps_vui(&[0, 0, 0, 1, 0x40, 0x01, 0xAA]).is_none());
        let sps = build_sps(false, 1, 1, false);
        assert!(parse_hevc_sps_vui(&annexb_sps(&sps)[..8]).is_none());
    }

    #[test]
    fn emulation_prevention_bytes_are_removed_before_bit_reading() {
        let r = RbspReader::from_ebsp(&[0x00, 0x00, 0x03, 0x00]);
        assert_eq!(r.data, vec![0x00, 0x00, 0x00]);
        let r = RbspReader::from_ebsp(&[0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x02]);
        assert_eq!(r.data, vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x02]);
    }

    #[test]
    fn missing_video_signal_type_reports_unknown_range_and_matrix() {
        let mut w = BitWriter::new();
        w.bits(0, 4);
        w.bits(0, 3);
        w.bit(1);
        write_profile_tier_level(&mut w, 0);
        w.ue(0);
        w.ue(1);
        w.ue(64);
        w.ue(64);
        w.bit(0); // no conformance window
        w.ue(0);
        w.ue(0);
        w.ue(0); // log2_max_pic_order_cnt_lsb_minus4
        w.bit(0); // sps_sub_layer_ordering_info_present_flag
        w.ue(0);
        w.ue(0);
        w.ue(0);
        for _ in 0..6 {
            w.ue(0);
        }
        w.bit(0); // scaling_list_enabled_flag
        w.bit(0); // amp_enabled_flag
        w.bit(0); // sample_adaptive_offset_enabled_flag
        w.bit(0); // pcm_enabled_flag
        w.ue(0); // num_short_term_ref_pic_sets
        w.bit(0); // long_term_ref_pics_present_flag
        w.bit(0); // sps_temporal_mvp_enabled_flag
        w.bit(0); // strong_intra_smoothing_enabled_flag
        w.bit(1); // vui_parameters_present_flag
        w.bit(0); // aspect_ratio_info_present_flag
        w.bit(0); // overscan_info_present_flag
        w.bit(0); // video_signal_type_present_flag
        let info = parse_hevc_sps_vui(&annexb_sps(&w.into_bytes())).expect("SPS should parse");
        assert_eq!(info.chroma_format_idc, 1);
        assert_eq!(info.video_full_range_flag, None);
        assert_eq!(info.matrix_coeffs, None);
    }
}