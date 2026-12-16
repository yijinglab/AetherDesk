//! Minimal pure-Rust AV1 Open Bitstream Unit (OBU) parser & access-unit utilities.
//!
//! Zero external dependencies (MIT-clean). Provides keyframe detection, Sequence Header
//! inspection, and Temporal Delimiter (`OBU_TEMPORAL_DELIMITER = 0x12 0x00`) normalization
//! for hardware AV1 encoders/decoders (NVDEC, AMD AMF, Intel oneVPL, Windows MF, VideoToolbox,
//! and Linux GStreamer VAAPI/NVENC).

/// AV1 Open Bitstream Unit type identifiers (AV1 Bitstream Spec §6.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObuType {
    SequenceHeader,
    TemporalDelimiter,
    FrameHeader,
    TileGroup,
    Metadata,
    Frame,
    RedundantFrameHeader,
    TileList,
    Padding,
    Unknown(u8),
}

impl ObuType {
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x0F {
            1 => Self::SequenceHeader,
            2 => Self::TemporalDelimiter,
            3 => Self::FrameHeader,
            4 => Self::TileGroup,
            5 => Self::Metadata,
            6 => Self::Frame,
            7 => Self::RedundantFrameHeader,
            8 => Self::TileList,
            15 => Self::Padding,
            other => Self::Unknown(other),
        }
    }
}

/// Decoded slice pointing to a single OBU payload inside an AV1 bitstream buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObuSlice<'a> {
    pub obu_type: ObuType,
    pub payload: &'a [u8],
}

/// Reads an unsigned AV1 LEB128 integer (`<= 8` bytes per AV1 spec §4.10.5).
/// Returns `(value, bytes_consumed)`.
pub fn read_leb128(data: &[u8]) -> Option<(usize, usize)> {
    let mut value: u64 = 0;
    for (idx, &byte) in data.iter().take(8).enumerate() {
        value |= u64::from(byte & 0x7F) << (idx * 7);
        if (byte & 0x80) == 0 {
            let val_usize = usize::try_from(value).ok()?;
            return Some((val_usize, idx + 1));
        }
    }
    None
}

/// Parses all complete OBUs from a raw AV1 OBU byte stream (size-delimited or trailing unsized OBU).
pub fn parse_obus(data: &[u8]) -> Vec<ObuSlice<'_>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let header = data[pos];
        pos += 1;
        // Bit 7 is `obu_forbidden_bit` (must be 0 in valid AV1 bitstreams).
        if (header & 0x80) != 0 {
            break;
        }
        let obu_type = ObuType::from_raw((header >> 3) & 0x0F);
        let has_extension = (header & 0x04) != 0;
        let has_size = (header & 0x02) != 0;
        if has_extension {
            if pos >= data.len() {
                break;
            }
            pos += 1;
        }
        let payload = if has_size {
            let Some((obu_size, leb_len)) = read_leb128(&data[pos..]) else {
                break;
            };
            pos += leb_len;
            let Some(end) = pos.checked_add(obu_size) else {
                break;
            };
            if end > data.len() {
                break;
            }
            let slice = &data[pos..end];
            pos = end;
            slice
        } else {
            let slice = &data[pos..];
            pos = data.len();
            slice
        };
        out.push(ObuSlice { obu_type, payload });
    }
    out
}

/// Returns `true` if `data` contains an `OBU_SEQUENCE_HEADER`.
pub fn has_av1_sequence_header(data: &[u8]) -> bool {
    parse_obus(data)
        .into_iter()
        .any(|obu| obu.obu_type == ObuType::SequenceHeader)
}

/// Returns `true` if `data` represents an AV1 random-access keyframe (either carries an
/// `OBU_SEQUENCE_HEADER` or an uncompressed `OBU_FRAME`/`OBU_FRAME_HEADER` with
/// `show_existing_frame == 0` and `frame_type == KEY_FRAME (0)`).
pub fn is_av1_keyframe(data: &[u8]) -> bool {
    let obus = parse_obus(data);
    for obu in obus {
        match obu.obu_type {
            ObuType::SequenceHeader => return true,
            ObuType::FrameHeader | ObuType::Frame => {
                if let Some(&b0) = obu.payload.first() {
                    let show_existing_frame = (b0 & 0x80) != 0;
                    let frame_type = (b0 >> 5) & 0x03;
                    if !show_existing_frame && frame_type == 0 {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Ensures an AV1 access unit starts with a 2-byte `OBU_TEMPORAL_DELIMITER` (`0x12, 0x00`), which
/// NVDEC, DXVA/MF, and GStreamer `av1parse` expect on temporal-unit boundaries.
pub fn ensure_av1_temporal_delimiter(data: &[u8]) -> Vec<u8> {
    if let Some(first) = parse_obus(data).first() {
        if first.obu_type == ObuType::TemporalDelimiter {
            return data.to_vec();
        }
    }
    let mut out = Vec::with_capacity(2 + data.len());
    out.push(0x12); // obu_type = 2 (TD), has_size = 1
    out.push(0x00); // obu_size = 0
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128_decodes_single_and_multi_byte_sizes() {
        assert_eq!(read_leb128(&[0x00]), Some((0, 1)));
        assert_eq!(read_leb128(&[0x7F]), Some((127, 1)));
        assert_eq!(read_leb128(&[0x80, 0x01]), Some((128, 2)));
        assert_eq!(read_leb128(&[0xAC, 0x02]), Some((300, 2)));
        assert_eq!(read_leb128(&[0xFF; 8]), None);
    }

    #[test]
    fn parses_sequence_header_keyframe_and_inter_frame() {
        // TD (size 0) + SequenceHeader (size 4) + Frame (size 3, keyframe byte 0x00)
        let kf = [
            0x12, 0x00, // OBU_TEMPORAL_DELIMITER
            0x0A, 0x04, 0x00, 0x00, 0x00, 0x00, // OBU_SEQUENCE_HEADER (type 1, has_size)
            0x32, 0x03, 0x00, 0xAA, 0xBB, // OBU_FRAME (type 6, has_size, KEY_FRAME)
        ];
        let obus = parse_obus(&kf);
        assert_eq!(obus.len(), 3);
        assert_eq!(obus[0].obu_type, ObuType::TemporalDelimiter);
        assert_eq!(obus[1].obu_type, ObuType::SequenceHeader);
        assert_eq!(obus[2].obu_type, ObuType::Frame);
        assert!(has_av1_sequence_header(&kf));
        assert!(is_av1_keyframe(&kf));

        // Inter frame: TD + OBU_FRAME with show_existing=0, frame_type=1 (INTER_FRAME -> 0x20)
        let inter = [
            0x12, 0x00, // TD
            0x32, 0x02, 0x20, 0x11, // OBU_FRAME INTER
        ];
        assert!(!has_av1_sequence_header(&inter));
        assert!(!is_av1_keyframe(&inter));
    }

    #[test]
    fn temporal_delimiter_is_prepended_only_when_missing() {
        let raw = [0x0A, 0x02, 0x10, 0x20];
        let with_td = ensure_av1_temporal_delimiter(&raw);
        assert_eq!(&with_td[..2], &[0x12, 0x00]);
        assert_eq!(&with_td[2..], &raw);
        // Calling again must be idempotent.
        assert_eq!(ensure_av1_temporal_delimiter(&with_td), with_td);
    }
}
