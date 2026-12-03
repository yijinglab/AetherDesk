//! Optional raw bitstream capture, to tell *where* a visual artifact is introduced.
//!
//! With `AETHER_DUMP_H264=<path prefix>` set, the Host writes every encoded packet's Annex-B payload
//! to `<prefix>.host.h264` and the Viewer writes what it received (after FEC reassembly, before
//! decoding) to `<prefix>.viewer.h264`. Both files open directly in ffmpeg/ffplay. If the Host file
//! looks clean and the Viewer file does not, the damage happens on the network side; if both are
//! clean, the Viewer's decoder or renderer is at fault; if the Host file is already bad, the
//! encoder is.

use std::{fs::File, io::Write, path::Path};

/// Stops writing after this many bytes so a forgotten variable cannot fill the disk.
const MAX_DUMP_BYTES: u64 = 96 * 1024 * 1024;

/// Returns the Annex-B payload of an H.264 / HEVC video packet (the packet minus its codec header).
/// Other packet kinds (such as the 4:4:4 tile codec) are not raw Annex-B and yield `None`.
pub fn packet_payload(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() <= crate::CODEC_HEADER_LEN {
        return None;
    }
    match packet[0] {
        crate::CODEC_TAG_H264_I420 | crate::CODEC_TAG_HEVC_I420 => {
            Some(&packet[crate::CODEC_HEADER_LEN..])
        }
        _ => None,
    }
}

pub struct BitstreamDump {
    file: File,
    written: u64,
}

impl BitstreamDump {
    /// Opens `<AETHER_DUMP_H264>.<side>.h264` when the variable is set, otherwise `None`.
    pub fn from_env(side: &str) -> Option<Self> {
        let prefix = std::env::var_os("AETHER_DUMP_H264")?;
        let mut path = prefix.into_os_string();
        path.push(format!(".{side}.h264"));
        match Self::create(Path::new(&path)) {
            Ok(dump) => {
                tracing::warn!(
                    "AETHER_DUMP_H264 is set: writing the {side} bitstream to {}",
                    Path::new(&path).display()
                );
                Some(dump)
            }
            Err(err) => {
                tracing::warn!("cannot open bitstream dump {}: {err}", Path::new(&path).display());
                None
            }
        }
    }

    pub fn create(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            file: File::create(path)?,
            written: 0,
        })
    }

    /// Appends the packet's payload. Silently ignores packets that are not H.264 / HEVC and stops
    /// once the size cap is reached.
    pub fn write_packet(&mut self, packet: &[u8]) {
        if self.written >= MAX_DUMP_BYTES {
            return;
        }
        let Some(payload) = packet_payload(packet) else {
            return;
        };
        if self.file.write_all(payload).is_ok() {
            self.written += payload.len() as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![tag, 0x01, 0, 0, 6, 0x26, 0, 0, 3, 0x74];
        assert_eq!(p.len(), crate::CODEC_HEADER_LEN);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn test_payload_is_the_packet_minus_the_codec_header() {
        let p = packet(crate::CODEC_TAG_H264_I420, &[0, 0, 0, 1, 0x67, 0x64]);
        assert_eq!(packet_payload(&p), Some(&[0u8, 0, 0, 1, 0x67, 0x64][..]));
        let h = packet(crate::CODEC_TAG_HEVC_I420, &[0, 0, 0, 1, 0x40]);
        assert_eq!(packet_payload(&h), Some(&[0u8, 0, 0, 1, 0x40][..]));
    }

    #[test]
    fn test_tile_codec_and_short_packets_are_not_dumped() {
        assert_eq!(packet_payload(&packet(crate::CODEC_TAG_TILE_YUV444, &[1, 2, 3])), None);
        assert_eq!(packet_payload(&[crate::CODEC_TAG_H264_I420; 4]), None);
        let header_only = packet(crate::CODEC_TAG_H264_I420, &[]);
        assert_eq!(packet_payload(&header_only), None);
    }

    #[test]
    fn test_dump_file_contains_exactly_the_concatenated_payloads() {
        let path = std::env::temp_dir().join(format!("aether-dump-test-{}.h264", std::process::id()));
        {
            let mut dump = BitstreamDump::create(&path).unwrap();
            dump.write_packet(&packet(crate::CODEC_TAG_H264_I420, &[0, 0, 0, 1, 0x65, 0xAA]));
            dump.write_packet(&packet(crate::CODEC_TAG_TILE_YUV444, &[9, 9, 9]));
            dump.write_packet(&packet(crate::CODEC_TAG_H264_I420, &[0, 0, 0, 1, 0x41, 0xBB]));
        }
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(bytes, vec![0, 0, 0, 1, 0x65, 0xAA, 0, 0, 0, 1, 0x41, 0xBB]);
    }
}
