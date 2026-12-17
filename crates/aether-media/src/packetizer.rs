use aether_proto::{
    ProtoError, VideoShardHeader, FLAG_KEYFRAME, FLAG_PARITY, FLAG_SYNTHETIC, FLAG_YUV444,
    VIDEO_HEADER_LEN,
};
use bytes::{Bytes, BytesMut};
use reed_solomon_simd::ReedSolomonEncoder;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("protocol framing error: {0}")]
    Proto(#[from] ProtoError),
    #[error("shard payload length mismatch: header={expected}, buffer={actual}")]
    PayloadLengthMismatch { expected: usize, actual: usize },
    #[error("SIMD Reed-Solomon codec error: {0}")]
    ReedSolomon(#[from] reed_solomon_simd::Error),
}

/// Splits an encoded video frame (H.265 / AV1 / H.264 NALU) into MTU-safe QUIC datagrams
/// with 2-byte aligned Reed-Solomon SIMD forward error correction parity shards.
pub fn packetize_frame_with_fec(
    bitstream: &[u8],
    stream_id: u16,
    frame_seq: u32,
    capture_ts_us: u32,
    is_keyframe: bool,
    is_yuv444: bool,
    is_synthetic: bool,
    max_datagram_size: usize,
    fec_redundancy_ratio: f32,
) -> Result<Vec<Bytes>, MediaError> {
    let clamped_mtu = max_datagram_size.clamp(256, 1400);
    // Reed-Solomon SIMD requires shard byte length to be a non-zero multiple of 2.
    // Shrink shard_size for compact H.264 P-frames (< MTU) so a 200-byte delta isn't padded to 1200 bytes.
    let max_shard_size = ((clamped_mtu - VIDEO_HEADER_LEN) & !1).max(64);
    let shard_size = if bitstream.len() + 2 < max_shard_size {
        ((bitstream.len() + 3) & !1).max(64)
    } else {
        max_shard_size
    };

    let data_shards = if bitstream.is_empty() {
        1
    } else {
        bitstream.len().div_ceil(shard_size)
    };

    // Reed-Solomon SIMD parity calculation with small-frame Binomial variance protection
    // under extreme cross-ISP packet loss (25-30%): small frames (`K <= 6`) have high tail
    // variance at negligible byte cost, so padding them prevents micro-stutters.
    let parity_shards = if fec_redundancy_ratio <= 0.001 {
        0
    } else {
        let base = ((data_shards as f32 * fec_redundancy_ratio).ceil() as usize).max(1);
        let boosted = if fec_redundancy_ratio >= 0.35 {
            match data_shards {
                1 => base.max(3),
                2 => base.max(4),
                3 => base.max(5),
                4..=6 => base.saturating_add(1),
                _ => base,
            }
        } else {
            base
        };
        boosted.clamp(1, 256)
    };
    let total_shards = data_shards + parity_shards;

    let mut base_flags = 0u8;
    if is_keyframe {
        base_flags |= FLAG_KEYFRAME;
    }
    if is_yuv444 {
        base_flags |= FLAG_YUV444;
    }
    if is_synthetic {
        base_flags |= FLAG_SYNTHETIC;
    }

    let mut datagrams = Vec::with_capacity(total_shards);
    let mut aligned_originals: Vec<Vec<u8>> = Vec::with_capacity(data_shards);

    for idx in 0..data_shards {
        let start = idx * shard_size;
        let end = ((idx + 1) * shard_size).min(bitstream.len());
        let slice = if start < bitstream.len() {
            &bitstream[start..end]
        } else {
            &[]
        };

        // Store exact 2-byte length prefix inside the last shard if parity is used so recovered
        // last shard knows exact unpadded byte count even when original last shard is lost!
        let mut shard_buf = vec![0u8; shard_size];
        shard_buf[..slice.len()].copy_from_slice(slice);
        if idx + 1 == data_shards && slice.len() + 2 <= shard_size {
            let len_bytes = (slice.len() as u16).to_be_bytes();
            shard_buf[shard_size - 2] = len_bytes[0];
            shard_buf[shard_size - 1] = len_bytes[1];
        }

        let mut buf = BytesMut::with_capacity(VIDEO_HEADER_LEN + shard_size);
        let hdr = VideoShardHeader {
            flags: base_flags,
            stream_id,
            frame_seq,
            data_shards: data_shards as u16,
            total_shards: total_shards as u16,
            shard_index: idx as u16,
            payload_len: slice.len() as u16,
            capture_ts_us,
        };
        hdr.encode(&mut buf);
        buf.extend_from_slice(&shard_buf);
        datagrams.push(buf.freeze());
        aligned_originals.push(shard_buf);
    }

    if parity_shards > 0 {
        let mut encoder = ReedSolomonEncoder::new(data_shards, parity_shards, shard_size)?;
        for orig in &aligned_originals {
            encoder.add_original_shard(orig)?;
        }
        let encoded = encoder.encode()?;
        for (p_idx, parity_bytes) in encoded.recovery_iter().enumerate() {
            let mut buf = BytesMut::with_capacity(VIDEO_HEADER_LEN + shard_size);
            // Encode last-shard true byte length in parity `payload_len` field so receiver always
            // knows exact tail byte length even when the last original shard was lost!
            let tail_real_len = bitstream.len().saturating_sub((data_shards - 1) * shard_size);
            let hdr = VideoShardHeader {
                flags: base_flags | FLAG_PARITY,
                stream_id,
                frame_seq,
                data_shards: data_shards as u16,
                total_shards: total_shards as u16,
                shard_index: (data_shards + p_idx) as u16,
                payload_len: tail_real_len as u16,
                capture_ts_us,
            };
            hdr.encode(&mut buf);
            buf.extend_from_slice(parity_bytes);
            datagrams.push(buf.freeze());
        }
    }

    Ok(datagrams)
}
