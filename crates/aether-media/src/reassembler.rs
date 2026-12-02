use crate::packetizer::MediaError;
use aether_proto::{
    VideoShardHeader, FLAG_KEYFRAME, FLAG_PARITY, FLAG_SYNTHETIC, FLAG_YUV444, VIDEO_HEADER_LEN,
};
use bytes::{Bytes, BytesMut};
use reed_solomon_simd::ReedSolomonDecoder;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct ReassembledFrame {
    pub frame_seq: u32,
    pub is_keyframe: bool,
    pub is_yuv444: bool,
    /// Re-encoded from a cached surface (idle flush / PLI); exclude from delay-based ABR.
    pub is_synthetic: bool,
    pub capture_ts_us: u32,
    pub bitstream: Bytes,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ReceiverStatsSnapshot {
    pub highest_frame_seq: u32,
    pub loss_rate_permille: u16,
    pub estimated_queuing_delay_us: u32,
}

struct AssemblySlot {
    data_shards: usize,
    parity_shards: usize,
    shard_size: usize,
    flags: u8,
    capture_ts_us: u32,
    tail_real_len: Option<usize>,
    originals: Vec<Option<(Bytes, usize)>>,
    parities: Vec<Option<Bytes>>,
    received_total: usize,
    completed: bool,
}

pub struct FrameReassembler {
    max_window_frames: usize,
    highest_emitted_seq: Option<u32>,
    slots: BTreeMap<u32, AssemblySlot>,
    expected_shards_window: u64,
    missing_shards_window: u64,
    min_one_way_delta_us: Option<i64>,
    /// Minimum queuing delay observed since the last stats snapshot. Using the minimum instead of
    /// the most recent sample keeps a single stale-timestamp frame (idle flush / re-encode) from
    /// poisoning a whole second of ABR feedback.
    min_queuing_delay_us: Option<u32>,
}

impl FrameReassembler {
    pub fn new(max_window_frames: usize) -> Self {
        Self {
            max_window_frames: max_window_frames.max(2),
            highest_emitted_seq: None,
            slots: BTreeMap::new(),
            expected_shards_window: 0,
            missing_shards_window: 0,
            min_one_way_delta_us: None,
            min_queuing_delay_us: None,
        }
    }

    pub fn update_arrival_clock(&mut self, local_now_us: u32, capture_ts_us: u32) {
        let delta = i64::from(local_now_us.wrapping_sub(capture_ts_us) as i32);
        let base = match self.min_one_way_delta_us {
            Some(prev_min) => {
                if delta < prev_min {
                    delta
                } else {
                    // Slowly adapt baseline upward to account for clock drift
                    prev_min + ((delta - prev_min) >> 10)
                }
            }
            None => delta,
        };
        self.min_one_way_delta_us = Some(base);
        let queuing = (delta - base).max(0) as u32;
        self.min_queuing_delay_us = Some(match self.min_queuing_delay_us {
            Some(prev) => prev.min(queuing),
            None => queuing,
        });
    }

    pub fn snapshot_and_decay_stats(&mut self) -> ReceiverStatsSnapshot {
        let loss_permille = if self.expected_shards_window == 0 {
            0
        } else {
            ((self.missing_shards_window * 1000) / self.expected_shards_window).min(1000) as u16
        };
        // Exponentially decay counters so ABR reacts quickly to fresh network conditions
        self.expected_shards_window /= 2;
        self.missing_shards_window /= 2;
        ReceiverStatsSnapshot {
            highest_frame_seq: self.highest_emitted_seq.unwrap_or(0),
            loss_rate_permille: loss_permille,
            estimated_queuing_delay_us: self.min_queuing_delay_us.take().unwrap_or(0),
        }
    }

    pub fn push_datagram(
        &mut self,
        mut datagram: Bytes,
    ) -> Result<Option<ReassembledFrame>, MediaError> {
        let hdr = VideoShardHeader::decode(&datagram)?;
        let payload = datagram.split_off(VIDEO_HEADER_LEN);

        if let Some(emitted) = self.highest_emitted_seq {
            if hdr.frame_seq <= emitted {
                return Ok(None);
            }
        }

        let data_k = usize::from(hdr.data_shards);
        let total_n = usize::from(hdr.total_shards);
        let idx = usize::from(hdr.shard_index);
        if data_k == 0 || total_n < data_k || idx >= total_n || payload.is_empty() {
            return Ok(None);
        }
        let parity_m = total_n - data_k;
        let shard_size = payload.len();

        let slot = self.slots.entry(hdr.frame_seq).or_insert_with(|| AssemblySlot {
            data_shards: data_k,
            parity_shards: parity_m,
            shard_size,
            flags: hdr.flags & !FLAG_PARITY,
            capture_ts_us: hdr.capture_ts_us,
            tail_real_len: None,
            originals: vec![None; data_k],
            parities: vec![None; parity_m],
            received_total: 0,
            completed: false,
        });

        if slot.completed || payload.len() != slot.shard_size {
            return Ok(None);
        }

        if (hdr.flags & FLAG_PARITY) != 0 || idx >= data_k {
            let p_idx = idx.saturating_sub(data_k);
            if p_idx < slot.parity_shards && slot.parities[p_idx].is_none() {
                slot.tail_real_len = Some(usize::from(hdr.payload_len).min(shard_size));
                slot.parities[p_idx] = Some(payload);
                slot.received_total += 1;
            }
        } else {
            let real_len = usize::from(hdr.payload_len);
            if real_len > payload.len() {
                return Err(MediaError::PayloadLengthMismatch {
                    expected: real_len,
                    actual: payload.len(),
                });
            }
            if idx + 1 == data_k {
                slot.tail_real_len = Some(real_len);
            }
            if slot.originals[idx].is_none() {
                slot.originals[idx] = Some((payload, real_len));
                slot.received_total += 1;
            }
        }

        if slot.received_total < slot.data_shards {
            self.evict_overflow_slots();
            return Ok(None);
        }

        slot.completed = true;
        let missing_orig_count = slot.originals.iter().filter(|s| s.is_none()).count() as u64;
        self.expected_shards_window += slot.data_shards as u64;
        self.missing_shards_window += missing_orig_count;

        let frame = Self::reconstruct_frame(hdr.frame_seq, slot)?;
        self.highest_emitted_seq = Some(hdr.frame_seq);

        // Account for any skipped incomplete older frames before pruning them
        for (&old_seq, old_slot) in &self.slots {
            if old_seq < hdr.frame_seq && !old_slot.completed {
                let missed = old_slot
                    .data_shards
                    .saturating_sub(old_slot.received_total) as u64;
                self.expected_shards_window += old_slot.data_shards as u64;
                self.missing_shards_window += missed.max(1);
            }
        }
        self.slots.retain(|&seq, _| seq > hdr.frame_seq);
        Ok(Some(frame))
    }

    fn reconstruct_frame(seq: u32, slot: &AssemblySlot) -> Result<ReassembledFrame, MediaError> {
        let all_orig_present = slot.originals.iter().all(Option::is_some);
        let mut out = BytesMut::with_capacity(slot.data_shards * slot.shard_size);

        if all_orig_present {
            for orig in slot.originals.iter().flatten() {
                out.extend_from_slice(&orig.0[..orig.1]);
            }
        } else {
            let mut decoder =
                ReedSolomonDecoder::new(slot.data_shards, slot.parity_shards, slot.shard_size)?;
            for (idx, opt_orig) in slot.originals.iter().enumerate() {
                if let Some((bytes, _)) = opt_orig {
                    decoder.add_original_shard(idx, bytes)?;
                }
            }
            for (p_idx, opt_par) in slot.parities.iter().enumerate() {
                if let Some(bytes) = opt_par {
                    decoder.add_recovery_shard(p_idx, bytes)?;
                }
            }
            let decoded = decoder.decode()?;
            let restored: BTreeMap<usize, &[u8]> = decoded.restored_original_iter().collect();

            for idx in 0..slot.data_shards {
                if let Some((bytes, real_len)) = &slot.originals[idx] {
                    out.extend_from_slice(&bytes[..*real_len]);
                } else if let Some(&restored_bytes) = restored.get(&idx) {
                    let take_len = if idx + 1 == slot.data_shards {
                        slot.tail_real_len.unwrap_or(slot.shard_size)
                    } else {
                        slot.shard_size
                    };
                    out.extend_from_slice(&restored_bytes[..take_len.min(restored_bytes.len())]);
                }
            }
        }

        Ok(ReassembledFrame {
            frame_seq: seq,
            is_keyframe: (slot.flags & FLAG_KEYFRAME) != 0,
            is_yuv444: (slot.flags & FLAG_YUV444) != 0,
            is_synthetic: (slot.flags & FLAG_SYNTHETIC) != 0,
            capture_ts_us: slot.capture_ts_us,
            bitstream: out.freeze(),
        })
    }

    fn evict_overflow_slots(&mut self) {
        while self.slots.len() > self.max_window_frames {
            if let Some((&oldest_seq, oldest_slot)) = self.slots.iter().next() {
                let missed = oldest_slot
                    .data_shards
                    .saturating_sub(oldest_slot.received_total) as u64;
                self.expected_shards_window += oldest_slot.data_shards as u64;
                self.missing_shards_window += missed.max(1);
                self.slots.remove(&oldest_seq);
            }
        }
    }
}
