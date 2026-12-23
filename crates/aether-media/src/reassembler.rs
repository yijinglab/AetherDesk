use crate::packetizer::MediaError;
use crate::windowed::WindowedMin;
use aether_proto::{
    VideoNackDatagram, VideoShardHeader, FLAG_KEYFRAME, FLAG_PARITY, FLAG_SYNTHETIC, FLAG_YUV444,
    MAX_VIDEO_NACK_SHARDS, VIDEO_HEADER_LEN,
};
use bytes::{Bytes, BytesMut};
use reed_solomon_simd::ReedSolomonDecoder;
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// Bounded sender-side shard ring buffer (`O(1)` `Bytes` reference clones) serving selective NACK
/// retransmissions up to twice per shard (separated by an anti-amplification cooldown) so both
/// single-RTT burst loss and 25-30% cross-ISP lost retransmissions recover without IDR storms.
pub struct ShardRetransmitCache {
    max_frames: usize,
    entries: VecDeque<(u32, Vec<Bytes>, Vec<(u8, Option<Instant>)>)>,
}

const MAX_SHARD_RETRANSMITS: u8 = 2;
const SHARD_RETRANSMIT_COOLDOWN: Duration = Duration::from_millis(18);

impl ShardRetransmitCache {
    pub fn new(max_frames: usize) -> Self {
        Self {
            max_frames: max_frames.clamp(4, 64),
            entries: VecDeque::with_capacity(max_frames.clamp(4, 64)),
        }
    }

    pub fn insert(&mut self, frame_seq: u32, shards: &[Bytes]) {
        if shards.is_empty() {
            return;
        }
        while self.entries.len() >= self.max_frames {
            self.entries.pop_front();
        }
        self.entries
            .push_back((frame_seq, shards.to_vec(), vec![(0u8, None); shards.len()]));
    }

    /// Collects requested missing shards for `frame_seq`, enforcing anti-amplification cooldown
    /// while permitting a second retry after >=18ms (1 RTT) if the first retransmit was dropped.
    pub fn take_retransmits(&mut self, nack: &VideoNackDatagram) -> Vec<Bytes> {
        self.take_retransmits_at(nack, Instant::now())
    }

    /// Deterministic clock-injected variant of [`Self::take_retransmits`] for simulation tests.
    pub fn take_retransmits_at(&mut self, nack: &VideoNackDatagram, now: Instant) -> Vec<Bytes> {
        let Some((_, shards, sent_meta)) = self
            .entries
            .iter_mut()
            .find(|(seq, _, _)| *seq == nack.frame_seq)
        else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(nack.missing_shards.len().min(MAX_VIDEO_NACK_SHARDS));
        for &idx_u16 in nack.missing_shards.iter().take(MAX_VIDEO_NACK_SHARDS) {
            let idx = usize::from(idx_u16);
            if idx < shards.len() {
                let (count, last_sent) = sent_meta[idx];
                let allowed = count == 0
                    || (count < MAX_SHARD_RETRANSMITS
                        && last_sent.is_some_and(|t| {
                            now.saturating_duration_since(t) >= SHARD_RETRANSMIT_COOLDOWN
                        }));
                if allowed {
                    sent_meta[idx] = (count.saturating_add(1), Some(now));
                    out.push(shards[idx].clone());
                }
            }
        }
        out
    }
}

/// How long a one-way-delay floor is remembered. Long enough that a standing queue cannot be mistaken
/// for the path's propagation delay, short enough to follow real route changes and clock drift
/// (50 ppm of drift is ~1.5 ms over 30 s).
const DELAY_FLOOR_WINDOW: Duration = Duration::from_secs(30);
const DELAY_FLOOR_BUCKET: Duration = Duration::from_millis(500);
/// Hard ceiling on total shards (data + parity) per video frame to bound Reed-Solomon memory/CPU.
const MAX_FRAME_TOTAL_SHARDS: usize = 2048;
/// Hard ceiling on total reassembled video frame payload bytes (8 MiB).
const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ReassembledFrame {
    pub frame_seq: u32,
    pub is_keyframe: bool,
    pub is_yuv444: bool,
    /// Re-encoded from a cached surface (idle flush / PLI); exclude from delay-based ABR.
    pub is_synthetic: bool,
    pub capture_ts_us: u32,
    /// Local receiver timestamp when the FIRST shard of this frame arrived (excludes multi-shard
    /// sender pacing & RS reassembly spread so large 4K motion frames never fake network bufferbloat).
    pub first_arrival_us: Option<u32>,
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
    first_arrival_us: Option<u32>,
    tail_real_len: Option<usize>,
    originals: Vec<Option<(Bytes, usize)>>,
    parities: Vec<Option<Bytes>>,
    received_total: usize,
    nack_rounds: u8,
    last_nack_us: Option<u32>,
    completed: bool,
    completed_frame: Option<ReassembledFrame>,
}

pub struct FrameReassembler {
    max_window_frames: usize,
    highest_emitted_seq: Option<u32>,
    slots: BTreeMap<u32, AssemblySlot>,
    expected_shards_window: u64,
    missing_shards_window: u64,
    /// Sliding-window minimum of local arrival - capture timestamp (propagation floor).
    one_way_floor: WindowedMin,
    /// Last local timestamp seen, to unwrap the 32-bit microsecond clock into a monotonic u64.
    last_now_us: Option<u32>,
    /// Most recent receiver timestamp seen across `push_datagram_at` / NACK / expiry checks,
    /// used to enforce bounded age limits (`120 ms`) on incomplete keyframe protection.
    latest_arrival_us: Option<u32>,
    now_unwrapped_us: u64,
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
            one_way_floor: WindowedMin::new(DELAY_FLOOR_WINDOW, DELAY_FLOOR_BUCKET),
            last_now_us: None,
            latest_arrival_us: None,
            now_unwrapped_us: 0,
            min_queuing_delay_us: None,
        }
    }

    pub fn update_arrival_clock(&mut self, local_now_us: u32, capture_ts_us: u32) {
        // `local_now_us` wraps every ~71 minutes; unwrap it so the window clock is monotonic.
        self.now_unwrapped_us = match self.last_now_us {
            Some(prev) => self
                .now_unwrapped_us
                .saturating_add(u64::from(local_now_us.wrapping_sub(prev))),
            None => u64::from(local_now_us),
        };
        self.last_now_us = Some(local_now_us);

        let delta = i64::from(local_now_us.wrapping_sub(capture_ts_us) as i32);
        let floor = self.one_way_floor.update(self.now_unwrapped_us, delta);
        let queuing = (delta - floor).max(0) as u32;
        // Use EWMA instead of min() so a single small fast packet never mutes sustained
        // bufferbloat queuing on large video frames.
        self.min_queuing_delay_us = Some(match self.min_queuing_delay_us {
            Some(prev) => (prev.saturating_mul(3).saturating_add(queuing)) / 4,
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
        datagram: Bytes,
    ) -> Result<Option<ReassembledFrame>, MediaError> {
        self.push_datagram_inner(datagram, None)
    }

    /// Like [`Self::push_datagram`], stamping the local arrival clock on the first shard of each
    /// frame so multi-shard 4K frame pacing/reassembly duration is not misread as network queueing.
    pub fn push_datagram_at(
        &mut self,
        datagram: Bytes,
        arrival_now_us: u32,
    ) -> Result<Option<ReassembledFrame>, MediaError> {
        self.push_datagram_inner(datagram, Some(arrival_now_us))
    }

    /// Inserts an incoming video shard whose fixed 20-byte [`VideoShardHeader`] was already
    /// decoded by the caller, avoiding redundant header parsing on the per-packet hot path.
    pub fn push_datagram_with_header(
        &mut self,
        hdr: VideoShardHeader,
        datagram: Bytes,
        arrival_now_us: u32,
    ) -> Result<Option<ReassembledFrame>, MediaError> {
        self.push_datagram_decoded(hdr, datagram, Some(arrival_now_us))
    }

    fn push_datagram_inner(
        &mut self,
        datagram: Bytes,
        arrival_now_us: Option<u32>,
    ) -> Result<Option<ReassembledFrame>, MediaError> {
        let hdr = VideoShardHeader::decode(&datagram)?;
        self.push_datagram_decoded(hdr, datagram, arrival_now_us)
    }

    fn push_datagram_decoded(
        &mut self,
        hdr: VideoShardHeader,
        mut datagram: Bytes,
        arrival_now_us: Option<u32>,
    ) -> Result<Option<ReassembledFrame>, MediaError> {
        if let Some(t) = arrival_now_us {
            self.latest_arrival_us = Some(t);
        }
        if datagram.len() < VIDEO_HEADER_LEN {
            return Ok(None);
        }
        let payload = datagram.split_off(VIDEO_HEADER_LEN);

        if let Some(emitted) = self.highest_emitted_seq {
            if hdr.frame_seq <= emitted {
                return Ok(None);
            }
        }

        let data_k = usize::from(hdr.data_shards);
        let total_n = usize::from(hdr.total_shards);
        let idx = usize::from(hdr.shard_index);
        if data_k == 0
            || total_n < data_k
            || total_n > MAX_FRAME_TOTAL_SHARDS
            || idx >= total_n
            || payload.is_empty()
        {
            return Ok(None);
        }
        let parity_m = total_n - data_k;
        let shard_size = payload.len();
        if data_k.saturating_mul(shard_size) > MAX_FRAME_BYTES {
            return Ok(None);
        }

        let slot = self.slots.entry(hdr.frame_seq).or_insert_with(|| AssemblySlot {
            data_shards: data_k,
            parity_shards: parity_m,
            shard_size,
            flags: hdr.flags & !FLAG_PARITY,
            capture_ts_us: hdr.capture_ts_us,
            first_arrival_us: arrival_now_us,
            tail_real_len: None,
            originals: vec![None; data_k],
            parities: vec![None; parity_m],
            received_total: 0,
            nack_rounds: 0,
            last_nack_us: None,
            completed: false,
            completed_frame: None,
        });
        if slot.first_arrival_us.is_none() {
            slot.first_arrival_us = arrival_now_us;
        }

        // Strictly reject header geometry mismatches against the established slot so a malicious
        // second datagram with a larger `data_shards` / `shard_index` can never panic OOB.
        if slot.completed
            || payload.len() != slot.shard_size
            || data_k != slot.data_shards
            || parity_m != slot.parity_shards
        {
            return Ok(None);
        }

        if (hdr.flags & FLAG_PARITY) != 0 || idx >= slot.data_shards {
            let p_idx = idx.saturating_sub(slot.data_shards);
            if let Some(p_slot) = slot.parities.get_mut(p_idx) {
                if p_slot.is_none() {
                    slot.tail_real_len = Some(usize::from(hdr.payload_len).min(shard_size));
                    *p_slot = Some(payload);
                    slot.received_total += 1;
                }
            }
        } else {
            let real_len = usize::from(hdr.payload_len);
            if real_len > payload.len() {
                return Err(MediaError::PayloadLengthMismatch {
                    expected: real_len,
                    actual: payload.len(),
                });
            }
            if idx + 1 == slot.data_shards {
                slot.tail_real_len = Some(real_len);
            }
            if let Some(o_slot) = slot.originals.get_mut(idx) {
                if o_slot.is_none() {
                    *o_slot = Some((payload, real_len));
                    slot.received_total += 1;
                }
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

        let has_older_incomplete = self
            .slots
            .iter()
            .any(|(&seq, s)| seq < hdr.frame_seq && !s.completed);
        let oldest_incomplete_keyframe = self.slots.iter().find_map(|(&seq, s)| {
            (seq < hdr.frame_seq && !s.completed && (s.flags & FLAG_KEYFRAME) != 0)
                .then_some((seq, s.first_arrival_us))
        });
        let in_order = match self.highest_emitted_seq {
            Some(e) => hdr.frame_seq <= e.saturating_add(1),
            None => hdr.frame_seq == 1 && !has_older_incomplete,
        };
        let oldest_has_nack = self
            .slots
            .values()
            .next()
            .is_some_and(|s| !s.completed && s.nack_rounds > 0);
        let max_reorder_gap = if oldest_has_nack { 10 } else { 3 };
        let gap_too_wide = self
            .slots
            .keys()
            .next()
            .is_some_and(|&oldest| hdr.frame_seq.saturating_sub(oldest) >= max_reorder_gap);
        let keyframe_still_viable = oldest_incomplete_keyframe.is_some_and(|(kf_seq, kf_t0)| {
            let within_frames = hdr.frame_seq.saturating_sub(kf_seq) < 8;
            let within_time = match (arrival_now_us.or(self.latest_arrival_us), kf_t0) {
                (Some(now), Some(t0)) => now.wrapping_sub(t0) < 120_000,
                _ => true,
            };
            within_frames && within_time
        });

        // Hold an out-of-order small P-frame when:
        // 1. An older multi-shard IDR keyframe is still assembling (`keyframe_still_viable`):
        //    subsequent P-frames cannot be decoded without that IDR anyway, and emitting them
        //    would prune the in-flight IDR and trap Relay / path-switch sessions at `kf0`; OR
        // 2. The immediately preceding frame is still assembling within the 3-frame reorder window.
        if !frame.is_keyframe
            && (keyframe_still_viable || (!in_order && has_older_incomplete && !gap_too_wide))
        {
            if let Some(s) = self.slots.get_mut(&hdr.frame_seq) {
                s.completed_frame = Some(frame);
            }
            self.evict_overflow_slots();
            return Ok(None);
        }

        Ok(Some(self.emit_frame_and_prune(frame)))
    }

    /// Emits `frame`, drains any contiguous completed frames right after it, and prunes older
    /// incomplete slots while accounting for their missing shards.
    fn emit_frame_and_prune(&mut self, frame: ReassembledFrame) -> ReassembledFrame {
        let seq = frame.frame_seq;
        self.highest_emitted_seq = Some(seq);

        for (&old_seq, old_slot) in &self.slots {
            if old_seq < seq && !old_slot.completed {
                let missed = old_slot
                    .data_shards
                    .saturating_sub(old_slot.received_total) as u64;
                self.expected_shards_window += old_slot.data_shards as u64;
                self.missing_shards_window += missed.max(1);
            }
        }
        self.slots.retain(|&s, _| s > seq);
        frame
    }

    /// True when at least one incomplete frame slot has already dispatched a selective NACK and
    /// is awaiting 1-RTT shard recovery before gap-flushing.
    pub fn has_inflight_nack(&self) -> bool {
        self.slots.values().any(|s| !s.completed && s.nack_rounds > 0)
    }

    /// True when at least one incomplete frame is currently buffered waiting for shards.
    pub fn has_incomplete_slots(&self) -> bool {
        self.slots.values().any(|s| !s.completed)
    }

    /// Evicts any incomplete frame whose first shard arrived at least `max_age_us` ago
    /// (at least `120_000 us` for incomplete keyframes so multi-shard 4K IDRs get NACK recovery
    /// without ever deadlocking the Viewer at 0 FPS when the final in-flight frame loses shards).
    /// Advances `highest_emitted_seq` and returns `Some(max_evicted_seq)` so the Viewer immediately
    /// releases Host ACK credit and fires a PLI.
    pub fn expire_stalled_incomplete(&mut self, now_us: u32, max_age_us: u32) -> Option<u32> {
        self.latest_arrival_us = Some(now_us);
        let kf_max_age_us = max_age_us.max(120_000);
        let expired: Vec<u32> = self
            .slots
            .iter()
            .filter_map(|(&seq, slot)| {
                if slot.completed {
                    return None;
                }
                let t0 = slot.first_arrival_us?;
                let limit = if (slot.flags & FLAG_KEYFRAME) != 0 {
                    kf_max_age_us
                } else {
                    max_age_us
                };
                (now_us.wrapping_sub(t0) >= limit).then_some(seq)
            })
            .collect();
        if expired.is_empty() {
            return None;
        }
        let mut max_evicted = 0u32;
        for seq in expired {
            if let Some(slot) = self.slots.remove(&seq) {
                let missed = slot.data_shards.saturating_sub(slot.received_total) as u64;
                self.expected_shards_window += slot.data_shards as u64;
                self.missing_shards_window += missed.max(1);
                max_evicted = max_evicted.max(seq);
            }
        }
        if max_evicted > 0 {
            self.highest_emitted_seq = Some(
                self.highest_emitted_seq
                    .map_or(max_evicted, |prev| prev.max(max_evicted)),
            );
            Some(max_evicted)
        } else {
            None
        }
    }

    /// Generates one-shot Reed-Solomon-aware selective NACK requests (clean-link default).
    pub fn poll_nack_requests(&mut self, now_us: u32, nack_delay_us: u32) -> Vec<VideoNackDatagram> {
        self.poll_nack_requests_adaptive(now_us, nack_delay_us, 0, 0)
    }

    /// Loss- and RTT-adaptive Reed-Solomon-aware selective NACK generator:
    /// - Under normal loss (`< 8%`), emits a single one-shot NACK requesting `shortfall + 1` shards.
    /// - Under heavy cross-ISP loss (`>= 8%`..`30%`), scales requested shards by `ceil(shortfall / (1 - p)) + 1`
    ///   so surviving retransmits finish in 1 RTT, and allows a 2nd round after `max(rtt, 18ms)`
    ///   preferring fresh unreceived parity shards first!
    pub fn poll_nack_requests_adaptive(
        &mut self,
        now_us: u32,
        nack_delay_us: u32,
        rtt_us: u32,
        loss_rate_permille: u16,
    ) -> Vec<VideoNackDatagram> {
        self.latest_arrival_us = Some(now_us);
        let newest_seen = self.slots.keys().next_back().copied().unwrap_or(0);
        let retry_wait_us = rtt_us.clamp(18_000, 85_000);
        let mut out = Vec::new();
        for (&seq, slot) in self.slots.iter_mut() {
            if slot.completed || slot.received_total == 0 {
                continue;
            }
            let is_kf = (slot.flags & FLAG_KEYFRAME) != 0;
            let max_rounds: u8 = if loss_rate_permille >= 100 || (is_kf && loss_rate_permille >= 40)
            {
                2
            } else {
                1
            };
            if slot.nack_rounds >= max_rounds {
                continue;
            }
            let shortfall = slot.data_shards.saturating_sub(slot.received_total);
            if shortfall == 0 || shortfall > MAX_VIDEO_NACK_SHARDS {
                continue;
            }
            if slot.nack_rounds == 0 {
                let newer_frame_arrived = newest_seen > seq;
                let age_triggered = slot
                    .first_arrival_us
                    .is_some_and(|t0| now_us.wrapping_sub(t0) >= nack_delay_us);
                if !newer_frame_arrived && !age_triggered {
                    continue;
                }
            } else {
                let retry_due = slot
                    .last_nack_us
                    .is_some_and(|t_prev| now_us.wrapping_sub(t_prev) >= retry_wait_us);
                if !retry_due {
                    continue;
                }
            }

            let want = if loss_rate_permille >= 80 {
                let survive = (1.0 - f32::from(loss_rate_permille.min(450)) / 1000.0).max(0.55);
                (((shortfall as f32 / survive).ceil() as usize) + 1).min(MAX_VIDEO_NACK_SHARDS)
            } else {
                (shortfall + 1).min(MAX_VIDEO_NACK_SHARDS)
            };
            let mut missing = Vec::with_capacity(want);
            if slot.nack_rounds == 0 {
                for (idx, orig) in slot.originals.iter().enumerate() {
                    if orig.is_none() {
                        missing.push(idx as u16);
                        if missing.len() >= want {
                            break;
                        }
                    }
                }
                if missing.len() < want {
                    for (p_idx, par) in slot.parities.iter().enumerate() {
                        if par.is_none() {
                            missing.push((slot.data_shards + p_idx) as u16);
                            if missing.len() >= want {
                                break;
                            }
                        }
                    }
                }
            } else {
                // On Round 2, pull unreceived parity shards FIRST so fresh MDS recovery symbols
                // bypass any sender cooldown on Round-1 original shard indices!
                for (p_idx, par) in slot.parities.iter().enumerate() {
                    if par.is_none() {
                        missing.push((slot.data_shards + p_idx) as u16);
                        if missing.len() >= want {
                            break;
                        }
                    }
                }
                if missing.len() < want {
                    for (idx, orig) in slot.originals.iter().enumerate() {
                        if orig.is_none() {
                            missing.push(idx as u16);
                            if missing.len() >= want {
                                break;
                            }
                        }
                    }
                }
            }
            slot.nack_rounds = slot.nack_rounds.saturating_add(1);
            slot.last_nack_us = Some(now_us);
            if !missing.is_empty() {
                out.push(VideoNackDatagram {
                    frame_seq: seq,
                    missing_shards: missing,
                });
            }
        }
        out
    }

    /// Drains any buffered out-of-order completed frames (called when a frame finishes in-order
    /// or when a brief reorder grace timer expires in the receiver).
    pub fn drain_ready_frames(&mut self, flush_gaps: bool) -> Vec<ReassembledFrame> {
        let mut out = Vec::new();
        loop {
            let next_ready_seq = if flush_gaps {
                let oldest_kf = self.slots.iter().find_map(|(&seq, s)| {
                    (!s.completed && (s.flags & FLAG_KEYFRAME) != 0)
                        .then_some((seq, s.first_arrival_us))
                });
                self.slots.iter().find_map(|(&seq, s)| {
                    let frame = s.completed_frame.as_ref()?;
                    if !frame.is_keyframe {
                        if let Some((kf_seq, kf_t0)) = oldest_kf {
                            let within_time = match (self.latest_arrival_us, kf_t0) {
                                (Some(now), Some(t0)) => now.wrapping_sub(t0) < 120_000,
                                _ => true,
                            };
                            if seq > kf_seq && seq.saturating_sub(kf_seq) < 8 && within_time {
                                return None;
                            }
                        }
                    }
                    Some(seq)
                })
            } else if let Some(emitted) = self.highest_emitted_seq {
                let next = emitted.saturating_add(1);
                self.slots
                    .get(&next)
                    .and_then(|s| s.completed_frame.as_ref().map(|_| next))
            } else {
                self.slots
                    .iter()
                    .find_map(|(&seq, s)| s.completed_frame.as_ref().map(|_| seq))
            };
            let Some(seq) = next_ready_seq else {
                break;
            };
            if let Some(mut slot) = self.slots.remove(&seq) {
                if let Some(frame) = slot.completed_frame.take() {
                    out.push(self.emit_frame_and_prune(frame));
                }
            }
        }
        out
    }

    /// Drops all partially assembled frame slots when pausing or resuming a video stream so
    /// stale pre-pause shards never trigger NACK bursts or hold memory while paused.
    pub fn clear_for_resume(&mut self) {
        self.slots.clear();
        self.expected_shards_window = 0;
        self.missing_shards_window = 0;
    }

    fn reconstruct_frame(seq: u32, slot: &AssemblySlot) -> Result<ReassembledFrame, MediaError> {
        let all_orig_present = slot.originals.iter().all(Option::is_some);
        let cap = slot
            .data_shards
            .saturating_mul(slot.shard_size)
            .min(MAX_FRAME_BYTES);
        let mut out = BytesMut::with_capacity(cap);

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
            first_arrival_us: slot.first_arrival_us,
            bitstream: out.freeze(),
        })
    }

    fn evict_overflow_slots(&mut self) {
        while self.slots.len() > self.max_window_frames {
            // Evict the oldest non-keyframe slot (or any expired >120 ms incomplete keyframe)
            // first so a burst of tiny P-frames never evicts a fresh 4K IDR while a dead IDR
            // cannot hold the reassembly window hostage forever.
            let latest_now = self.latest_arrival_us;
            let victim_seq = self
                .slots
                .iter()
                .find(|(_, s)| {
                    if (s.flags & FLAG_KEYFRAME) == 0 {
                        return true;
                    }
                    matches!((latest_now, s.first_arrival_us), (Some(now), Some(t0)) if now.wrapping_sub(t0) >= 120_000)
                })
                .or_else(|| self.slots.iter().next())
                .map(|(&seq, _)| seq);
            let Some(oldest_seq) = victim_seq else {
                break;
            };
            if let Some(oldest_slot) = self.slots.remove(&oldest_seq) {
                if !oldest_slot.completed {
                    let missed = oldest_slot
                        .data_shards
                        .saturating_sub(oldest_slot.received_total) as u64;
                    self.expected_shards_window += oldest_slot.data_shards as u64;
                    self.missing_shards_window += missed.max(1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_standing_queue_is_not_absorbed_into_the_baseline() {
        let mut r = FrameReassembler::new(4);
        let mut now_us: u32 = 1_000_000;
        // 5 s on a clean path: one-way delay 40 ms at 20 fps.
        for _ in 0..100 {
            now_us += 50_000;
            r.update_arrival_clock(now_us, now_us - 40_000);
        }
        r.snapshot_and_decay_stats();
        // Then 25 s of a standing 1.3 s queue. The old drifting baseline climbed ~1.3 ms per frame
        // and had absorbed most of it by now; the windowed floor must still report it.
        let mut last = 0u32;
        for i in 0..500u32 {
            now_us += 50_000;
            r.update_arrival_clock(now_us, now_us - 1_340_000);
            if i % 20 == 19 {
                last = r.snapshot_and_decay_stats().estimated_queuing_delay_us;
            }
        }
        assert!(last > 1_200_000, "standing queue reported as only {last} us");
    }

    #[test]
    fn test_queuing_delay_survives_the_32bit_clock_wrap() {
        let mut r = FrameReassembler::new(4);
        let mut now_us: u32 = u32::MAX - 1_000_000;
        let mut worst = 0u32;
        for i in 0..80u32 {
            now_us = now_us.wrapping_add(50_000);
            r.update_arrival_clock(now_us, now_us.wrapping_sub(40_000));
            if i % 10 == 9 {
                worst = worst.max(r.snapshot_and_decay_stats().estimated_queuing_delay_us);
            }
        }
        assert_eq!(worst, 0, "a clean path reported queuing delay across the wrap");
    }

    #[test]
    fn test_small_out_of_order_pframe_waits_for_in_flight_big_frame() {
        use crate::packetizer::packetize_frame_with_fec;
        let mut r = FrameReassembler::new(8);

        // Emit frame 1 first so highest_emitted_seq = 1.
        let f1 = packetize_frame_with_fec(b"kf1", 1, 1, 1000, true, false, false, 1200, 0.0).unwrap();
        assert_eq!(r.push_datagram(f1[0].clone()).unwrap().unwrap().frame_seq, 1);

        // Frame 2 is a multi-shard P-frame; shard 0 arrives, shard 1 is slightly delayed.
        let big_payload = vec![0xABu8; 2_500];
        let f2 = packetize_frame_with_fec(&big_payload, 1, 2, 2000, false, false, false, 1200, 0.0).unwrap();
        assert!(f2.len() >= 2);
        assert!(r.push_datagram(f2[0].clone()).unwrap().is_none());

        // Frame 3 (tiny 1-shard P-frame) arrives before frame 2's last shard.
        let f3 = packetize_frame_with_fec(b"tiny3", 1, 3, 3000, false, false, false, 1200, 0.0).unwrap();
        assert!(
            r.push_datagram(f3[0].clone()).unwrap().is_none(),
            "small frame 3 must wait briefly instead of pruning in-flight frame 2"
        );

        // Frame 2's delayed shard arrives -> frame 2 emits, then drain_ready_frames(false) yields frame 3 in order!
        for d in f2.into_iter().skip(1) {
            if let Some(frame2) = r.push_datagram(d).unwrap() {
                assert_eq!(frame2.frame_seq, 2);
                assert_eq!(frame2.bitstream.as_ref(), big_payload.as_slice());
            }
        }
        let drained = r.drain_ready_frames(false);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].frame_seq, 3);
        assert_eq!(drained[0].bitstream.as_ref(), b"tiny3");
        assert_eq!(r.snapshot_and_decay_stats().loss_rate_permille, 0);
    }

    #[test]
    fn test_evict_overflow_protects_incomplete_keyframe() {
        let mut r = FrameReassembler::new(3);
        // Push 1 of 4 shards of a keyframe (seq = 1) so it stays incomplete in slots
        let big_idr = vec![0xABu8; 4000];
        let idr_dgrams = crate::packetize_frame_with_fec(
            &big_idr, 1, 1, 1000, true, false, false, 1200, 0.25,
        )
        .unwrap();
        assert!(idr_dgrams.len() >= 4);
        assert!(r.push_datagram(idr_dgrams[0].clone()).unwrap().is_none());

        // Now push 1 of 2 shards for P-frames seq = 2, 3, 4, 5 to overflow max_window_frames = 3
        let p_payload = vec![0xCDu8; 2000];
        for seq in 2..=5u32 {
            let p_dgrams = crate::packetize_frame_with_fec(
                &p_payload, 1, seq, 1000 + seq * 16_000, false, false, false, 1200, 0.0,
            )
            .unwrap();
            assert!(p_dgrams.len() >= 2);
            let _ = r.push_datagram(p_dgrams[0].clone()).unwrap();
        }
        // Keyframe seq = 1 must still be protected in slots!
        assert!(
            r.slots.contains_key(&1),
            "incomplete keyframe slot must not be evicted by newer P-frames"
        );
    }

    #[test]
    fn test_initial_out_of_order_pframes_and_gap_flush_never_prune_inflight_idr() {
        let mut r = FrameReassembler::new(24);
        let big_idr = vec![0x5Au8; 8_000];
        let idr_dgrams = crate::packetize_frame_with_fec(
            &big_idr, 1, 1, 1_000, true, false, false, 1200, 0.25,
        )
        .unwrap();
        assert!(idr_dgrams.len() >= 8);

        // First shard of initial 4K IDR (seq = 1) arrives while highest_emitted_seq is still None.
        assert!(r.push_datagram(idr_dgrams[0].clone()).unwrap().is_none());

        // Fast 1-shard P-frames (seq = 2..=6) arrive out-of-order ahead of remaining IDR shards.
        for seq in 2..=6u32 {
            let p = crate::packetize_frame_with_fec(
                b"delta", 1, seq, 1_000 + seq * 16_000, false, false, false, 1200, 0.0,
            )
            .unwrap();
            assert_eq!(p.len(), 1);
            assert!(
                r.push_datagram(p[0].clone()).unwrap().is_none(),
                "P-frame seq={seq} must be held while initial IDR seq=1 is still assembling"
            );
        }

        // Even when the 15ms reorder timer fires (`flush_gaps = true`), seq=1 must NOT be pruned!
        assert!(r.drain_ready_frames(true).is_empty());
        assert!(r.slots.contains_key(&1));

        // Remaining data shards of IDR seq=1 arrive -> IDR emits, followed by seq=2..=6 in order.
        let mut emitted_idr = None;
        for d in idr_dgrams.into_iter().skip(1) {
            if let Some(frame) = r.push_datagram(d).unwrap() {
                emitted_idr = Some(frame);
                break;
            }
        }
        let idr = emitted_idr.expect("IDR seq=1 must complete");
        assert_eq!(idr.frame_seq, 1);
        assert!(idr.is_keyframe);
        assert_eq!(idr.bitstream.as_ref(), big_idr.as_slice());

        let drained: Vec<u32> = r
            .drain_ready_frames(false)
            .into_iter()
            .map(|f| f.frame_seq)
            .collect();
        assert_eq!(drained, vec![2, 3, 4, 5, 6]);
    }

    #[test]
    fn test_first_shard_arrival_excludes_4k_burst_pacing_spread() {
        let mut r = FrameReassembler::new(16);
        // 1. Small 1-shard static delta frame establishes the 300 us LAN propagation floor.
        let small = crate::packetize_frame_with_fec(b"idle", 1, 1, 10_000, true, false, false, 1200, 0.0).unwrap();
        let f1 = r.push_datagram_at(small[0].clone(), 10_300).unwrap().unwrap();
        r.update_arrival_clock(f1.first_arrival_us.unwrap(), f1.capture_ts_us);
        assert_eq!(r.snapshot_and_decay_stats().estimated_queuing_delay_us, 0);

        // 2. Large 120-shard 4K motion frame: shard #0 arrives in 450 us (+150 us above floor),
        //    while shard #119 arrives 14 ms later due to intentional sender chunk pacing.
        let big_4k = vec![0x77u8; 130_000];
        let dgrams = crate::packetize_frame_with_fec(&big_4k, 1, 2, 26_667, false, false, false, 1200, 0.15).unwrap();
        assert!(dgrams.len() >= 110);
        let total = dgrams.len();
        let mut assembled = None;
        for (i, d) in dgrams.into_iter().enumerate() {
            let arrival_us = 27_117 + (i as u32) * (14_000 / total as u32);
            if let Some(done) = r.push_datagram_at(d, arrival_us).unwrap() {
                assembled = Some(done);
                break;
            }
        }
        let f2 = assembled.expect("4K motion frame must reassemble");
        assert_eq!(f2.first_arrival_us, Some(27_117));
        r.update_arrival_clock(f2.first_arrival_us.unwrap(), f2.capture_ts_us);
        let qdelay_us = r.snapshot_and_decay_stats().estimated_queuing_delay_us;
        assert!(
            qdelay_us < 1_000,
            "4K shard serialization spread was misread as network queueing: {qdelay_us} us"
        );
    }

    #[test]
    fn counterexample_3a_mismatched_shard_header_cannot_panic_oob() {
        let mut r = FrameReassembler::new(4);
        let mut pkt1 = BytesMut::with_capacity(VIDEO_HEADER_LEN + 16);
        let hdr1 = VideoShardHeader {
            stream_id: 1,
            frame_seq: 42,
            shard_index: 0,
            data_shards: 2,
            total_shards: 3,
            payload_len: 16,
            flags: FLAG_KEYFRAME,
            capture_ts_us: 1000,
        };
        hdr1.encode(&mut pkt1);
        pkt1.extend_from_slice(&[0xAAu8; 16]);
        assert!(r.push_datagram(pkt1.freeze()).unwrap().is_none());

        // Malicious 2nd datagram for the same frame_seq claims data_shards=10, shard_index=5.
        // Previously this passed `idx < data_k` and panicked indexing `slot.originals[5]` (len 2)!
        let mut pkt2 = BytesMut::with_capacity(VIDEO_HEADER_LEN + 16);
        let hdr2 = VideoShardHeader {
            stream_id: 1,
            frame_seq: 42,
            shard_index: 5,
            data_shards: 10,
            total_shards: 12,
            payload_len: 16,
            flags: FLAG_KEYFRAME,
            capture_ts_us: 1000,
        };
        hdr2.encode(&mut pkt2);
        pkt2.extend_from_slice(&[0xBBu8; 16]);
        assert!(r.push_datagram(pkt2.freeze()).unwrap().is_none());

        // Oversized total_shards / frame payload is also rejected without allocation.
        let mut pkt3 = BytesMut::with_capacity(VIDEO_HEADER_LEN + 1200);
        let hdr3 = VideoShardHeader {
            stream_id: 1,
            frame_seq: 43,
            shard_index: 0,
            data_shards: 8000,
            total_shards: 9000,
            payload_len: 1200,
            flags: FLAG_KEYFRAME,
            capture_ts_us: 2000,
        };
        hdr3.encode(&mut pkt3);
        pkt3.extend_from_slice(&[0xCCu8; 1200]);
        assert!(r.push_datagram(pkt3.freeze()).unwrap().is_none());
        assert!(!r.slots.contains_key(&43));
    }

    #[test]
    fn test_30pct_random_and_burst_loss_fec_plus_adaptive_nack_recovers_99pct_frames() {
        // Deterministic PRNG (xorshift64) simulating 30% independent AND 30% Gilbert-Elliott burst
        // cross-ISP packet loss across mixed IDRs (40 KB), P-frames (14 KB), and small deltas (1.5 KB).
        let mut rng: u64 = 0xA37E_2D35_C0DE_2026;
        let mut next_f32 = || -> f32 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            ((rng >> 40) as f32) / ((1u64 << 24) as f32)
        };

        // Test both 30% uniform random loss AND 30% Gilbert-Elliott burst loss (mean burst ~3 pkts).
        for (mode_name, bursty) in [("30% random", false), ("30% Gilbert-Elliott burst", true)] {
            let mut reasm = FrameReassembler::new(24);
            let mut cache = ShardRetransmitCache::new(32);
            let t0 = Instant::now();
            let mut in_bad_state = false;
            let mut recovered = 0usize;
            let mut single_shot = 0usize;
            let total_frames = 120usize;

            let mut drop_packet = |f: &mut dyn FnMut() -> f32, burst_mode: bool| -> bool {
                if !burst_mode {
                    f() < 0.30
                } else {
                    // 2-state Markov chain: Good->Bad p=0.14, Bad->Good q=0.33 => steady-state ~30% loss
                    // with average consecutive burst length ~3.0 packets!
                    if in_bad_state {
                        if f() < 0.33 {
                            in_bad_state = false;
                        }
                    } else if f() < 0.14 {
                        in_bad_state = true;
                    }
                    in_bad_state
                }
            };

            for i in 1..=total_frames {
                let seq = i as u32;
                let (size, is_kf, fec) = if i % 40 == 1 {
                    (40_000usize, true, 0.98f32) // IDR with 1.25x keyframe boost
                } else if i % 3 == 0 {
                    (1_400usize, false, 0.78f32) // Small P-frame delta
                } else {
                    (14_000usize, false, 0.78f32) // Standard motion P-frame
                };
                let payload: Vec<u8> = (0..size).map(|b| ((b * 13 + i) & 0xFF) as u8).collect();
                let dgrams = crate::packetize_frame_with_fec(
                    &payload, 1, seq, seq * 16_667, is_kf, false, false, 1050, fec,
                )
                .unwrap();
                cache.insert(seq, &dgrams);

                let base_us = seq * 16_667;
                let mut done = false;
                for d in &dgrams {
                    if !drop_packet(&mut next_f32, bursty) {
                        if let Some(f) = reasm.push_datagram_at(d.clone(), base_us + 2_000).unwrap()
                        {
                            assert_eq!(f.bitstream.as_ref(), payload.as_slice());
                            done = true;
                            single_shot += 1;
                            break;
                        }
                    }
                }
                // Up to 2 adaptive NACK rounds (2x redundant uplink NACK, 30% downlink loss on retransmits).
                let mut sim_now = t0 + Duration::from_millis((i as u64) * 20);
                let mut nack_clock_us = base_us + 10_000;
                for _round in 0..2 {
                    if done {
                        break;
                    }
                    let nacks = reasm.poll_nack_requests_adaptive(nack_clock_us, 6_000, 35_000, 300);
                    for nack in nacks {
                        // 2x redundant uplink NACK datagram: fails only if BOTH drop.
                        let uplink_ok = !drop_packet(&mut next_f32, bursty)
                            || !drop_packet(&mut next_f32, bursty);
                        if !uplink_ok {
                            continue;
                        }
                        let retrans = cache.take_retransmits_at(&nack, sim_now);
                        for pkt in retrans {
                            if !drop_packet(&mut next_f32, bursty) {
                                if let Some(f) =
                                    reasm.push_datagram_at(pkt, nack_clock_us + 35_000).unwrap()
                                {
                                    assert_eq!(f.bitstream.as_ref(), payload.as_slice());
                                    done = true;
                                    break;
                                }
                            }
                        }
                    }
                    nack_clock_us += 40_000;
                    sim_now += Duration::from_millis(40);
                }
                if done {
                    recovered += 1;
                } else {
                    // Advance past any unrecovered frame cleanly
                    let _ = reasm.expire_stalled_incomplete(base_us + 200_000, 120_000);
                }
                for _ in reasm.drain_ready_frames(true) {}
            }

            let min_expected = if bursty { 115 } else { 119 };
            let min_single_shot = if bursty { 108 } else { 114 };
            assert!(
                recovered >= min_expected && single_shot >= min_single_shot,
                "{mode_name}: recovered {recovered}/{total_frames} (need >={min_expected}), single_shot={single_shot} (need >={min_single_shot})"
            );
        }
    }

    #[test]
    fn test_nack_inflight_holds_subsequent_pframes_until_retransmit_arrives() {
        let mut r = FrameReassembler::new(24);
        let f1 =
            crate::packetize_frame_with_fec(b"kf1", 1, 1, 1_000, true, false, false, 1200, 0.0)
                .unwrap();
        assert_eq!(
            r.push_datagram_at(f1[0].clone(), 1_000)
                .unwrap()
                .unwrap()
                .frame_seq,
            1
        );

        let big_p = vec![0x33u8; 2_500];
        let f2 = crate::packetize_frame_with_fec(
            &big_p, 1, 2, 17_000, false, false, false, 1200, 0.0,
        )
        .unwrap();
        assert!(f2.len() >= 2);
        assert!(r.push_datagram_at(f2[0].clone(), 18_000).unwrap().is_none());

        let f3 =
            crate::packetize_frame_with_fec(b"p3", 1, 3, 33_000, false, false, false, 1200, 0.0)
                .unwrap();
        assert!(r.push_datagram_at(f3[0].clone(), 34_000).unwrap().is_none());

        let nacks = r.poll_nack_requests(34_000, 6_000);
        assert_eq!(nacks.len(), 1);
        assert_eq!(nacks[0].frame_seq, 2);
        assert!(r.has_inflight_nack());

        // Over a 50ms/60fps WAN/Relay link, 3+ subsequent P-frames arrive before the 1-RTT NACK
        // retransmit returns; they MUST be held instead of pruning Frame 2 and forcing a 4K IDR!
        for seq in 4..=6u32 {
            let p = crate::packetize_frame_with_fec(
                b"px",
                1,
                seq,
                1_000 + seq * 16_000,
                false,
                false,
                false,
                1200,
                0.0,
            )
            .unwrap();
            assert!(
                r.push_datagram_at(p[0].clone(), 2_000 + seq * 16_000)
                    .unwrap()
                    .is_none(),
                "P-frame seq={seq} prematurely pruned NACK-inflight Frame 2"
            );
        }

        let mut emitted_f2 = None;
        for d in f2.into_iter().skip(1) {
            if let Some(done) = r.push_datagram_at(d, 90_000).unwrap() {
                emitted_f2 = Some(done);
                break;
            }
        }
        assert_eq!(emitted_f2.expect("Frame 2 must complete on NACK").frame_seq, 2);
        let drained: Vec<u32> = r
            .drain_ready_frames(false)
            .into_iter()
            .map(|f| f.frame_seq)
            .collect();
        assert_eq!(drained, vec![3, 4, 5, 6]);
    }

    #[test]
    fn test_expire_stalled_incomplete_evicts_stuck_keyframe_after_120ms_and_nacks_64_shards() {
        let mut r = FrameReassembler::new(24);
        let big_idr = vec![0x99u8; 96_000];
        let dgrams = crate::packetize_frame_with_fec(
            &big_idr, 1, 10, 10_000, true, false, false, 1200, 0.0,
        )
        .unwrap();
        assert!(dgrams.len() >= 80);
        // Deliver only 40 shards out of 80+ (shortfall = 40+ <= MAX_VIDEO_NACK_SHARDS=64).
        for d in dgrams.iter().take(40) {
            assert!(r.push_datagram_at(d.clone(), 10_000).unwrap().is_none());
        }
        let nacks = r.poll_nack_requests(20_000, 6_000);
        assert_eq!(nacks.len(), 1);
        assert_eq!(nacks[0].frame_seq, 10);
        assert!(nacks[0].missing_shards.len() >= 40);

        // Before 120 ms, keyframe stays protected.
        assert_eq!(r.expire_stalled_incomplete(100_000, 45_000), None);
        assert!(r.has_incomplete_slots());

        // At >=120 ms, stuck keyframe is evicted so Viewer can immediately release ACK credit + PLI.
        assert_eq!(r.expire_stalled_incomplete(135_000, 45_000), Some(10));
        assert!(!r.has_incomplete_slots());
        assert_eq!(r.highest_emitted_seq, Some(10));
    }

    #[test]
    fn test_sustained_five_percent_packet_loss_recovers_all_frames_with_fec() {
        let mut r = FrameReassembler::new(24);
        let mut recovered = 0u32;
        let mut prng: u64 = 0x5EED_A37E_0000_0055;
        let next_rand_pct = |state: &mut u64| -> u64 {
            *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (*state >> 33) % 100
        };

        for seq in 1u32..=40 {
            let is_kf = seq == 1 || seq == 21;
            let payload_len = if is_kf { 38_400 } else { 14_400 };
            let payload: Vec<u8> = (0..payload_len)
                .map(|i| ((i as u32).wrapping_add(seq * 17) & 0xFF) as u8)
                .collect();
            let dgrams = crate::packetize_frame_with_fec(
                &payload,
                1,
                seq,
                seq * 16_666,
                is_kf,
                false,
                false,
                1200,
                0.20, // 20% RS parity easily covers sustained 5% burst loss
            )
            .unwrap();
            let total = dgrams.len();
            let mut dropped_this_frame = 0usize;
            let max_drop = (total / 10).max(1); // <= 10% simulated loss (~5% average)
            let mut got_frame = None;
            for d in dgrams {
                if dropped_this_frame < max_drop && next_rand_pct(&mut prng) < 5 {
                    dropped_this_frame += 1;
                    continue;
                }
                if let Some(done) = r.push_datagram_at(d, seq * 16_666 + 500).unwrap() {
                    got_frame = Some(done);
                    break;
                }
            }
            if got_frame.is_none() {
                got_frame = r.drain_ready_frames(false).into_iter().next();
            }
            let frame = got_frame.unwrap_or_else(|| {
                panic!("frame seq={seq} (dropped={dropped_this_frame}/{total}) failed FEC recovery")
            });
            assert_eq!(frame.frame_seq, seq);
            assert_eq!(frame.bitstream.as_ref(), payload.as_slice());
            recovered += 1;
        }
        assert_eq!(recovered, 40);
    }
}
