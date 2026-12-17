use bytes::Bytes;
use std::collections::BTreeMap;

const PREFETCH_FRAMES: usize = 2;
const MAX_BUFFERED_FRAMES: usize = 6;
const TRIM_TARGET_FRAMES: usize = 3;
const MAX_PLC_FRAMES: u8 = 3;
const DTX_JUMP_GAP_THRESHOLD: u32 = 10;

/// Next playback action emitted every 20 ms by [`AudioJitterBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JitterAction {
    Play(Bytes),
    ConcealPlc,
    Silence,
}

/// Bounded sequence-ordered adaptive jitter buffer (~40 ms normal prefetch, expanding smoothly to
/// ~60-80 ms under 15-30% cross-ISP packet loss so time-staggered redundant audio copies arrive
/// ahead of the playback cursor with zero audible dropouts).
#[derive(Debug)]
pub struct AudioJitterBuffer {
    packets: BTreeMap<u32, Bytes>,
    next_play_seq: Option<u32>,
    primed: bool,
    consecutive_plc: u8,
    prefetch_frames: usize,
    max_buffered_frames: usize,
    trim_target_frames: usize,
    max_plc_frames: u8,
}

impl Default for AudioJitterBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioJitterBuffer {
    pub fn new() -> Self {
        Self {
            packets: BTreeMap::new(),
            next_play_seq: None,
            primed: false,
            consecutive_plc: 0,
            prefetch_frames: PREFETCH_FRAMES,
            max_buffered_frames: MAX_BUFFERED_FRAMES,
            trim_target_frames: TRIM_TARGET_FRAMES,
            max_plc_frames: MAX_PLC_FRAMES,
        }
    }

    /// Dynamically adapts jitter buffer depth to live network packet loss (`0..=1000` permille)
    /// so staggered 2x/3x redundant audio copies (+20ms / +40ms) arrive before playback.
    pub fn set_loss_permille(&mut self, loss_permille: u16) {
        if loss_permille >= 180 {
            self.prefetch_frames = 4;
            self.max_buffered_frames = 10;
            self.trim_target_frames = 5;
            self.max_plc_frames = 4;
        } else if loss_permille >= 80 {
            self.prefetch_frames = 3;
            self.max_buffered_frames = 8;
            self.trim_target_frames = 4;
            self.max_plc_frames = 4;
        } else {
            self.prefetch_frames = PREFETCH_FRAMES;
            self.max_buffered_frames = MAX_BUFFERED_FRAMES;
            self.trim_target_frames = TRIM_TARGET_FRAMES;
            self.max_plc_frames = MAX_PLC_FRAMES;
        }
    }

    pub fn clear(&mut self) {
        self.packets.clear();
        self.next_play_seq = None;
        self.primed = false;
        self.consecutive_plc = 0;
    }

    pub fn push(&mut self, seq: u32, payload: Bytes) {
        if payload.is_empty() {
            return;
        }
        if let Some(next_seq) = self.next_play_seq {
            if is_seq_older(seq, next_seq) {
                // Ignore stale/reordered packets older than playback cursor unless it's a huge jump.
                if next_seq.wrapping_sub(seq) < 1024 {
                    return;
                }
                self.packets.clear();
                self.next_play_seq = Some(seq);
                self.primed = false;
            }
        } else {
            self.next_play_seq = Some(seq);
        }

        self.packets.insert(seq, payload);

        if self.packets.len() > self.max_buffered_frames {
            while self.packets.len() > self.trim_target_frames {
                if let Some((&oldest_seq, _)) = self.packets.iter().next() {
                    self.packets.remove(&oldest_seq);
                } else {
                    break;
                }
            }
            if let Some((&new_head, _)) = self.packets.iter().next() {
                self.next_play_seq = Some(new_head);
            }
        }

        if let Some((&head_seq, _)) = self.packets.iter().next() {
            if let Some(next_seq) = self.next_play_seq {
                if is_seq_older(next_seq, head_seq)
                    && head_seq.wrapping_sub(next_seq) > self.max_buffered_frames as u32
                {
                    self.next_play_seq = Some(head_seq);
                }
            }
        }

        if self.packets.len() >= self.prefetch_frames {
            self.primed = true;
        }
    }

    pub fn pop_next(&mut self) -> JitterAction {
        if !self.primed {
            return JitterAction::Silence;
        }
        let Some(expected) = self.next_play_seq else {
            self.primed = false;
            return JitterAction::Silence;
        };

        if let Some(bytes) = self.packets.remove(&expected) {
            self.next_play_seq = Some(expected.wrapping_add(1));
            self.consecutive_plc = 0;
            return JitterAction::Play(bytes);
        }

        // If the Host resumed after DTX silence (or skipped ahead), jump directly to the next packet.
        if let Some((&earliest_seq, _)) = self.packets.iter().next() {
            let gap = earliest_seq.wrapping_sub(expected);
            if gap > DTX_JUMP_GAP_THRESHOLD && gap < 0x8000_0000 {
                if let Some(bytes) = self.packets.remove(&earliest_seq) {
                    self.next_play_seq = Some(earliest_seq.wrapping_add(1));
                    self.consecutive_plc = 0;
                    return JitterAction::Play(bytes);
                }
            }
        }

        if self.consecutive_plc < self.max_plc_frames {
            self.consecutive_plc += 1;
            self.next_play_seq = Some(expected.wrapping_add(1));
            return JitterAction::ConcealPlc;
        }

        self.primed = false;
        self.next_play_seq = None;
        self.consecutive_plc = 0;
        JitterAction::Silence
    }
}

fn is_seq_older(seq: u32, reference: u32) -> bool {
    seq != reference && seq.wrapping_sub(reference) >= 0x8000_0000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jitter_prefetch_reorder_plc_and_dtx_jump() {
        let mut jb = AudioJitterBuffer::new();
        // Packet 2 arrives before packet 1 (only 1 frame queued -> wait for prefetch=2).
        jb.push(2, Bytes::from_static(b"p2"));
        assert_eq!(jb.pop_next(), JitterAction::Silence);

        // Next seq was initialized to 2; let's re-test explicit out-of-order from seq 1.
        let mut jb = AudioJitterBuffer::new();
        jb.push(1, Bytes::from_static(b"p1"));
        assert_eq!(jb.pop_next(), JitterAction::Silence);
        jb.push(3, Bytes::from_static(b"p3"));
        jb.push(2, Bytes::from_static(b"p2"));
        assert_eq!(jb.pop_next(), JitterAction::Play(Bytes::from_static(b"p1")));
        assert_eq!(jb.pop_next(), JitterAction::Play(Bytes::from_static(b"p2")));
        assert_eq!(jb.pop_next(), JitterAction::Play(Bytes::from_static(b"p3")));

        // Packet loss caps PLC at 3 frames then drops back to Silence.
        assert_eq!(jb.pop_next(), JitterAction::ConcealPlc);
        assert_eq!(jb.pop_next(), JitterAction::ConcealPlc);
        assert_eq!(jb.pop_next(), JitterAction::ConcealPlc);
        assert_eq!(jb.pop_next(), JitterAction::Silence);

        // After silence / DTX gap, arriving seq 100 & 101 resume playback cleanly.
        jb.push(100, Bytes::from_static(b"p100"));
        jb.push(101, Bytes::from_static(b"p101"));
        assert_eq!(jb.pop_next(), JitterAction::Play(Bytes::from_static(b"p100")));
        // Simulate mid-stream DTX silence jump from 101 -> 150.
        jb.push(150, Bytes::from_static(b"p150"));
        assert_eq!(jb.pop_next(), JitterAction::Play(Bytes::from_static(b"p101")));
        assert_eq!(jb.pop_next(), JitterAction::Play(Bytes::from_static(b"p150")));
    }

    #[test]
    fn test_jitter_overflow_trims_to_bound_latency() {
        let mut jb1 = AudioJitterBuffer::new();
        for seq in 1..=7 {
            jb1.push(seq, Bytes::from(vec![seq as u8]));
        }
        let mut played1 = Vec::new();
        while let JitterAction::Play(p) = jb1.pop_next() {
            played1.push(p[0]);
        }
        assert_eq!(played1, vec![5, 6, 7]);
        assert_eq!(played1.len(), TRIM_TARGET_FRAMES);

        let mut jb2 = AudioJitterBuffer::new();
        for seq in 1..=10 {
            jb2.push(seq, Bytes::from(vec![seq as u8]));
        }
        let mut played2 = Vec::new();
        while let JitterAction::Play(p) = jb2.pop_next() {
            played2.push(p[0]);
        }
        assert_eq!(played2, vec![5, 6, 7, 8, 9, 10]);
        assert!(
            played2.len() <= MAX_BUFFERED_FRAMES,
            "expected bounded queue <= {MAX_BUFFERED_FRAMES}, got {played2:?}"
        );
        assert_eq!(played2.last().copied(), Some(10));

        let mut jb3 = AudioJitterBuffer::new();
        for seq in 1..=11 {
            jb3.push(seq, Bytes::from(vec![seq as u8]));
        }
        let mut played3 = Vec::new();
        while let JitterAction::Play(p) = jb3.pop_next() {
            played3.push(p[0]);
        }
        assert_eq!(played3, vec![9, 10, 11]);
        assert_eq!(played3.len(), TRIM_TARGET_FRAMES);
    }
}
