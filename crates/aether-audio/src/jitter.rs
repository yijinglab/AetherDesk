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

/// Bounded sequence-ordered jitter buffer (~40 ms prefetch, <= 120 ms hard ceiling).
#[derive(Debug, Default)]
pub struct AudioJitterBuffer {
    packets: BTreeMap<u32, Bytes>,
    next_play_seq: Option<u32>,
    primed: bool,
    consecutive_plc: u8,
}

impl AudioJitterBuffer {
    pub fn new() -> Self {
        Self::default()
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

        while self.packets.len() > MAX_BUFFERED_FRAMES {
            if let Some((&oldest_seq, _)) = self.packets.iter().next() {
                self.packets.remove(&oldest_seq);
                if self.packets.len() <= TRIM_TARGET_FRAMES {
                    if let Some((&new_head, _)) = self.packets.iter().next() {
                        self.next_play_seq = Some(new_head);
                    }
                    break;
                }
            } else {
                break;
            }
        }

        if let Some((&head_seq, _)) = self.packets.iter().next() {
            if let Some(next_seq) = self.next_play_seq {
                if is_seq_older(next_seq, head_seq)
                    && head_seq.wrapping_sub(next_seq) > MAX_BUFFERED_FRAMES as u32
                {
                    self.next_play_seq = Some(head_seq);
                }
            }
        }

        if self.packets.len() >= PREFETCH_FRAMES {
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

        if self.consecutive_plc < MAX_PLC_FRAMES {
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
        let mut jb = AudioJitterBuffer::new();
        for seq in 1..=10 {
            jb.push(seq, Bytes::from(vec![seq as u8]));
        }
        let mut played = Vec::new();
        while let JitterAction::Play(p) = jb.pop_next() {
            played.push(p[0]);
        }
        assert!(
            played.len() <= TRIM_TARGET_FRAMES,
            "expected trimmed queue <= {TRIM_TARGET_FRAMES}, got {played:?}"
        );
        assert_eq!(played.last().copied(), Some(10));
    }
}
