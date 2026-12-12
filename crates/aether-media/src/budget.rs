//! Latency budget for the Host's local send queue.
//!
//! `quinn` buffers datagrams it cannot transmit yet. Whatever sits in that buffer is *old* video:
//! at 10 Mbps, 512 KiB of backlog is ~410 ms of stale picture. The sender therefore limits how much
//! unsent video it allows and, once the queue is over budget, skips capturing/encoding new frames
//! (the latest-frame slot keeps the newest desktop image, and skipping *before* encoding keeps the
//! P-frame reference chain intact) until the queue drains.

use std::time::Duration;

/// Lower bound so very low bitrates still allow a few full-size datagrams in flight.
pub const MIN_SEND_QUEUE_BYTES: usize = 32 * 1024;

/// A backlog must persist this long before it is treated as *congestion* (ABR back-off, QP-cap
/// release). Keep at 35 ms so a single 2K/4K dragged P-frame cannot lock into a ~120 ms (~8 FPS)
/// sawtooth cycle while normal <15 ms LAN bursts remain unaffected.
pub const SUSTAINED_BACKLOG: Duration = Duration::from_millis(35);

/// Maximum unsent bytes allowed in the local send queue: 1.5 average frames at the target
/// bitrate and frame rate (about 32 KiB at 10 Mbps / 60 fps, ~190 KiB at 60 Mbps / 60 fps).
pub fn send_queue_budget_bytes(bitrate_kbps: u32, fps: u8) -> usize {
    let fps = u64::from(fps.max(15));
    let bytes_per_frame = u64::from(bitrate_kbps.max(500)) * 1_000 / 8 / fps;
    ((bytes_per_frame * 3 / 2) as usize).max(MIN_SEND_QUEUE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_budget_is_one_and_a_half_frames() {
        // 10 Mbps @ 60 fps = ~20.8 KB per frame -> 1.5x = ~31 KB, clamped to the 32 KiB floor.
        assert_eq!(send_queue_budget_bytes(10_000, 60), MIN_SEND_QUEUE_BYTES);
        // 60 Mbps @ 60 fps = 125 KB per frame -> 187.5 KB.
        assert_eq!(send_queue_budget_bytes(60_000, 60), 187_500);
        // 8 Mbps @ 30 fps = 33,333 B per frame (integer math) -> 1.5x = 49,999 B.
        assert_eq!(send_queue_budget_bytes(8_000, 30), 49_999);
    }

    #[test]
    fn test_budget_is_far_below_the_old_fixed_512kib() {
        // The old floor allowed 512 KiB = ~410 ms of video at 10 Mbps. The new budget must keep
        // the worst-case queueing delay under ~25 ms at the same rate.
        let budget = send_queue_budget_bytes(10_000, 60);
        let queue_delay_ms = budget as f64 * 8.0 / 10_000_000.0 * 1_000.0;
        assert!(queue_delay_ms < 30.0, "queue delay {queue_delay_ms:.1} ms");
        assert!(budget < 512 * 1024 / 10);
    }

    #[test]
    fn test_budget_clamps_degenerate_inputs() {
        assert_eq!(send_queue_budget_bytes(0, 0), MIN_SEND_QUEUE_BYTES);
        assert!(send_queue_budget_bytes(1_000_000, 120) > send_queue_budget_bytes(100_000, 120));
    }
}
