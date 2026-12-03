//! Windowed minimum and delivery-rate estimators used by the congestion controller.
//!
//! Both are driven by caller-supplied timestamps so they are deterministic in unit tests.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Minimum of a series over the last `window_us` microseconds, kept in coarse time buckets so
/// memory stays bounded at any sample rate.
///
/// This replaces "min with slow upward drift" baselines. A drifting baseline slowly *absorbs* a
/// standing queue: after a minute of 1.3 s bufferbloat the baseline had climbed to 1.3 s, the
/// controller saw zero queuing delay and ramped the bitrate up instead of backing off. A true
/// sliding-window minimum only forgets a low sample once the window has fully passed.
#[derive(Debug, Clone)]
pub struct WindowedMin {
    bucket_us: u64,
    window_buckets: u64,
    buckets: VecDeque<(u64, i64)>,
}

impl WindowedMin {
    pub fn new(window: Duration, bucket: Duration) -> Self {
        let bucket_us = (bucket.as_micros() as u64).max(1);
        let window_buckets = ((window.as_micros() as u64) / bucket_us).max(1);
        Self {
            bucket_us,
            window_buckets,
            buckets: VecDeque::new(),
        }
    }

    /// Records `value` observed at monotonic time `now_us` and returns the window minimum
    /// (which includes this sample).
    pub fn update(&mut self, now_us: u64, value: i64) -> i64 {
        let idx = now_us / self.bucket_us;
        let same_bucket = matches!(self.buckets.back(), Some(&(b, _)) if b == idx);
        if same_bucket {
            if let Some(last) = self.buckets.back_mut() {
                last.1 = last.1.min(value);
            }
        } else {
            self.buckets.push_back((idx, value));
        }
        while let Some(&(b, _)) = self.buckets.front() {
            if idx.saturating_sub(b) >= self.window_buckets {
                self.buckets.pop_front();
            } else {
                break;
            }
        }
        self.min().unwrap_or(value)
    }

    pub fn min(&self) -> Option<i64> {
        self.buckets.iter().map(|&(_, v)| v).min()
    }

    pub fn clear(&mut self) {
        self.buckets.clear();
    }
}

/// Receiver-side delivery rate measured from the host's own send log: bytes of frames that were
/// acknowledged within the last `window`, divided by the time those acknowledgements span.
///
/// While the bottleneck link is saturated, acknowledgements can only arrive at the bottleneck
/// rate, so this converges to the link capacity (the same idea as BBR's bandwidth estimate). It
/// needs no protocol change: the host knows every frame's size and when its ACK arrived.
#[derive(Debug, Clone)]
pub struct DeliveryRate {
    window: Duration,
    samples: VecDeque<(Instant, u32)>,
}

impl DeliveryRate {
    /// Minimum number of acknowledgement events and the time span they must cover before the
    /// estimate is trusted; shorter spans are dominated by ACK batching noise.
    const MIN_SAMPLES: usize = 3;
    const MIN_SPAN: Duration = Duration::from_millis(150);

    pub fn new(window: Duration) -> Self {
        Self {
            window,
            samples: VecDeque::new(),
        }
    }

    /// Records that `bytes` of video were acknowledged at `now`.
    pub fn on_acked(&mut self, now: Instant, bytes: u32) {
        self.samples.push_back((now, bytes));
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&(t, _)) = self.samples.front() {
            if now.saturating_duration_since(t) > self.window {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Estimated delivery rate in kbit/s, or `None` while there is too little data.
    pub fn kbps(&mut self, now: Instant) -> Option<u32> {
        self.prune(now);
        if self.samples.len() < Self::MIN_SAMPLES {
            return None;
        }
        let first = self.samples.front()?.0;
        let last = self.samples.back()?.0;
        let span = last.saturating_duration_since(first);
        if span < Self::MIN_SPAN {
            return None;
        }
        // The first sample only marks the start of the span; its bytes were delivered before it.
        let bytes: u64 = self.samples.iter().skip(1).map(|&(_, b)| u64::from(b)).sum();
        let kbps = bytes.saturating_mul(8) as f64 / 1_000.0 / span.as_secs_f64();
        Some(kbps.min(f64::from(u32::MAX)) as u32)
    }

    pub fn clear(&mut self) {
        self.samples.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1_000_000;

    #[test]
    fn test_windowed_min_forgets_only_after_the_full_window() {
        let mut w = WindowedMin::new(Duration::from_secs(30), Duration::from_millis(500));
        assert_eq!(w.update(0, 50_000), 50_000);
        // A standing queue: every later sample is 1.3 s higher.
        for s in 1..=29 {
            assert_eq!(w.update(s * SEC, 1_350_000), 50_000, "forgot the floor at {s}s");
        }
        // Once the 30 s window has fully passed the old floor is gone.
        assert_eq!(w.update(31 * SEC, 1_350_000), 1_350_000);
    }

    #[test]
    fn test_windowed_min_tracks_a_lower_sample_immediately() {
        let mut w = WindowedMin::new(Duration::from_secs(30), Duration::from_millis(500));
        w.update(0, 80_000);
        assert_eq!(w.update(SEC, 20_000), 20_000);
        assert_eq!(w.update(2 * SEC, 90_000), 20_000);
    }

    #[test]
    fn test_windowed_min_memory_is_bounded() {
        let mut w = WindowedMin::new(Duration::from_secs(30), Duration::from_millis(500));
        for i in 0..1_000_000u64 {
            w.update(i * 1_000, (i % 977) as i64);
        }
        assert!(w.buckets.len() <= 61, "buckets grew to {}", w.buckets.len());
    }

    #[test]
    fn test_delivery_rate_matches_a_saturated_link() {
        let mut d = DeliveryRate::new(Duration::from_millis(600));
        let t0 = Instant::now();
        // 4 Mbps link = 500 B/ms: one 25 KB frame every 50 ms.
        for i in 0..10u64 {
            d.on_acked(t0 + Duration::from_millis(i * 50), 25_000);
        }
        let kbps = d.kbps(t0 + Duration::from_millis(450)).expect("enough samples");
        assert!((3_900..=4_100).contains(&kbps), "estimated {kbps} kbps");
    }

    #[test]
    fn test_delivery_rate_needs_enough_data() {
        let mut d = DeliveryRate::new(Duration::from_millis(600));
        let t0 = Instant::now();
        assert_eq!(d.kbps(t0), None);
        d.on_acked(t0, 25_000);
        d.on_acked(t0 + Duration::from_millis(10), 25_000);
        d.on_acked(t0 + Duration::from_millis(20), 25_000);
        // Three ACKs inside 20 ms are a batch, not a rate.
        assert_eq!(d.kbps(t0 + Duration::from_millis(20)), None);
    }

    #[test]
    fn test_delivery_rate_forgets_old_samples() {
        let mut d = DeliveryRate::new(Duration::from_millis(600));
        let t0 = Instant::now();
        for i in 0..6u64 {
            d.on_acked(t0 + Duration::from_millis(i * 50), 25_000);
        }
        assert_eq!(d.kbps(t0 + Duration::from_secs(5)), None);
    }
}
