//! Pure Host presenter pacing constants, concurrency slots, MMCSS scheduling guard, and
//! stream-geometry / stall-recovery helpers extracted from `presenter.rs`.

use aether_capture::CapturedDesktopFrame;
use aether_input::is_windows_system_profile_path;
use parking_lot::{Condvar, Mutex};
use std::{path::PathBuf, time::Duration};

/// Standing-queue drain: when a frame's send->ACK time exceeds its 30 s floor by more than
/// `DRAIN_ENTER_US`, throttle in-flight frames down to 1-2 until the excess drops below `DRAIN_EXIT_US`.
pub(crate) const DRAIN_ENTER_US: u32 = 38_000;
pub(crate) const DRAIN_EXIT_US: u32 = 16_000;
/// Host-measured ACK delay above this counts as congestion even if the viewer-side delay estimate
/// missed it. High enough to absorb 4K frame serialization jitter while catching relay bufferbloat
/// early before latency snowballs into a timeout disconnect.
pub(crate) const HOST_QUEUE_BACKSTOP_US: u32 = 28_000;
/// Disabled (0): AMF/NVENC ULL hardware encoders have zero reorder delay, so firing synthetic
/// P-frames 20 ms after motion stops via `reencode_last_frame()` risks VRAM/context contention
/// and emits Skip-MB P-frames that cannot clear scroll artifacts.
pub(crate) const IDLE_TAIL_FLUSH_FRAMES: u8 = 0;
/// Minimum consecutive live frames (<=150 ms apart) to qualify as a real motion burst
/// (prevents blinking cursors, hover highlights, or short clicks from triggering settle refreshes).
pub(crate) const MOTION_BURST_MIN_FRAMES: u32 = 2;
/// Wait time after desktop motion or a window switch stops before emitting one crisp low-QP
/// settle P-frame (snaps static 2K/4K text razor-sharp across the entire screen in 1 frame
/// without 300 KB IDR bursts, then idles at 0 fps / 0 kbps).
pub(crate) const MOTION_BURST_IDLE_REFRESH_DELAY: Duration = Duration::from_millis(65);

/// Sub-15 us condition-variable signal waking the DXGI capture thread immediately upon remote
/// keyboard, mouse click, scroll, or drag injection instead of waiting for a 4-8 ms idle sleep.
pub(crate) struct CaptureWakeSignal {
    gen: Mutex<u64>,
    cv: Condvar,
}

impl CaptureWakeSignal {
    pub(crate) fn new() -> Self {
        Self {
            gen: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    pub(crate) fn notify(&self) {
        let mut g = self.gen.lock();
        *g = g.wrapping_add(1);
        self.cv.notify_one();
    }

    pub(crate) fn wait_timeout(&self, timeout: Duration) {
        let mut g = self.gen.lock();
        let seen = *g;
        if *g == seen {
            let _ = self.cv.wait_for(&mut g, timeout);
        }
    }
}

/// Registers the current thread with MMCSS (`Games` task) so capture/encode threads keep their
/// scheduling quantum when a fullscreen game saturates the CPU/GPU. Reverts on drop.
#[cfg(target_os = "windows")]
pub(crate) struct MmcssGuard(windows::Win32::Foundation::HANDLE);

#[cfg(target_os = "windows")]
impl MmcssGuard {
    pub(crate) fn games() -> Option<Self> {
        use windows::Win32::System::Threading::AvSetMmThreadCharacteristicsW;
        let mut index = 0u32;
        let handle = unsafe {
            AvSetMmThreadCharacteristicsW(windows::core::w!("Games"), &mut index)
        }
        .ok()?;
        Some(Self(handle))
    }
}

#[cfg(target_os = "windows")]
impl Drop for MmcssGuard {
    fn drop(&mut self) {
        use windows::Win32::System::Threading::AvRevertMmThreadCharacteristics;
        unsafe {
            let _ = AvRevertMmThreadCharacteristics(self.0);
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) struct MmcssGuard;

#[cfg(not(target_os = "windows"))]
impl MmcssGuard {
    pub(crate) fn games() -> Option<Self> {
        None
    }
}

/// Capacity-1 overwrite slot decoupling DXGI screen capture from network congestion.
/// When the network is slower than 60 FPS, newer desktop frames overwrite unencoded older ones in O(1).
pub(crate) struct LatestFrameSlot {
    latest: Mutex<Option<CapturedDesktopFrame>>,
    cv: Condvar,
}

impl LatestFrameSlot {
    pub(crate) fn new() -> Self {
        Self {
            latest: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    pub(crate) fn store(&self, mut frame: CapturedDesktopFrame) {
        let mut guard = self.latest.lock();
        // Union dirty regions across coalesced unencoded frames so a trailing small partial
        // update (e.g. cursor/toolbar blink) NEVER discards an earlier window-open or full-screen
        // damage region (which previously caused frozen 64x64 BTL ghost tiles!).
        if let Some(prev) = guard.take() {
            frame.dirty_area_permille = frame.dirty_area_permille.max(prev.dirty_area_permille);
            if prev.width != frame.width
                || prev.height != frame.height
                || prev.dirty_rects.is_empty()
                || frame.dirty_rects.is_empty()
            {
                frame.dirty_rects.clear();
            } else {
                frame.dirty_rects.extend(prev.dirty_rects);
                if frame.dirty_rects.len() > 48 {
                    frame.dirty_rects.clear();
                }
            }
        }
        *guard = Some(frame);
        self.cv.notify_one();
    }

    pub(crate) fn clear(&self) {
        *self.latest.lock() = None;
    }

    pub(crate) fn is_occupied(&self) -> bool {
        self.latest.lock().is_some()
    }

    pub(crate) fn take_wait(&self, timeout: Duration) -> Option<CapturedDesktopFrame> {
        let mut guard = self.latest.lock();
        if guard.is_none() {
            self.cv.wait_for(&mut guard, timeout);
        }
        guard.take()
    }
}

/// Folder where files uploaded by a connected Viewer are saved: `%USERPROFILE%\Downloads\AetherDesk`
/// (or `~/Downloads/AetherDesk` on macOS/Linux).
pub(crate) fn received_files_dir() -> PathBuf {
    if let Some(profile) = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
    {
        if !profile.as_os_str().is_empty() && !is_windows_system_profile_path(&profile) {
            return profile.join("Downloads").join("AetherDesk");
        }
    }
    if let Some(public_dir) = std::env::var_os("PUBLIC").map(PathBuf::from) {
        if !public_dir.as_os_str().is_empty() {
            return public_dir.join("Downloads").join("AetherDesk");
        }
    }
    crate::app_data_dir(false).join("Received")
}

/// Decides whether the sender's in-flight video credit window has genuinely stalled waiting on a
/// lost frame/ACK, without falsely firing a 4K recovery IDR on sparse post-idle frames (such as
/// 500 ms blinking text cursors or 1000 ms taskbar clock ticks) whose prior ACK naturally aged
/// past `stall_timeout` while `in_flight == 0`.
pub(crate) fn should_trigger_inflight_stall_recovery(
    in_flight: u32,
    oldest_unacked_age: Option<Duration>,
    pacer_queued: u32,
    last_frame_sent_age: Duration,
    last_ack_age: Duration,
    stall_timeout: Duration,
) -> bool {
    if in_flight == 0 || last_ack_age < stall_timeout {
        return false;
    }
    let effective_inflight_age = match oldest_unacked_age {
        Some(age) => age,
        // Frame is still actively being packetized/paced locally and has not even left the host.
        None if pacer_queued > 0 => return false,
        // All unacked frames were locally dropped before `sent_times` (e.g. send-buffer full):
        // bound recovery by `last_frame_sent_age` so credit can never deadlock at 0 FPS.
        None => last_frame_sent_age,
    };
    effective_inflight_age >= stall_timeout
}

/// Only real screen motion (`> 1.2%` changed desktop area, e.g. drag/scroll/tab switch) qualifies
/// for post-motion `sharpness_boost` settle P-frames; micro-dirty updates (`<= 12‰`, e.g. cursor
/// blink fade animations or cursor+clock overlaps) must not re-encode the full 4K screen at QP 19.
pub(crate) fn is_motion_burst_frame(dirty_area_permille: u16) -> bool {
    dirty_area_permille > 12
}

/// Clamps a requested stream/virtual-display resolution proportionally into `3840x2160`
/// (even-aligned) so HiDPI requests like `4096x2304` map directly to built-in `3840x2160`
/// without triggering a 6-second VDD driver reload or exceeding hardware encoder limits.
pub(crate) fn clamp_to_4k_aspect(width: u32, height: u32) -> (u32, u32) {
    const MAX_W: u32 = 3840;
    const MAX_H: u32 = 2160;
    let align_ctu_h = |val: u32| -> u32 {
        if matches!(val, 720 | 1080 | 1200 | 1440 | 1600 | 2160) {
            val
        } else {
            (val & !31).max(64)
        }
    };
    let w = width.max(2);
    let h = height.max(2);
    if w <= MAX_W && h <= MAX_H {
        let aw = (w & !31).max(64);
        let ah = align_ctu_h(h);
        return (aw, ah);
    }
    let scale_w = MAX_W as f64 / w as f64;
    let scale_h = MAX_H as f64 / h as f64;
    let scale = scale_w.min(scale_h);
    let raw_cw = (w as f64 * scale).round() as u32;
    let raw_ch = (h as f64 * scale).round() as u32;
    let cw = (raw_cw & !31).clamp(64, MAX_W);
    let ch = align_ctu_h(raw_ch).clamp(64, MAX_H);
    (cw, ch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clamp_to_4k_aspect_aligns_auto_resize_to_32px_ctu_and_keeps_standard_heights() {
        assert_eq!(clamp_to_4k_aspect(1920, 1080), (1920, 1080));
        assert_eq!(clamp_to_4k_aspect(1280, 720), (1280, 720));
        assert_eq!(clamp_to_4k_aspect(2560, 1440), (2560, 1440));
        assert_eq!(clamp_to_4k_aspect(3840, 2160), (3840, 2160));
        assert_eq!(clamp_to_4k_aspect(1574, 886), (1568, 864));
        assert_eq!(clamp_to_4k_aspect(1792, 1008), (1792, 992));
        assert_eq!(clamp_to_4k_aspect(1805, 1015), (1792, 992));
    }

    #[test]
    fn test_sparse_idle_cursor_blink_and_clock_do_not_trigger_false_stall_idr() {
        let timeout = Duration::from_millis(290);
        assert!(!should_trigger_inflight_stall_recovery(
            1,
            Some(Duration::from_millis(14)),
            0,
            Duration::from_millis(15),
            Duration::from_millis(464),
            timeout,
        ));
        assert!(!should_trigger_inflight_stall_recovery(
            1,
            Some(Duration::from_millis(45)),
            0,
            Duration::from_millis(46),
            Duration::from_millis(995),
            timeout,
        ));
        assert!(!should_trigger_inflight_stall_recovery(
            1,
            None,
            1,
            Duration::from_millis(1),
            Duration::from_millis(950),
            timeout,
        ));
        assert!(!should_trigger_inflight_stall_recovery(
            1,
            None,
            0,
            Duration::from_millis(2),
            Duration::from_millis(950),
            timeout,
        ));
    }

    #[test]
    fn test_genuine_inflight_stall_still_recovers_promptly_without_0fps_deadlock() {
        let timeout = Duration::from_millis(290);
        assert!(should_trigger_inflight_stall_recovery(
            1,
            Some(Duration::from_millis(290)),
            0,
            Duration::from_millis(291),
            Duration::from_millis(740),
            timeout,
        ));
        assert!(should_trigger_inflight_stall_recovery(
            4,
            Some(Duration::from_millis(310)),
            1,
            Duration::from_millis(16),
            Duration::from_millis(320),
            timeout,
        ));
        assert!(should_trigger_inflight_stall_recovery(
            1,
            None,
            0,
            Duration::from_millis(300),
            Duration::from_millis(600),
            timeout,
        ));
        assert!(!should_trigger_inflight_stall_recovery(
            3,
            Some(Duration::from_millis(310)),
            0,
            Duration::from_millis(16),
            Duration::from_millis(80),
            timeout,
        ));
        assert!(!should_trigger_inflight_stall_recovery(
            0,
            None,
            0,
            Duration::from_secs(5),
            Duration::from_secs(5),
            timeout,
        ));
    }

    #[test]
    fn test_motion_burst_excludes_micro_dirty_cursor_and_clock_updates() {
        assert!(!is_motion_burst_frame(0));
        assert!(!is_motion_burst_frame(1));
        assert!(!is_motion_burst_frame(12));
        assert!(is_motion_burst_frame(13));
        assert!(is_motion_burst_frame(250));
        assert!(is_motion_burst_frame(1000));
    }
}
