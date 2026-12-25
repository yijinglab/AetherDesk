//! Pure Host presenter pacing constants, concurrency slots, MMCSS scheduling guard, and
//! stream-geometry / stall-recovery helpers extracted from `presenter.rs`.

use aether_capture::CapturedDesktopFrame;
use aether_input::is_windows_system_profile_path;
use aether_media::NetworkTier;
use aether_net::path_policy::{PathDecision, Transport};
use parking_lot::{Condvar, Mutex};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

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
/// Wait time after desktop motion stops before emitting one crisp low-QP settle P-frame
/// (snaps static 4K text razor-sharp without 300 KB IDR bursts, then idles at 0 fps / 0 kbps).
pub(crate) const MOTION_BURST_IDLE_REFRESH_DELAY: Duration = Duration::from_millis(135);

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

    pub(crate) fn generation(&self) -> u64 {
        *self.gen.lock()
    }

    pub(crate) fn notify(&self) {
        let mut g = self.gen.lock();
        *g = g.wrapping_add(1);
        self.cv.notify_one();
    }

    /// Waits up to `timeout` ONLY if `notify()` has not been called since `seen_gen` was sampled.
    /// Prevents lost wakeups when input or control events fire while the capture thread is inside
    /// `poll_next(0)`.
    pub(crate) fn wait_since_timeout(&self, seen_gen: u64, timeout: Duration) {
        let mut g = self.gen.lock();
        if *g == seen_gen {
            let _ = self.cv.wait_for(&mut g, timeout);
        }
    }

    pub(crate) fn wait_timeout(&self, timeout: Duration) {
        let seen = self.generation();
        self.wait_since_timeout(seen, timeout);
    }
}

/// Zero-busy-spin sub-millisecond timer used by the video pacer and frame-rate gate.
/// Uses `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` on Windows 10 1803+ (~0.5 ms kernel sleep accuracy
/// with 0% CPU burn) and `std::thread::sleep` (`nanosleep`) on macOS/Linux.
#[cfg(target_os = "windows")]
pub(crate) struct PreciseWaiter {
    handle: isize,
}

#[cfg(target_os = "windows")]
impl PreciseWaiter {
    pub(crate) fn new() -> Self {
        const CREATE_WAITABLE_TIMER_HIGH_RESOLUTION: u32 = 0x0000_0002;
        const TIMER_ALL_ACCESS: u32 = 0x001F_0003;
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateWaitableTimerExW(
                attrs: *const std::ffi::c_void,
                name: *const u16,
                flags: u32,
                access: u32,
            ) -> isize;
        }
        let handle = unsafe {
            CreateWaitableTimerExW(
                std::ptr::null(),
                std::ptr::null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS,
            )
        };
        Self { handle }
    }

    pub(crate) fn sleep_until(&self, target: Instant) {
        let now = Instant::now();
        if now >= target {
            return;
        }
        let rem = target - now;
        if rem < Duration::from_micros(250) {
            return;
        }
        if self.handle != 0 {
            #[link(name = "kernel32")]
            extern "system" {
                fn SetWaitableTimer(
                    timer: isize,
                    due_time: *const i64,
                    period: i32,
                    completion: *const std::ffi::c_void,
                    arg: *const std::ffi::c_void,
                    resume: i32,
                ) -> i32;
                fn WaitForSingleObject(handle: isize, ms: u32) -> u32;
            }
            let due_100ns = -((rem.as_nanos() / 100).max(1).min(i64::MAX as u128) as i64);
            let ok = unsafe {
                SetWaitableTimer(
                    self.handle,
                    &due_100ns,
                    0,
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                )
            };
            if ok != 0 {
                unsafe {
                    WaitForSingleObject(self.handle, 0xFFFF_FFFF);
                }
                return;
            }
        }
        std::thread::sleep(rem);
    }
}

#[cfg(target_os = "windows")]
impl Drop for PreciseWaiter {
    fn drop(&mut self) {
        if self.handle != 0 {
            #[link(name = "kernel32")]
            extern "system" {
                fn CloseHandle(handle: isize) -> i32;
            }
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) struct PreciseWaiter;

#[cfg(not(target_os = "windows"))]
impl PreciseWaiter {
    pub(crate) fn new() -> Self {
        Self
    }

    pub(crate) fn sleep_until(&self, target: Instant) {
        let now = Instant::now();
        if now >= target {
            return;
        }
        let rem = target - now;
        if rem >= Duration::from_micros(250) {
            std::thread::sleep(rem);
        }
    }
}

/// Above this, ABR's curve can only be reporting a *real*, measured, non-zero loss rate: its
/// `loss_rate_permille == 0 -> fec_floor` / `<= 5 -> fec_floor.max(0.08)` shape (`abr.rs`) means
/// ANY non-zero loss (even 0.1 permille) is floored at `>= 0.08`, strictly above the confirmed-
/// clean direct-P2P resting value (`1/16 == 0.0625`, only ever reached after 200 consecutive
/// clean samples -- see `DIRECT_CLEAN_STREAK_CONFIRM` in `abr.rs`) and at the relay zero-loss
/// resting value (`0.08` itself). So a value at or below this ceiling can only be a path's fixed
/// zero-measured-loss resting floor, never a loss-driven one -- see `compute_effective_fec_ratio`.
const ABR_ZERO_LOSS_RESTING_FLOOR_CEILING: f32 = 0.07;

/// Computes the final per-frame RS-FEC redundancy ratio from ABR's recommendation:
/// - Clean zero-loss Gigabit LAN (`< 5 ms`) or lossless TCP L5 Relay (`Tier5PublicRelay`): `0.0`
///   for both P-frames and IDRs (zero FFT CPU / zero parity overhead; NACK handles rare flukes and
///   any non-zero loss immediately re-arms ABR FEC).
/// - ABR sitting at a path's zero-measured-loss resting floor (`<= ABR_ZERO_LOSS_RESTING_FLOOR_CEILING`,
///   e.g. confirmed-clean public direct P2P's fixed `1/16` floor): IDRs get no extra loading on
///   top of what ABR already recommends for P-frames, instead of being inflated to the 15% WAN
///   baseline just because that path type isn't LAN/TCP-relay-exempt.
/// - Small but non-zero ABR FEC (`ABR_ZERO_LOSS_RESTING_FLOOR_CEILING < fec_ratio <= 0.085`, e.g.
///   real measured loss on WAN UDP / L4-XDP, which ABR floors at `0.08`): keeps ABR's P-frame
///   ratio and a compact `0.15` IDR floor (half the old 30% IDR overhead) to absorb sudden
///   first-burst drops.
/// - Lossy links (`fec_ratio > 0.085`): full adaptive FEC + 1.25× IDR super-protection
///   (`0.25..=1.10`).
pub(crate) fn compute_effective_fec_ratio(
    abr_fec_ratio: f32,
    is_keyframe: bool,
    low_rtt_direct: bool,
    fast_direct_path: bool,
    path_rtt: Duration,
    active_tier: NetworkTier,
) -> f32 {
    let clean_zero_loss_lan = abr_fec_ratio <= 0.001
        && (low_rtt_direct || fast_direct_path)
        && path_rtt > Duration::ZERO
        && path_rtt < Duration::from_millis(5);
    let clean_zero_loss_tcp_relay =
        abr_fec_ratio <= 0.001 && active_tier == NetworkTier::Tier5PublicRelay;
    if clean_zero_loss_lan || clean_zero_loss_tcp_relay {
        return 0.0;
    }
    if is_keyframe {
        if abr_fec_ratio <= ABR_ZERO_LOSS_RESTING_FLOOR_CEILING {
            // ABR cannot be reacting to real loss here (see the constant's doc comment): this is
            // a path's fixed zero-measured-loss resting floor (0.0 for the exempt cases above,
            // or exactly 1/16 for confirmed-clean public direct P2P). Pass it through unchanged
            // instead of inflating it to the 15% WAN baseline.
            abr_fec_ratio
        } else if abr_fec_ratio <= 0.085 {
            // Compact IDR baseline for small but non-zero ABR FEC on WAN UDP / L4-XDP links.
            0.15
        } else {
            (abr_fec_ratio * 1.25).clamp(if low_rtt_direct { 0.25 } else { 0.30 }, 1.10)
        }
    } else if fast_direct_path && path_rtt > Duration::ZERO && path_rtt < Duration::from_millis(5) {
        abr_fec_ratio.min(0.05)
    } else {
        abr_fec_ratio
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

    pub(crate) fn store(&self, frame: CapturedDesktopFrame) {
        *self.latest.lock() = Some(frame);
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

/// Phase 3 A3c (05-phase3-design doc §2.6 A3c): derives the telemetry fields `ctrl_task` reports
/// -- `is_direct`/`mode_label`/`xdp_active`/`fp_rtt_us` (fed to `NetworkTier::classify_with_rtt`
/// and the ABR `is_direct` parameter) and `fastpath_carries_media` -- either from the shared
/// arbiter's real pick (`use_arbiter` on and `shadow_decision` holds one) or from `fallback` (the
/// pre-existing `fp_route` heuristic), used verbatim whenever the flag is off or the arbiter has
/// no decision yet.
///
/// `fastpath_carries_media` is deliberately its own field, not `fp_rtt_us > 0`: once `fp_rtt_us`
/// can be the arbiter's *QUIC* winner RTT (not only ever a fast-path RTT, the way it was before
/// A3c), `fp_rtt_us > 0` stops meaning "a FastPath transport is in play" -- a QUIC-only session
/// with a perfectly real, positive RTT would wrongly look like "fast path in use" to a caller
/// that kept reading it that way, and get a later RTT reading sourced from the wrong signal
/// (`presenter.rs`'s `transport_rtt_us` -- see that call site's own comment). `fastpath_carries_media`
/// reads `shadow_decision`'s own `carrier.transport` instead, which is never ambiguous this way.
///
/// A free function (not inlined into `serve_authenticated_peer`) specifically so this is
/// unit-testable on its own: this exact derivation is where that bug slipped through un-tested
/// the first time around.
pub(crate) fn derive_a3c_telemetry_fields(
    use_arbiter: bool,
    shadow_decision: Option<(PathDecision, u32)>,
    fallback: (bool, &'static str, bool, u32),
) -> (bool, &'static str, bool, u32, bool) {
    let legacy_fastpath_carries_media = fallback.3 > 0;
    if !use_arbiter {
        return (
            fallback.0,
            fallback.1,
            fallback.2,
            fallback.3,
            legacy_fastpath_carries_media,
        );
    }
    match shadow_decision {
        Some((sd, winner_rtt_us)) => {
            let is_direct = sd.class.is_direct;
            let mode_label = if is_direct {
                sd.carrier.kind.to_direct_mode_label()
            } else {
                "Relay"
            };
            let xdp_active = sd.class.is_xdp_relay;
            let fastpath_carries_media = sd.carrier.transport == Transport::FastPath;
            (
                is_direct,
                mode_label,
                xdp_active,
                winner_rtt_us,
                fastpath_carries_media,
            )
        }
        None => (
            fallback.0,
            fallback.1,
            fallback.2,
            fallback.3,
            legacy_fastpath_carries_media,
        ),
    }
}

/// Capture polls every <=8 ms when healthy (80 ms while video is paused), so 3 s of silence is
/// already abnormal.
pub(crate) const CAPTURE_STALE_US: u64 = 3_000_000;
/// The encoder thread loops at least every ~50 ms, idle or not, so an older heartbeat means it is
/// blocked inside a call. Blocks of many seconds that clear on their own happen (seen repeatedly on a
/// Mac Host), and waiting one out costs little while disconnecting starts a
/// reconnect loop, so only a block this long counts as hung.
pub(crate) const ENCODER_HUNG_US: u64 = 60_000_000;
/// A block this long is worth a log line even though the session is kept.
pub(crate) const ENCODER_STALL_LOG_US: u64 = 5_000_000;

/// How long a relay-less (pure-direct) fast path may stay unready before it is rebuilt on a new
/// socket. Shorter dropouts recover in place by re-punching.
pub(crate) const DIRECT_ONLY_REBIND_AFTER: Duration = Duration::from_secs(10);

/// A capture or encoder loop iteration this long is reported with the stage that took longest.
pub(crate) const STALL_REPORT: Duration = Duration::from_secs(1);

/// Times the stages of each iteration of a Host thread loop, so a stall of seconds can be pinned on
/// the call that blocked.
pub(crate) struct StageTimer {
    iteration_start: Instant,
    stage: &'static str,
    stage_start: Instant,
    slowest: (&'static str, Duration),
}

impl StageTimer {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            iteration_start: now,
            stage: "other",
            stage_start: now,
            slowest: ("other", Duration::ZERO),
        }
    }

    /// Ends the current stage and starts `stage`.
    pub(crate) fn enter(&mut self, stage: &'static str, now: Instant) {
        let spent = now.saturating_duration_since(self.stage_start);
        if spent > self.slowest.1 {
            self.slowest = (self.stage, spent);
        }
        self.stage = stage;
        self.stage_start = now;
    }

    /// Call at the top of the loop, which also covers every `continue`. When the iteration that just
    /// ended reached `threshold`, returns its duration, its slowest stage and that stage's duration.
    pub(crate) fn restart(
        &mut self,
        now: Instant,
        threshold: Duration,
    ) -> Option<(Duration, &'static str, Duration)> {
        self.enter("other", now);
        let total = now.saturating_duration_since(self.iteration_start);
        let report = (total >= threshold).then_some((total, self.slowest.0, self.slowest.1));
        *self = Self::new(now);
        report
    }
}

/// What the Host does with a Viewer's `RequestVideoPipelineRestart`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PipelineRestartAction {
    /// Both threads are alive: the Viewer sees 0 FPS only because the desktop is static.
    Ignore,
    /// Capture is stale or erroring: soft-reset the encoder and re-acquire the capturer.
    ReacquireCapture,
    /// The encoder thread stopped looping: only a fresh session recovers it.
    Disconnect,
}

/// `encoder_heartbeat_age_us` is the time since the encoder thread last started a loop iteration,
/// NOT the time since it last encoded a frame. A static desktop is deliberately never encoded, so
/// "no recent encode" is its normal state; treating that as a hung encoder disconnected every idle
/// session in v0.2.167.
pub(crate) fn classify_pipeline_restart_request(
    capture_errors: u32,
    capture_age_us: u64,
    encoder_heartbeat_age_us: u64,
) -> PipelineRestartAction {
    if encoder_heartbeat_age_us >= ENCODER_HUNG_US {
        PipelineRestartAction::Disconnect
    } else if capture_errors == 0 && capture_age_us < CAPTURE_STALE_US {
        PipelineRestartAction::Ignore
    } else {
        PipelineRestartAction::ReacquireCapture
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_net::path_policy::{Carrier, PathClass, PathKind, SwitchReason};

    #[test]
    fn stage_timer_blames_the_slowest_stage_of_a_stalled_iteration() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut timer = StageTimer::new(start);
        timer.enter("frame wait", at(1));
        timer.enter("encode", at(10));
        timer.enter("other", at(6_010));
        assert_eq!(
            timer.restart(at(6_012), STALL_REPORT),
            Some((
                Duration::from_millis(6_012),
                "encode",
                Duration::from_millis(6_000)
            ))
        );
        // The next iteration starts clean.
        timer.enter("encode", at(6_013));
        assert_eq!(timer.restart(at(6_040), STALL_REPORT), None);
    }

    #[test]
    fn pipeline_restart_request_on_an_idle_static_desktop_is_ignored() {
        // Healthy idle session: capture polled 8 ms ago, encoder thread looped 50 ms ago. How long
        // ago a frame was last *encoded* is deliberately not an input.
        assert_eq!(
            classify_pipeline_restart_request(0, 8_000, 50_000),
            PipelineRestartAction::Ignore
        );
        // A slow encoder re-init (codec / resolution switch) is not a hang.
        assert_eq!(
            classify_pipeline_restart_request(0, 8_000, 3_000_000),
            PipelineRestartAction::Ignore
        );
        // Neither is a block of many seconds that may still clear (seen on a Mac Host).
        assert_eq!(
            classify_pipeline_restart_request(0, 8_000, 30_000_000),
            PipelineRestartAction::Ignore
        );
    }

    #[test]
    fn pipeline_restart_request_disconnects_only_for_a_hung_encoder_thread() {
        assert_eq!(
            classify_pipeline_restart_request(0, 8_000, 61_000_000),
            PipelineRestartAction::Disconnect
        );
        assert_eq!(
            classify_pipeline_restart_request(3, 10_000_000, ENCODER_HUNG_US),
            PipelineRestartAction::Disconnect
        );
    }

    #[test]
    fn pipeline_restart_request_reacquires_an_unhealthy_capture() {
        assert_eq!(
            classify_pipeline_restart_request(0, CAPTURE_STALE_US, 50_000),
            PipelineRestartAction::ReacquireCapture
        );
        assert_eq!(
            classify_pipeline_restart_request(1, 8_000, 50_000),
            PipelineRestartAction::ReacquireCapture
        );
    }

    fn mk_decision(transport: Transport, kind: PathKind, rtt: Duration, epoch: u64) -> PathDecision {
        let carrier = Carrier::new(transport, kind);
        PathDecision {
            carrier,
            class: PathClass::classify(carrier, rtt),
            since: Instant::now(),
            epoch,
            reason: SwitchReason::Init,
        }
    }

    #[test]
    fn derive_a3c_telemetry_fields_uses_fallback_verbatim_when_arbiter_off() {
        let fallback = (true, "LAN", false, 12_000u32);
        let decision = mk_decision(Transport::Quic, PathKind::Lan, Duration::from_millis(5), 1);
        assert_eq!(
            derive_a3c_telemetry_fields(false, Some((decision, 9_000)), fallback),
            (true, "LAN", false, 12_000, true),
            "arbiter off must ignore shadow_decision entirely and reuse fallback byte-for-byte"
        );
    }

    #[test]
    fn derive_a3c_telemetry_fields_uses_fallback_when_arbiter_has_no_decision_yet() {
        let fallback = (false, "Relay", true, 0u32);
        assert_eq!(
            derive_a3c_telemetry_fields(true, None, fallback),
            (false, "Relay", true, 0, false)
        );
    }

    #[test]
    fn derive_a3c_telemetry_fields_fastpath_carries_media_tracks_transport_not_rtt_sign() {
        let fallback = (false, "Relay", true, 0u32);

        // Regression case for the bug this function was extracted to catch: the arbiter's
        // winner is a *QUIC* carrier with a perfectly real, positive RTT. fp_rtt_us (the 4th
        // field) is that RTT -- but fastpath_carries_media (the 5th field) must stay false,
        // since no FastPath transport is actually serving this session.
        let quic_winner = mk_decision(Transport::Quic, PathKind::Lan, Duration::from_millis(5), 7);
        assert_eq!(
            derive_a3c_telemetry_fields(true, Some((quic_winner, 5_000)), fallback),
            (true, "LAN", false, 5_000, false),
            "a QUIC winner with a real, positive RTT must not look like a FastPath carrier"
        );

        let fastpath_winner =
            mk_decision(Transport::FastPath, PathKind::P2pV4, Duration::from_millis(5), 8);
        let (.., fastpath_carries_media) =
            derive_a3c_telemetry_fields(true, Some((fastpath_winner, 5_000)), fallback);
        assert!(
            fastpath_carries_media,
            "a FastPath winner must look like a FastPath carrier"
        );

        let xdp_relay_winner =
            mk_decision(Transport::FastPath, PathKind::XdpRelay, Duration::from_millis(20), 9);
        assert_eq!(
            derive_a3c_telemetry_fields(true, Some((xdp_relay_winner, 20_000)), fallback),
            (false, "Relay", true, 20_000, true),
            "an XDP relay winner is both xdp_active and fastpath_carries_media"
        );
    }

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

    #[test]
    fn test_capture_wake_signal_does_not_lose_pre_wait_notify() {
        let sig = CaptureWakeSignal::new();
        let seen = sig.generation();
        // Notify fires BEFORE `wait_since_timeout` (e.g. while capture thread was inside poll_next).
        sig.notify();
        let t0 = Instant::now();
        sig.wait_since_timeout(seen, Duration::from_millis(500));
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "pre-wait notify must wake immediately instead of sleeping 500 ms"
        );
    }

    #[test]
    fn test_compute_effective_fec_ratio_policy() {
        // 0% loss LAN (<5 ms): 0.0 for both P-frame and IDR.
        assert_eq!(
            compute_effective_fec_ratio(
                0.0,
                false,
                true,
                true,
                Duration::from_millis(1),
                NetworkTier::Tier1Lan,
            ),
            0.0
        );
        assert_eq!(
            compute_effective_fec_ratio(
                0.0,
                true,
                true,
                true,
                Duration::from_millis(1),
                NetworkTier::Tier1Lan,
            ),
            0.0
        );

        // 0% loss TCP L5 Relay: 0.0 for both P-frame and IDR.
        assert_eq!(
            compute_effective_fec_ratio(
                0.0,
                false,
                false,
                false,
                Duration::from_millis(35),
                NetworkTier::Tier5PublicRelay,
            ),
            0.0
        );
        assert_eq!(
            compute_effective_fec_ratio(
                0.0,
                true,
                false,
                false,
                Duration::from_millis(35),
                NetworkTier::Tier5PublicRelay,
            ),
            0.0
        );

        // 0% loss WAN UDP / L4-XDP: 8% P-frame / 15% IDR compact baseline.
        assert!(
            (compute_effective_fec_ratio(
                0.08,
                false,
                false,
                false,
                Duration::from_millis(25),
                NetworkTier::Tier4XdpRelay,
            ) - 0.08)
                .abs()
                < 1e-6
        );
        assert!(
            (compute_effective_fec_ratio(
                0.08,
                true,
                false,
                false,
                Duration::from_millis(25),
                NetworkTier::Tier4XdpRelay,
            ) - 0.15)
                .abs()
                < 1e-6
        );

        // ABR already at zero FEC on a non-exempt WAN path (0% loss public P2P direct,
        // RTT >= 5 ms): IDR must stay at 0.0 instead of being lifted to the 15% WAN baseline.
        assert_eq!(
            compute_effective_fec_ratio(
                0.0,
                true,
                false,
                false,
                Duration::from_millis(22),
                NetworkTier::Tier3Ipv4P2p,
            ),
            0.0
        );

        // Direct P2P's confirmed-clean resting floor (1/16 == 0.0625, from abr.rs's
        // `direct_confirmed_clean` branch after 200 consecutive zero-loss samples) must NOT be
        // inflated to the 15% IDR baseline: ABR's curve can only produce this exact value when
        // there is confirmed zero real loss (any non-zero loss floors it at >= 0.08), so the IDR
        // gets no extra loading.
        assert!(
            (compute_effective_fec_ratio(
                0.0625,
                true,
                false,
                false,
                Duration::from_millis(22),
                NetworkTier::Tier3Ipv4P2p,
            ) - 0.0625)
                .abs()
                < 1e-6
        );

        // The moment ABR reports a value at/above its "real loss" floor (0.08 -- reached by
        // relay's own zero-loss resting floor, or by ANY non-zero measured loss on either path
        // type per abr.rs's `fec_floor.max(0.08)` for `loss_rate_permille in 1..=5`), the compact
        // 15% IDR baseline still applies: at this boundary we can no longer prove loss is zero.
        assert!(
            (compute_effective_fec_ratio(
                0.08,
                true,
                false,
                false,
                Duration::from_millis(22),
                NetworkTier::Tier3Ipv4P2p,
            ) - 0.15)
                .abs()
                < 1e-6
        );

        // Lossy WAN link: full keyframe super-protection preserved.
        assert!(
            compute_effective_fec_ratio(
                0.25,
                true,
                false,
                false,
                Duration::from_millis(45),
                NetworkTier::Tier4XdpRelay,
            ) >= 0.30
        );
    }
}
