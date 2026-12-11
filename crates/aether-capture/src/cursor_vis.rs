use std::time::{Duration, Instant};

/// Minimum duration a visible Win32 OS cursor must move inside the captured output without any
/// DXGI hardware cursor update (`LastMouseUpdateTime != 0`) before we conclude Windows DWM is
/// compositing a software cursor directly into the desktop swapchain pixels.
const SW_CURSOR_MOVE_CONFIRM: Duration = Duration::from_millis(24);

/// Minimum duration after an explicit WDDM hardware cursor plane hide (`LastMouseUpdateTime != 0`
/// with `PointerPosition.Visible == FALSE`) while the global Win32 cursor remains visible inside
/// this monitor before suppressing the Viewer's local cursor (handles dynamic fallback on XOR
/// I-beam or oversized High-DPI cursors without flickering on monitor-edge crossings).
const HW_TO_SW_DEMOTE_CONFIRM: Duration = Duration::from_millis(16);

/// Interval between `GetCursorInfo` polls when DXGI `AcquireNextFrame(0)` returns `WAIT_TIMEOUT`.
const TIMEOUT_POLL_INTERVAL: Duration = Duration::from_millis(16);

/// Periodic keepalive interval while `effective_visible == false` so an unreliable QUIC/UDP
/// `CursorPosDatagram` loss over WAN/Relay never leaves a duplicate local cursor stuck visible.
const HIDDEN_CURSOR_KEEPALIVE: Duration = Duration::from_millis(250);

/// Diagnostic reason explaining why `CursorVisibilityTracker` currently reports visible or hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CursorVisReason {
    HardwareCursorPlane,
    PhysicalOutputClean,
    GlobalCursorNotShowingClean,
    DwmSoftwareBaked,
    OutsideCapturedOutput,
}

/// Per-output state machine discriminating **Hardware Cursor Plane** monitors (where DWM leaves
/// desktop pixels clean and the Viewer renders a 0 ms local hardware cursor) from **DWM
/// Software-Composited Cursor** virtual displays (such as third-party IddCx drivers without
/// `IddCxMonitorSetupHardwareCursor`, `MttVDD` with `HardwareCursor=false`, or dynamic High-DPI /
/// XOR software fallback, where DWM already bakes Cursor #1 into the captured video texture and
/// the Viewer must hide Cursor #2).
#[derive(Debug, Clone)]
pub(crate) struct CursorVisibilityTracker {
    can_software_bake_cursor: bool,
    dxgi_hw_visible: bool,
    has_seen_hw_cursor: bool,
    software_cursor_baked: bool,
    effective_visible: bool,
    last_reason: CursorVisReason,
    last_global_pos: Option<(i32, i32)>,
    last_present_pos: Option<(i32, i32)>,
    unacked_inside_move_since: Option<Instant>,
    unacked_present_moves: u8,
    hw_hide_inside_since: Option<Instant>,
    last_emitted_visible: Option<bool>,
    last_emit_at: Option<Instant>,
    last_timeout_poll_at: Instant,
}

impl CursorVisibilityTracker {
    pub(crate) fn new(init_global_pos: (i32, i32), now: Instant) -> Self {
        Self::with_bake_capability(init_global_pos, now, true)
    }

    pub(crate) fn with_bake_capability(
        init_global_pos: (i32, i32),
        now: Instant,
        can_software_bake_cursor: bool,
    ) -> Self {
        Self {
            can_software_bake_cursor,
            dxgi_hw_visible: false,
            has_seen_hw_cursor: false,
            software_cursor_baked: false,
            effective_visible: true,
            last_reason: CursorVisReason::PhysicalOutputClean,
            last_global_pos: Some(init_global_pos),
            last_present_pos: Some(init_global_pos),
            unacked_inside_move_since: None,
            unacked_present_moves: 0,
            hw_hide_inside_since: None,
            last_emitted_visible: None,
            last_emit_at: None,
            last_timeout_poll_at: now
                .checked_sub(TIMEOUT_POLL_INTERVAL)
                .unwrap_or(now),
        }
    }

    /// Resets hardware/software cursor discrimination when switching monitors or after a real
    /// display geometry change (deliberately NOT called on periodic same-resolution IddCx
    /// `DXGI_ERROR_ACCESS_LOST` fast-refreshes so virtual displays never blink every 5 seconds).
    #[allow(dead_code)]
    pub(crate) fn reset_for_output_change(&mut self, init_global_pos: (i32, i32), now: Instant) {
        self.reset_for_output_change_with_capability(
            init_global_pos,
            now,
            self.can_software_bake_cursor,
        );
    }

    pub(crate) fn reset_for_output_change_with_capability(
        &mut self,
        init_global_pos: (i32, i32),
        now: Instant,
        can_software_bake_cursor: bool,
    ) {
        *self = Self::with_bake_capability(init_global_pos, now, can_software_bake_cursor);
    }

    #[allow(dead_code)]
    pub(crate) fn set_software_bake_capability(&mut self, can_bake: bool) {
        self.can_software_bake_cursor = can_bake;
        if !can_bake {
            self.software_cursor_baked = false;
            self.unacked_inside_move_since = None;
            self.unacked_present_moves = 0;
            self.hw_hide_inside_since = None;
        }
    }

    pub(crate) fn reason(&self) -> CursorVisReason {
        self.last_reason
    }

    /// Returns `true` once DWM software-composited cursor baking has been confirmed on this output
    /// (and no WDDM hardware cursor plane is currently active).
    pub(crate) fn is_software_cursor_baked(&self) -> bool {
        self.can_software_bake_cursor && self.software_cursor_baked && !self.dxgi_hw_visible
    }

    /// Records an explicit Host-side `SetCursorPos` warp onto this output (after switching
    /// monitors or opening/resizing a virtual display) so DWM software-cursor detection arms
    /// immediately even before the user moves the mouse.
    pub(crate) fn notify_warped_inside(&mut self, warped_pos: (i32, i32), now: Instant) {
        self.last_global_pos = Some(warped_pos);
        self.last_present_pos = Some(warped_pos);
        if self.can_software_bake_cursor && !self.has_seen_hw_cursor && !self.dxgi_hw_visible {
            self.unacked_inside_move_since = Some(now);
        }
    }

    #[cfg(test)]
    pub(crate) fn effective_visible(&self) -> bool {
        self.effective_visible
    }

    pub(crate) fn is_inside_output(pos: (i32, i32), rect: (i32, i32, i32, i32)) -> bool {
        let (l, t, r, b) = rect;
        let w = r - l;
        let h = b - t;
        if w <= 4 || h <= 4 {
            return false;
        }
        let mx = (w / 64).clamp(2, 8);
        let my = (h / 64).clamp(2, 8);
        pos.0 >= l + mx && pos.0 < r - mx && pos.1 >= t + my && pos.1 < b - my
    }

    /// Evaluates cursor visibility on a successful `IDXGIOutputDuplication::AcquireNextFrame` tick
    /// and returns `(effective_visible, should_emit_cursor_update)`.
    ///
    /// `dxgi_has_hw_shape` (`frame_info.PointerShapeBufferSize > 0`) is used ONLY to emit in-place
    /// `WM_SETCURSOR` shape changes when the cursor is already visible; it MUST NEVER promote an
    /// output to `dxgi_hw_visible = true`, because Frame 0 of `DuplicateOutput` on a 4K virtual
    /// display often pre-populates cached Monitor-1 shape metadata while `PointerPosition.Visible == FALSE`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_acquired_frame(
        &mut self,
        now: Instant,
        desktop_rect: (i32, i32, i32, i32),
        desktop_presented: bool,
        mouse_updated: bool,
        dxgi_pointer_visible: bool,
        dxgi_has_hw_shape: bool,
        global_showing: bool,
        global_pos: (i32, i32),
    ) -> (bool, bool) {
        self.last_timeout_poll_at = now;
        let vis = self.update_state(
            now,
            desktop_rect,
            desktop_presented,
            mouse_updated,
            dxgi_pointer_visible,
            global_showing,
            global_pos,
        );
        let emit = self.should_emit(vis, mouse_updated || (dxgi_has_hw_shape && vis), now);
        (vis, emit)
    }

    /// Lightweight poll invoked when `AcquireNextFrame(0)` returns `DXGI_ERROR_WAIT_TIMEOUT`.
    /// Queries `global_info_fn` at most once per [`TIMEOUT_POLL_INTERVAL`] (16 ms).
    /// Returns `Some(effective_visible)` only when a `CursorUpdate` should be emitted.
    pub(crate) fn on_wait_timeout<F>(
        &mut self,
        now: Instant,
        desktop_rect: (i32, i32, i32, i32),
        global_info_fn: F,
    ) -> Option<(bool, (i32, i32))>
    where
        F: FnOnce() -> (bool, (i32, i32)),
    {
        if now.saturating_duration_since(self.last_timeout_poll_at) < TIMEOUT_POLL_INTERVAL {
            return None;
        }
        self.last_timeout_poll_at = now;
        let (global_showing, global_pos) = global_info_fn();
        let vis = self.update_state(
            now,
            desktop_rect,
            false,
            false,
            false,
            global_showing,
            global_pos,
        );
        if self.should_emit(vis, false, now) {
            Some((vis, global_pos))
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_state(
        &mut self,
        now: Instant,
        desktop_rect: (i32, i32, i32, i32),
        desktop_presented: bool,
        mouse_updated: bool,
        dxgi_pointer_visible: bool,
        global_showing: bool,
        global_pos: (i32, i32),
    ) -> bool {
        let inside = Self::is_inside_output(global_pos, desktop_rect);
        let moved = self.last_global_pos.is_some_and(|prev| prev != global_pos);
        self.last_global_pos = Some(global_pos);

        if !global_showing {
            // When Windows reports `(CURSORINFO.flags & CURSOR_SHOWING) == 0` (e.g., headless /
            // mouseless PC, virtual HID stub without physical mouse, post-RDP console detach,
            // Winlogon Lock Screen / UAC, or `CURSOR_SUPPRESSED` touch mode), DWM draws ZERO
            // cursor into the desktop texture (even on a 4K virtual display). Keep the Viewer's
            // local cursor visible in Absolute Mouse mode; FPS games use Relative Mouse Mode
            // (`Ctrl+Alt+Shift+Z`) on the Viewer to grab & hide the local pointer independently.
            if mouse_updated {
                self.dxgi_hw_visible = dxgi_pointer_visible;
            }
            if desktop_presented || mouse_updated {
                self.last_present_pos = Some(global_pos);
            }
            self.software_cursor_baked = false;
            self.unacked_inside_move_since = None;
            self.unacked_present_moves = 0;
            self.hw_hide_inside_since = None;
            self.effective_visible = true;
            self.last_reason = CursorVisReason::GlobalCursorNotShowingClean;
            return true;
        }

        if !self.can_software_bake_cursor {
            // Real physical PCI GPU outputs (Nvidia / AMD / Intel) without Windows Pointer Trails
            // NEVER software-bake the standard mouse cursor into `IDXGIOutputDuplication`. Even
            // when the physical monitor is powered off, in DPMS standby, KVM-switched, at 30 Hz,
            // or under MPO/G-SYNC skipping `LastMouseUpdateTime`, keep the Viewer's local cursor
            // visible instead of falsely assuming a software-baked virtual display!
            if mouse_updated {
                self.dxgi_hw_visible = dxgi_pointer_visible;
                if dxgi_pointer_visible {
                    self.has_seen_hw_cursor = true;
                }
            }
            if desktop_presented || mouse_updated {
                self.last_present_pos = Some(global_pos);
            }
            self.software_cursor_baked = false;
            self.unacked_inside_move_since = None;
            self.unacked_present_moves = 0;
            self.hw_hide_inside_since = None;
            self.effective_visible = true;
            self.last_reason = if self.dxgi_hw_visible {
                CursorVisReason::HardwareCursorPlane
            } else {
                CursorVisReason::PhysicalOutputClean
            };
            return true;
        }

        // Note: per Microsoft's DXGIDesktopDuplication specification, `PointerPosition` is ONLY
        // populated by DXGI when `LastMouseUpdateTime != 0` (`mouse_updated == true`); on
        // desktop-only frames (`mouse_updated == false`), `PointerPosition.Visible` is 0 even when
        // a hardware cursor is active! Conversely, `PointerShapeBufferSize > 0` on Frame 0 does
        // NOT prove hardware-plane visibility on this output.
        if mouse_updated && dxgi_pointer_visible {
            self.dxgi_hw_visible = true;
            self.has_seen_hw_cursor = true;
            self.software_cursor_baked = false;
            self.last_present_pos = Some(global_pos);
            self.unacked_inside_move_since = None;
            self.unacked_present_moves = 0;
            self.hw_hide_inside_since = None;
        } else if mouse_updated && !dxgi_pointer_visible {
            self.dxgi_hw_visible = false;
            self.last_present_pos = Some(global_pos);
            self.unacked_inside_move_since = None;
            self.unacked_present_moves = 0;
            if inside {
                if !self.has_seen_hw_cursor {
                    self.software_cursor_baked = true;
                } else {
                    let since = *self.hw_hide_inside_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= HW_TO_SW_DEMOTE_CONFIRM {
                        self.software_cursor_baked = true;
                    }
                }
            } else {
                self.hw_hide_inside_since = None;
            }
        } else {
            // `mouse_updated == false` (`LastMouseUpdateTime == 0`)
            if inside && !self.dxgi_hw_visible {
                if desktop_presented {
                    self.last_present_pos = Some(global_pos);
                }
                if let Some(since) = self.hw_hide_inside_since {
                    if now.saturating_duration_since(since) >= HW_TO_SW_DEMOTE_CONFIRM {
                        self.software_cursor_baked = true;
                    }
                }
                if !self.has_seen_hw_cursor {
                    if moved {
                        self.unacked_inside_move_since.get_or_insert(now);
                    }
                    if let Some(since) = self.unacked_inside_move_since {
                        if now.saturating_duration_since(since) >= SW_CURSOR_MOVE_CONFIRM {
                            self.software_cursor_baked = true;
                        }
                    }
                }
            } else if inside && self.dxgi_hw_visible {
                // Self-healing guard: if a quirky IddCx virtual display emitted a stale Frame-0
                // `Visible = TRUE` and then DWM software-bakes the moving cursor into the desktop
                // texture (`desktop_presented == true` across >= 5 distinct moved-present frames /
                // >= 80 ms with ZERO `LastMouseUpdateTime != 0` updates), demote to software-cursor
                // mode. Non-present timeout polls and stationary desktop frames NEVER advance this
                // counter, so physical hardware-cursor monitors never falsely hide the cursor.
                if desktop_presented {
                    let moved_since_present = self
                        .last_present_pos
                        .is_some_and(|prev| prev != global_pos);
                    self.last_present_pos = Some(global_pos);
                    if moved_since_present {
                        self.unacked_inside_move_since.get_or_insert(now);
                        self.unacked_present_moves = self.unacked_present_moves.saturating_add(1);
                    } else if self.unacked_present_moves < 5
                        && self.unacked_inside_move_since.is_some_and(|since| {
                            now.saturating_duration_since(since) >= Duration::from_millis(120)
                        })
                    {
                        self.unacked_inside_move_since = None;
                        self.unacked_present_moves = 0;
                    }
                    if self.unacked_present_moves >= 5
                        && self.unacked_inside_move_since.is_some_and(|since| {
                            now.saturating_duration_since(since) >= Duration::from_millis(80)
                        })
                    {
                        self.dxgi_hw_visible = false;
                        self.software_cursor_baked = true;
                        self.unacked_inside_move_since = None;
                        self.unacked_present_moves = 0;
                    }
                }
            } else if !inside {
                if desktop_presented {
                    self.last_present_pos = Some(global_pos);
                }
                self.unacked_inside_move_since = None;
                self.unacked_present_moves = 0;
                self.hw_hide_inside_since = None;
            }
        }

        let (vis, reason) = if self.dxgi_hw_visible {
            (true, CursorVisReason::HardwareCursorPlane)
        } else if inside && self.software_cursor_baked {
            (false, CursorVisReason::DwmSoftwareBaked)
        } else if !inside {
            (true, CursorVisReason::OutsideCapturedOutput)
        } else {
            (true, CursorVisReason::PhysicalOutputClean)
        };
        self.effective_visible = vis;
        self.last_reason = reason;
        vis
    }

    fn should_emit(&mut self, vis: bool, has_dxgi_event: bool, now: Instant) -> bool {
        let vis_changed = self.last_emitted_visible != Some(vis);
        let hidden_keepalive = !vis
            && self
                .last_emit_at
                .is_none_or(|t| now.saturating_duration_since(t) >= HIDDEN_CURSOR_KEEPALIVE);
        if has_dxgi_event || vis_changed || hidden_keepalive {
            self.last_emitted_visible = Some(vis);
            self.last_emit_at = Some(now);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY_1080P: (i32, i32, i32, i32) = (0, 0, 1920, 1080);
    const SECOND_VDD_4K: (i32, i32, i32, i32) = (1920, 0, 5760, 2160);

    #[test]
    fn hardware_cursor_primary_monitor_stays_visible_across_desktop_only_frames() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::new((960, 540), t0);

        // Initial DXGI hardware cursor snapshot (`LastMouseUpdateTime != 0, Visible = TRUE`).
        let (vis, emit) =
            tr.on_acquired_frame(t0, PRIMARY_1080P, true, true, true, true, true, (960, 540));
        assert!(vis);
        assert!(emit);

        // 60 fps video playback frames (`LastMouseUpdateTime == 0`, DXGI leaves `Visible = false`
        // in zeroed struct): local hardware cursor MUST remain visible with zero spurious packets!
        for step in 1..=30 {
            let t = t0 + Duration::from_millis(step * 16);
            let (vis, emit) = tr.on_acquired_frame(
                t,
                PRIMARY_1080P,
                true,
                false,
                false,
                false,
                true,
                (960, 540),
            );
            assert!(vis, "hardware cursor flickered off at frame {step}");
            assert!(!emit, "spurious cursor packet on desktop-only frame {step}");
        }
    }

    #[test]
    fn switching_to_4k_software_cursor_vdd_hides_duplicate_viewer_cursor() {
        let t0 = Instant::now();
        // Before switching, cursor sat on 1080P primary monitor at (960, 540).
        let mut tr = CursorVisibilityTracker::new((960, 540), t0);

        // `warp_cursor_to_rect_center` moved Win32 cursor to center of 4K virtual display
        // `(3840, 1080)`, while DWM bakes cursor into 4K texture (`LastMouseUpdateTime == 0`).
        let (vis1, _emit1) = tr.on_acquired_frame(
            t0 + Duration::from_millis(2),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3840, 1080),
        );
        assert!(vis1);

        // Even if desktop becomes stationary (`WAIT_TIMEOUT`) after initial frame, within 26 ms
        // the tracker detects DWM software-cursor baking and emits `visible = false`!
        let timeout_res = tr.on_wait_timeout(
            t0 + Duration::from_millis(28),
            SECOND_VDD_4K,
            || (true, (3840, 1080)),
        );
        assert_eq!(timeout_res, Some((false, (3840, 1080))));
        assert!(!tr.effective_visible());

        // Subsequent movements inside the 4K software-cursor screen keep `visible = false` and
        // only re-emit at the 250 ms anti-loss keepalive cadence.
        let (vis2, emit2) = tr.on_acquired_frame(
            t0 + Duration::from_millis(44),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3900, 1120),
        );
        assert!(!vis2);
        assert!(!emit2);

        let (vis3, emit3) = tr.on_acquired_frame(
            t0 + Duration::from_millis(290),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3900, 1120),
        );
        assert!(!vis3);
        assert!(emit3, "expected 250 ms hidden-cursor UDP reliability keepalive");
    }

    #[test]
    fn cursor_parked_on_other_monitor_keeps_viewer_local_cursor_visible() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::new((3840, 1080), t0);

        // Software cursor confirmed on 4K virtual screen 2.
        let _ = tr.on_acquired_frame(
            t0 + Duration::from_millis(2),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3850, 1080),
        );
        let (vis, emit) = tr.on_acquired_frame(
            t0 + Duration::from_millis(30),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3860, 1080),
        );
        assert!(!vis);
        assert!(emit);

        // Physical Host mouse bumped onto 1080P Monitor 1 `(500, 500)`: Monitor 2's 4K video now
        // has NO baked cursor, so Viewer must show its local cursor until next Viewer move!
        let (vis_out, emit_out) = tr.on_acquired_frame(
            t0 + Duration::from_millis(50),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (500, 500),
        );
        assert!(vis_out);
        assert!(emit_out);

        // Viewer moves 1 px -> SendInput brings cursor back onto 4K Monitor 2 -> hides in 0 ms!
        let (vis_back, emit_back) = tr.on_acquired_frame(
            t0 + Duration::from_millis(66),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3200, 900),
        );
        assert!(!vis_back);
        assert!(emit_back);
    }

    #[test]
    fn dynamic_xor_fallback_on_hardware_cursor_vdd_demotes_and_recovers() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::new((3840, 1080), t0);

        // Owned MttVDD running with HardwareCursor=true (`Visible = TRUE`).
        let (vis, _) =
            tr.on_acquired_frame(t0, SECOND_VDD_4K, true, true, true, true, true, (3840, 1080));
        assert!(vis);

        // Hovering Win32 XOR I-beam causes IddCx/DWM to hide hardware plane (`Visible = FALSE`)
        // while Win32 cursor remains visible inside 4K screen.
        let _ = tr.on_acquired_frame(
            t0 + Duration::from_millis(10),
            SECOND_VDD_4K,
            true,
            true,
            false,
            false,
            true,
            (3845, 1080),
        );
        let (vis_sw, emit_sw) = tr.on_acquired_frame(
            t0 + Duration::from_millis(28),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3848, 1080),
        );
        assert!(!vis_sw);
        assert!(emit_sw);

        // Moving back to normal alpha arrow restores HardwareCursor (`Visible = TRUE`) immediately!
        let (vis_hw, emit_hw) = tr.on_acquired_frame(
            t0 + Duration::from_millis(45),
            SECOND_VDD_4K,
            true,
            true,
            true,
            true,
            true,
            (3900, 1100),
        );
        assert!(vis_hw);
        assert!(emit_hw);
    }

    #[test]
    fn win32_fallback_never_poisons_4k_vdd_and_warp_hides_stationary_cursor() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::new((3840, 1080), t0);
        tr.notify_warped_inside((3840, 1080), t0);

        let (vis0, _) = tr.on_acquired_frame(
            t0 + Duration::from_millis(4),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3840, 1080),
        );
        assert!(vis0);
        assert!(!tr.is_software_cursor_baked());

        let (vis1, emit1) = tr.on_acquired_frame(
            t0 + Duration::from_millis(26),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3840, 1080),
        );
        assert!(!vis1);
        assert!(emit1);
        assert!(tr.is_software_cursor_baked());
    }

    #[test]
    fn frame0_cached_pointer_shape_never_latches_hw_cursor_on_4k_vdd() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::new((3840, 1080), t0);
        tr.notify_warped_inside((3840, 1080), t0);

        // Frame 0 on Monitor 2 delivers cached Monitor-1 pointer shape (`PointerShapeBufferSize > 0`
        // => `dxgi_has_hw_shape = true`) while `LastMouseUpdateTime == 0` and `Visible == FALSE`.
        // Must NOT latch `dxgi_hw_visible = true`!
        let (vis0, _) = tr.on_acquired_frame(
            t0 + Duration::from_millis(4),
            SECOND_VDD_4K,
            true,
            false,
            false,
            true,
            true,
            (3840, 1080),
        );
        assert!(vis0);
        assert!(!tr.is_software_cursor_baked());

        // Within 26 ms, tracker confirms DWM software baking and hides the duplicate viewer cursor.
        let (vis1, emit1) = tr.on_acquired_frame(
            t0 + Duration::from_millis(26),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3840, 1080),
        );
        assert!(!vis1);
        assert!(emit1);
        assert!(tr.is_software_cursor_baked());
    }

    #[test]
    fn stale_frame0_hw_visible_self_heals_on_4k_software_cursor_movement() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::new((3840, 1080), t0);

        // Even if a quirky IddCx driver emitted a one-shot stale `Visible = TRUE` on Frame 0,
        let (vis0, _) =
            tr.on_acquired_frame(t0, SECOND_VDD_4K, true, true, true, true, true, (3840, 1080));
        assert!(vis0);

        // subsequent mouse moves that cause DWM desktop presents (`desktop_presented = true`)
        // with ZERO DXGI hardware pointer updates (`mouse_updated = false`) over >= 80 ms self-heal!
        let mut last_vis = true;
        for step in 1..=5u64 {
            let t = t0 + Duration::from_millis(step * 20);
            let (vis, _) = tr.on_acquired_frame(
                t,
                SECOND_VDD_4K,
                true,
                false,
                false,
                false,
                true,
                (3840 + (step as i32) * 12, 1080),
            );
            last_vis = vis;
        }
        assert!(!last_vis, "stale Frame-0 hw cursor failed to self-heal into software-baked mode");
        assert!(tr.is_software_cursor_baked());
    }

    #[test]
    fn hardware_cursor_timeout_nudge_and_stationary_presents_never_hide_cursor() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::new((960, 540), t0);

        let (vis0, _) =
            tr.on_acquired_frame(t0, PRIMARY_1080P, true, true, true, true, true, (960, 540));
        assert!(vis0);

        // Between VBlanks, `on_wait_timeout` observes a 5px SendInput settle move.
        let timeout_res =
            tr.on_wait_timeout(t0 + Duration::from_millis(18), PRIMARY_1080P, || (true, (965, 542)));
        assert_eq!(timeout_res, None);

        // Followed by 30 stationary 60fps video/UI presents (`mouse_updated == false`):
        // hardware cursor MUST stay visible on every single frame!
        for step in 1..=30u64 {
            let t = t0 + Duration::from_millis(18 + step * 16);
            let (vis, _) = tr.on_acquired_frame(
                t,
                PRIMARY_1080P,
                true,
                false,
                false,
                false,
                true,
                (965, 542),
            );
            assert!(vis, "hardware cursor falsely hid after stationary present frame {step}");
            assert!(!tr.is_software_cursor_baked());
        }
    }

    #[test]
    fn physical_nvidia_output_with_sleeping_monitor_never_hides_viewer_cursor() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::with_bake_capability((960, 540), t0, false);
        tr.notify_warped_inside((960, 540), t0);

        // Physical Nvidia GPU with monitor powered off / DPMS standby / 30Hz HDMI dummy plug:
        // `LastMouseUpdateTime == 0` and `PointerPosition.Visible == FALSE` across continuous
        // remote mouse moves, yet DWM does NOT software-bake any cursor into DXGI pixels.
        for step in 1..=20u64 {
            let t = t0 + Duration::from_millis(step * 20);
            let pos = (960 + (step as i32) * 10, 540 + (step as i32) * 5);
            let (vis, _) = tr.on_acquired_frame(
                t,
                PRIMARY_1080P,
                true,
                false,
                false,
                false,
                true,
                pos,
            );
            assert!(vis, "physical GPU output falsely hid cursor at step {step}");
            assert!(!tr.is_software_cursor_baked());
            assert_eq!(tr.reason(), CursorVisReason::PhysicalOutputClean);
        }

        // Even an explicit WDDM hardware plane hide (`mouse_updated=true, Visible=false`) on a
        // physical monitor without pointer trails must not suppress the Viewer's local cursor.
        let (vis_after_hide, _) = tr.on_acquired_frame(
            t0 + Duration::from_millis(500),
            PRIMARY_1080P,
            true,
            true,
            false,
            false,
            true,
            (1200, 650),
        );
        assert!(vis_after_hide);
        assert!(!tr.is_software_cursor_baked());
    }

    #[test]
    fn headless_or_post_rdp_host_with_cursor_not_showing_keeps_viewer_cursor_visible() {
        let t0 = Instant::now();
        // Test BOTH physical output and 4K virtual display when `(ci.flags & CURSOR_SHOWING) == 0`
        // (mouseless Host, HID stub, post-RDP detach, Winlogon Lock Screen, or touch-suppressed).
        for can_bake in [false, true] {
            let mut tr = CursorVisibilityTracker::with_bake_capability((500, 400), t0, can_bake);
            let rect = if can_bake { SECOND_VDD_4K } else { PRIMARY_1080P };
            let pos = if can_bake { (3840, 1080) } else { (960, 540) };
            for step in 1..=10u64 {
                let t = t0 + Duration::from_millis(step * 25);
                let (vis, _) = tr.on_acquired_frame(
                    t,
                    rect,
                    true,
                    false,
                    false,
                    false,
                    false, // global_showing == false -> DWM draws ZERO cursor!
                    (pos.0 + step as i32, pos.1),
                );
                assert!(
                    vis,
                    "headless/not-showing cursor must stay visible on Viewer (can_bake={can_bake})"
                );
                assert!(!tr.is_software_cursor_baked());
                assert_eq!(tr.reason(), CursorVisReason::GlobalCursorNotShowingClean);
            }
        }
    }

    #[test]
    fn switching_between_physical_screen1_and_4k_vdd_screen2_updates_bake_capability() {
        let t0 = Instant::now();
        let mut tr = CursorVisibilityTracker::with_bake_capability((960, 540), t0, false);

        // Screen 1 (Physical Nvidia 1080P): stays visible even with `LastMouseUpdateTime == 0`.
        let (vis1, _) = tr.on_acquired_frame(
            t0 + Duration::from_millis(40),
            PRIMARY_1080P,
            true,
            false,
            false,
            false,
            true,
            (980, 540),
        );
        assert!(vis1);

        // Switch to Screen 2 (4K MttVDD virtual display, `can_bake = true`):
        let t1 = t0 + Duration::from_millis(100);
        tr.reset_for_output_change_with_capability((3840, 1080), t1, true);
        tr.notify_warped_inside((3840, 1080), t1);
        let _ = tr.on_acquired_frame(
            t1 + Duration::from_millis(4),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3840, 1080),
        );
        let (vis2, emit2) = tr.on_acquired_frame(
            t1 + Duration::from_millis(28),
            SECOND_VDD_4K,
            true,
            false,
            false,
            false,
            true,
            (3840, 1080),
        );
        assert!(!vis2, "4K virtual display must still suppress duplicate local cursor");
        assert!(emit2);
        assert!(tr.is_software_cursor_baked());
        assert_eq!(tr.reason(), CursorVisReason::DwmSoftwareBaked);
    }
}
