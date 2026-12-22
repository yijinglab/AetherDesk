//! Pure overlay UI state, hit-testing, and layout constants extracted from `overlay.rs`.
//!
//! Keeping these data types independent from wgpu / platform font rasterizers lets callers and
//! headless regression tests inspect hit-testing, viewport clamping, and UI metrics cleanly.

use crate::DisplayScaleMode;
use aether_codec::StreamResolution;
use aether_proto::RemoteDirEntry;

/// Logical pixel height of the docked top header bar in windowed/maximized mode (`40 px`).
/// In fullscreen mode the top bar is hidden completely (`effective_top_bar_height_px == 0`) and
/// replaced by a compact floating control capsule in the top-right corner.
pub const TOP_BAR_LOGICAL_H: u32 = 40;

#[inline]
pub(crate) fn sc(px: u32, s: f32) -> u32 {
    ((px as f32) * s).round().max(1.0) as u32
}

/// Physical pixel height of the docked top header bar at the given window DPI scale factor.
#[inline]
pub fn top_bar_height_px(ui_scale: f32) -> u32 {
    sc(TOP_BAR_LOGICAL_H, ui_scale.clamp(1.0, 2.25))
}

/// Active physical pixel inset reserved for the top header bar (`0` in fullscreen mode).
#[inline]
pub fn effective_top_bar_height_px(ui_scale: f32, is_fullscreen: bool) -> u32 {
    if is_fullscreen {
        0
    } else {
        top_bar_height_px(ui_scale)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusDetailsSnapshot {
    /// Signal quality level `1..=4` rendered as a 4-bar vector signal meter.
    pub signal_level: u8,
    pub session_timer_text: String,
    pub rtt_text: String,
    pub frame_latency_text: String,
    pub fps_text: String,
    pub bitrate_text: String,
    pub loss_text: String,
    pub channel_text: String,
    pub remote_addr_text: String,
    pub app_version_text: String,
    pub resolution_text: String,
    pub codec_text: String,
    pub capture_text: String,
    /// Optional short-lived action/status toast (e.g. P2P upgrade, clipboard sync, virtual display).
    pub active_note: Option<String>,
}

impl Default for StatusDetailsSnapshot {
    fn default() -> Self {
        Self {
            signal_level: 4,
            session_timer_text: "00:00".into(),
            rtt_text: "测量中...".into(),
            frame_latency_text: "-- ms".into(),
            fps_text: "-- FPS".into(),
            bitrate_text: "--".into(),
            loss_text: "0.0%".into(),
            channel_text: "正在协商加密通道...".into(),
            remote_addr_text: "--".into(),
            app_version_text: concat!("v", env!("CARGO_PKG_VERSION")).into(),
            resolution_text: "--".into(),
            codec_text: "--".into(),
            capture_text: "DXGI 桌面复制 + 硬件光标".into(),
            active_note: None,
        }
    }
}

/// Summary of one live remote session hosted inside the shared single-window viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTabInfo {
    pub session_id: u64,
    /// Formatted peer label shown in the top-left switcher, e.g. `HOME(000-111-111)` or `000-111-111`.
    pub display_label: String,
    /// Normalized pretty short code or address summary, e.g. `000-111-111`.
    pub short_code: String,
    /// Optional user-configured device remark/alias, e.g. `HOME`.
    pub alias: String,
    /// Compact secondary status line (e.g. `19 ms · 60 FPS` or `重连中...`).
    pub status_text: String,
    /// Signal quality `1..=4` (or `0` while connecting/reconnecting).
    pub signal_level: u8,
    pub warn: bool,
    pub is_active: bool,
}

/// Summary of one embedded remote terminal tab belonging strictly to the currently active Host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalTabInfo {
    pub terminal_id: u64,
    /// Display title for this Host's tab (e.g. `"终端 1"`, `"终端 2"`).
    pub title: String,
    /// Active shell display label (e.g. `"PowerShell 7"`, `"zsh"`).
    pub active_shell: String,
    /// Secondary line showing shell + OSC title/cwd or exit status.
    pub subtitle: String,
    pub exited: bool,
    pub is_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayPopover {
    SessionSwitcher,
    TerminalSwitcher,
    TerminalFont,
    StatusDetails,
    Control,
}

#[derive(Debug, Clone, Copy)]
pub struct GlassRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub radius: u32,
}

#[derive(Debug, Clone)]
pub struct HitTarget {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub action: OverlayClick,
}

#[derive(Debug, Clone)]
pub enum OverlayClick {
    Swallow,
    DragTitleBar,
    FullscreenFab,
    MinimizeWindow,
    ToggleMaximizeWindow,
    TogglePopover(OverlayPopover),
    SwitchSession(u64),
    CloseSessionTab(u64),
    SelectMonitor(u8),
    ToggleVdd,
    RemoveVdd,
    /// Opens a new remote terminal on the active Host using an explicit `shell_id` (or `None` for
    /// default auto-detected shell fallback).
    OpenRemoteTerminal(Option<String>),
    SwitchTerminal(u64),
    CloseTerminal(u64),
    ReturnToDesktop,
    SetTerminalFontFamily(String),
    SetTerminalCjkFont(String),
    TerminalFontSizeDelta(i8),
    SetTerminalLineHeight(u16),
    ImportTerminalFontFile,
    TerminalFontScrollPage(i32),
    ResetTerminalFont,
    SetVddRes(u32, u32),
    MatchViewerScreen,
    SetVddDpi(u16),
    /// `0` = OfficeSharp, `1` = FluidMotion (weak-net bitrate-only), `2` = YUV 4:4:4 lossless chroma
    SetDegradeMode(u8),
    SetResolution(StreamResolution),
    SetScale(DisplayScaleMode),
    ToggleFullscreen,
    SetFpsCap(u8),
    ToggleAudio,
    SendCtrlAltDel,
    SendCombo(&'static str),
    ToggleRelativeMouse,
    ToggleSysKeyGrab,
    ToggleSwapCtrlCmd,
    ToggleClipboardSync,
    PullRemoteClipboardFiles,
    ToggleViewOnly,
    TogglePrivacyScreen,
    ToggleBlockLocalInput,
    ExportDiagnostics,
    ToggleFiles,
    RequestDisconnect,
    RequestDisconnectCurrent,
    ConfirmDisconnect,
    CancelDisconnect,
    FileUp,
    FileRoots,
    FileRefresh,
    FileClose,
    FileScrollPage(i32),
    FileOpenDir(String),
    FilePull(String),
    FilePullDir(String),
}

pub struct OverlayState {
    pub peer_label: String,
    pub sessions: Vec<SessionTabInfo>,
    pub peer_pill_x: u32,
    /// Embedded remote terminal tabs scoped strictly to the currently active Host session.
    pub terminals: Vec<TerminalTabInfo>,
    /// `Some(tid)` while the viewport canvas is showing embedded terminal `tid`; `None` on desktop.
    pub active_terminal_id: Option<u64>,
    pub terminal_btn_x: u32,
    /// Detected native shells `(shell_id, display_label)` supported by the currently active Host.
    pub terminal_available_shells: Vec<(String, String)>,
    /// Target OS label reported by the currently active Host (`"Windows"`, `"macOS"`, `"Linux"`).
    pub terminal_host_os: String,
    /// True while querying the active Host's supported shells for the first time.
    pub terminal_shells_loading: bool,
    /// Optional authorization / query error displayed inside the remote terminal picker.
    pub terminal_shells_error: Option<String>,
    pub terminal_font_family: String,
    pub terminal_custom_font_label: Option<String>,
    pub terminal_cjk_fallback: String,
    pub terminal_font_size: u16,
    pub terminal_line_height_pct: u16,
    pub terminal_mono_fonts: Vec<String>,
    pub terminal_cjk_fonts: Vec<String>,
    pub terminal_font_scroll: usize,
    pub terminal_font_visible_rows: usize,
    pub terminal_font_popover_rect: (u32, u32, u32, u32),
    pub open_popover: Option<OverlayPopover>,
    pub show_files: bool,
    pub hud_pill_text: String,
    pub hud_warn: bool,
    pub status_details: StatusDetailsSnapshot,
    pub status_pill_x: u32,
    pub control_btn_right_x: u32,
    /// Optional user-dragged top-left `(x, y)` physical pixel position of the fullscreen control pill.
    pub fullscreen_fab_pos: Option<(u32, u32)>,
    /// Last rendered `(x, y, w, h)` physical pixel rect of the fullscreen floating control pill.
    pub fullscreen_fab_rect: (u32, u32, u32, u32),
    pub fullscreen_fab_dragging: bool,
    pub hover_pos: Option<(u32, u32)>,
    pub resolution: StreamResolution,
    pub resolution_label: String,
    pub scale_mode: DisplayScaleMode,
    pub scale_label: String,
    pub is_fullscreen: bool,
    pub is_maximized: bool,
    pub monitor_count: u8,
    pub active_monitor: u8,
    pub monitor_label: String,
    pub vdd_enabled: bool,
    pub active_is_vdd: bool,
    pub known_vdd_monitor: Option<u8>,
    pub vdd_dims: (u32, u32),
    pub vdd_dpi: u16,
    /// `0` = OfficeSharp, `1` = FluidMotion, `2` = YUV 4:4:4
    pub degrade_mode: u8,
    /// True only when both Host and Viewer support native hardware HEVC 4:4:4.
    pub yuv444_supported: bool,
    /// `0` = Auto, `30`, `60`, `120`
    pub fps_cap: u8,
    pub audio_muted: bool,
    pub relative_mouse: bool,
    pub sys_key_grab: bool,
    pub swap_ctrl_cmd: bool,
    pub clipboard_sync_enabled: bool,
    /// Optional non-intrusive hint chip for pulling lazily-announced remote clipboard files into
    /// local `CF_HDROP` / `file-url` (for WeChat/QQ/browser or unprivileged macOS/X11 fallback).
    pub remote_clipboard_hint: Option<String>,
    pub view_only: bool,
    pub privacy_screen: bool,
    pub block_local_input: bool,
    pub confirm_disconnect_open: bool,
    /// When `true` (window `×` or last device), confirming closes the whole window and disconnects
    /// every hosted device; when `false` (multi-device toolbar `[→`), disconnects only the active device.
    pub confirm_disconnect_all: bool,
    pub reconnect_banner: Option<String>,
    pub file_status: Option<String>,
    pub file_cwd: String,
    pub file_parent: Option<String>,
    pub file_entries: Vec<RemoteDirEntry>,
    pub file_error: Option<String>,
    pub file_scroll_offset: usize,
    pub file_drawer_rect: (u32, u32, u32, u32),
    pub file_visible_rows: usize,
    pub hits: Vec<HitTarget>,
    pub glass_rects: Vec<GlassRect>,
    pub dirty: bool,
    pub tex_w: u32,
    pub tex_h: u32,
    pub ui_scale_q: u32,
}

impl Default for OverlayState {
    fn default() -> Self {
        Self {
            peer_label: "远程桌面".into(),
            sessions: Vec::new(),
            peer_pill_x: 0,
            terminals: Vec::new(),
            active_terminal_id: None,
            terminal_btn_x: 0,
            terminal_available_shells: Vec::new(),
            terminal_host_os: String::new(),
            terminal_shells_loading: false,
            terminal_shells_error: None,
            terminal_font_family: "Auto".into(),
            terminal_custom_font_label: None,
            terminal_cjk_fallback: "Auto".into(),
            terminal_font_size: 15,
            terminal_line_height_pct: 115,
            terminal_mono_fonts: Vec::new(),
            terminal_cjk_fonts: Vec::new(),
            terminal_font_scroll: 0,
            terminal_font_visible_rows: 7,
            terminal_font_popover_rect: (0, 0, 0, 0),
            open_popover: None,
            show_files: false,
            hud_pill_text: "连接中".into(),
            hud_warn: false,
            status_details: StatusDetailsSnapshot::default(),
            status_pill_x: 0,
            control_btn_right_x: 0,
            fullscreen_fab_pos: None,
            fullscreen_fab_rect: (0, 0, 0, 0),
            fullscreen_fab_dragging: false,
            hover_pos: None,
            resolution: StreamResolution::Native,
            resolution_label: "Native".into(),
            scale_mode: DisplayScaleMode::Fit,
            scale_label: "适应".into(),
            is_fullscreen: false,
            is_maximized: false,
            monitor_count: 1,
            active_monitor: 0,
            monitor_label: "屏幕 1".into(),
            vdd_enabled: false,
            active_is_vdd: false,
            known_vdd_monitor: None,
            vdd_dims: (3840, 2160),
            vdd_dpi: 200,
            degrade_mode: 0,
            yuv444_supported: false,
            fps_cap: 0,
            audio_muted: false,
            relative_mouse: false,
            sys_key_grab: true,
            swap_ctrl_cmd: false,
            clipboard_sync_enabled: true,
            remote_clipboard_hint: None,
            view_only: false,
            privacy_screen: false,
            block_local_input: false,
            confirm_disconnect_open: false,
            confirm_disconnect_all: true,
            reconnect_banner: None,
            file_status: None,
            file_cwd: String::new(),
            file_parent: None,
            file_entries: Vec::new(),
            file_error: None,
            file_scroll_offset: 0,
            file_drawer_rect: (0, 0, 0, 0),
            file_visible_rows: 12,
            hits: Vec::new(),
            glass_rects: Vec::new(),
            dirty: true,
            tex_w: 0,
            tex_h: 0,
            ui_scale_q: 100,
        }
    }
}

impl OverlayState {
    pub fn hovered_hit_index(&self, px: f64, py: f64) -> Option<usize> {
        let x = px.max(0.0).round() as u32;
        let y = py.max(0.0).round() as u32;
        for (idx, h) in self.hits.iter().enumerate().rev() {
            if x >= h.x && x < h.x + h.w && y >= h.y && y < h.y + h.h {
                return Some(idx);
            }
        }
        None
    }

    pub fn hit_test(&self, px: f64, py: f64) -> Option<OverlayClick> {
        let idx = self.hovered_hit_index(px, py)?;
        Some(self.hits[idx].action.clone())
    }

    pub fn point_over_ui(&self, px: f64, py: f64) -> bool {
        self.hit_test(px, py).is_some()
    }

    /// Moves the fullscreen floating control capsule to `(x, y)` clamped cleanly inside the viewport.
    pub fn set_fullscreen_fab_pos(&mut self, x: u32, y: u32) {
        let (_, _, fw, fh) = self.fullscreen_fab_rect;
        let s = (self.ui_scale_q as f32 / 100.0).clamp(1.0, 2.25);
        let margin = sc(8, s);
        let max_x = self.tex_w.saturating_sub(fw + margin).max(margin);
        let max_y = self.tex_h.saturating_sub(fh + margin).max(margin);
        let cx = x.clamp(margin, max_x);
        let cy = y.clamp(margin, max_y);
        if self.fullscreen_fab_pos != Some((cx, cy)) {
            self.fullscreen_fab_pos = Some((cx, cy));
            self.dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_bar_metrics_and_fullscreen_fab_clamping() {
        assert_eq!(top_bar_height_px(1.0), 40);
        assert_eq!(top_bar_height_px(1.5), 60);
        assert_eq!(effective_top_bar_height_px(1.5, false), 60);
        assert_eq!(effective_top_bar_height_px(1.5, true), 0);

        let mut st = OverlayState {
            tex_w: 1920,
            tex_h: 1080,
            ui_scale_q: 100,
            fullscreen_fab_rect: (0, 0, 120, 36),
            dirty: false,
            ..Default::default()
        };
        st.set_fullscreen_fab_pos(0, 0);
        assert_eq!(st.fullscreen_fab_pos, Some((8, 8)));
        assert!(st.dirty);

        st.set_fullscreen_fab_pos(5000, 5000);
        assert_eq!(st.fullscreen_fab_pos, Some((1920 - 120 - 8, 1080 - 36 - 8)));
    }

    #[test]
    fn hit_test_prefers_topmost_overlapping_target() {
        let mut st = OverlayState::default();
        st.hits.push(HitTarget {
            x: 0,
            y: 0,
            w: 200,
            h: 40,
            action: OverlayClick::DragTitleBar,
        });
        st.hits.push(HitTarget {
            x: 20,
            y: 5,
            w: 60,
            h: 30,
            action: OverlayClick::ToggleViewOnly,
        });
        assert!(matches!(st.hit_test(30.0, 15.0), Some(OverlayClick::ToggleViewOnly)));
        assert!(matches!(st.hit_test(150.0, 15.0), Some(OverlayClick::DragTitleBar)));
        assert!(st.hit_test(300.0, 15.0).is_none());
    }
}
