//! In-viewport GPU-accelerated remote terminal renderer (`wgpu 24.0` + `vt100`) embedded directly
//! inside the remote-desktop viewport canvas (like switching to a second screen), featuring full
//! VT100/xterm-256color/TrueColor emulation, alternate screen (`vim`/`htop`/`tmux`), native CJK
//! double-width glyphs, OS IME composition, mouse selection & SGR mouse reporting, 5,000-line
//! scrollback, per-host shell switcher sub-bar, and complete terminal keyboard shortcuts.

use std::{borrow::Cow, time::Instant};
use tokio::sync::mpsc::UnboundedSender;
use unicode_width::UnicodeWidthStr;
use vt100::{Color as VtColor, MouseProtocolMode, Parser as VtParser};
use winit::{
    dpi::{PhysicalPosition, PhysicalSize},
    event::{ElementState, Ime, KeyEvent, MouseButton, MouseScrollDelta},
    keyboard::{Key, KeyCode, ModifiersState, NamedKey, PhysicalKey},
    window::{CursorIcon, Window},
};

use crate::{
    overlay::TerminalTabInfo,
    terminal_extras::{
        find_matches_in_row, Osc52Scanner, SearchMatch, TerminalSnippet, TerminalSnippetStore,
    },
    terminal_fonts::{
        discover_system_fonts, DiscoveredFont, TerminalFontPrefs, DEFAULT_FONT_PX, MAX_FONT_PX,
        MIN_FONT_PX,
    },
};

/// Outbound commands emitted by an embedded terminal back to its dedicated QUIC BiStream task.
#[derive(Debug, Clone)]
pub enum TerminalOutbound {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    OpenNewWindow {
        shell: Option<String>,
        cols: u16,
        rows: u16,
    },
    Close,
}

/// Specification passed when attaching a new remote terminal tab to the active Host session.
#[derive(Debug, Clone)]
pub struct TerminalLaunchSpec {
    pub terminal_id: u64,
    /// Host session identifier (`0` in standalone single-session mode; real `session_id` in
    /// `MultiSessionHub`) so each connected Host keeps its own strictly isolated terminal tabs.
    pub session_id: u64,
    pub peer_label: String,
    pub active_shell: String,
    pub available_shells: Vec<(String, String)>,
    pub os_name: String,
    pub elevated_tag: Option<String>,
    pub initial_cols: u16,
    pub initial_rows: u16,
    pub tx_to_net: UnboundedSender<TerminalOutbound>,
}

/// Action returned by [`EmbeddedTerminal`] input handlers back to `ViewportApp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalUiOutcome {
    None,
    Redraw,
    CloseThis,
    BackToDesktop,
    ToggleFontPopover,
    ToggleRestyleMode,
    ZoomDelta(i8),
}

const TERM_BG: [u8; 4] = [15, 17, 26, 255]; // #0F111A Tokyo Night canvas
const TERM_FG: [u8; 4] = [220, 228, 245, 255]; // #DCE4F5 crisp off-white
const HEADER_BG: [u8; 4] = [22, 25, 37, 255]; // #161925 dark sub-header bar
const HEADER_DIVIDER: [u8; 4] = [38, 43, 61, 255];
const PILL_BG: [u8; 4] = [32, 37, 54, 255];
const PILL_HOV: [u8; 4] = [44, 51, 74, 255];
const PILL_ACTIVE_BG: [u8; 4] = [79, 70, 229, 255]; // Indigo-600
const PILL_DANGER_HOV: [u8; 4] = [185, 28, 28, 235];
const PILL_TEXT: [u8; 4] = [203, 213, 225, 255];
const PILL_MUTED: [u8; 4] = [148, 163, 184, 255];
const SEL_BG: [u8; 4] = [99, 102, 241, 118];
const CURSOR_BG: [u8; 4] = [129, 140, 248, 235];
const CURSOR_FG: [u8; 4] = [15, 17, 26, 255];
const SCROLLBACK_LIMIT: usize = 5000;

/// Modern Tokyo-Night-inspired ANSI 16-color palette.
const ANSI_16: [[u8; 3]; 16] = [
    [21, 22, 30],    // 0 Black
    [247, 118, 142], // 1 Red
    [158, 206, 106], // 2 Green
    [224, 175, 104], // 3 Yellow
    [122, 162, 247], // 4 Blue
    [187, 154, 247], // 5 Magenta
    [125, 207, 255], // 6 Cyan
    [192, 202, 245], // 7 White
    [86, 95, 137],   // 8 Bright Black
    [255, 137, 157], // 9 Bright Red
    [175, 224, 128], // 10 Bright Green
    [242, 198, 122], // 11 Bright Yellow
    [143, 182, 255], // 12 Bright Blue
    [206, 176, 255], // 13 Bright Magenta
    [152, 223, 255], // 14 Bright Cyan
    [248, 250, 252], // 15 Bright White
];

const TERM_SHADER_WGSL: &str = r#"
struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut {
    var pts = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -3.0),
        vec2<f32>(-1.0,  1.0),
        vec2<f32>( 3.0,  1.0),
    );
    let p = pts[idx];
    var out: VsOut;
    out.pos = vec4<f32>(p, 0.0, 1.0);
    out.uv = vec2<f32>((p.x + 1.0) * 0.5, (1.0 - p.y) * 0.5);
    return out;
}

@group(0) @binding(0) var term_tex: texture_2d<f32>;
@group(0) @binding(1) var term_smp: sampler;

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    return textureSample(term_tex, term_smp, in.uv);
}
"#;

fn resolve_vt_color(color: VtColor, default_rgba: [u8; 4], bold_bright: bool) -> [u8; 4] {
    match color {
        VtColor::Default => default_rgba,
        VtColor::Idx(idx) => {
            let eff = if bold_bright && idx < 8 { idx + 8 } else { idx };
            if eff < 16 {
                let c = ANSI_16[eff as usize];
                [c[0], c[1], c[2], 255]
            } else if eff < 232 {
                let n = eff - 16;
                let r = n / 36;
                let g = (n % 36) / 6;
                let b = n % 6;
                let lvl = |v: u8| if v == 0 { 0u8 } else { 55u8.saturating_add(v * 40) };
                [lvl(r), lvl(g), lvl(b), 255]
            } else {
                let v = 8u8.saturating_add((eff - 232) * 10);
                [v, v, v, 255]
            }
        }
        VtColor::Rgb(r, g, b) => [r, g, b, 255],
    }
}

/// Harmonizes arbitrary remote 256-color / TrueColor foregrounds into AetherDesk's cohesive
/// high-contrast Tokyo Night palette so heavy remote themes (`oh-my-posh`, `p10k`, `starship`)
/// look clean, crisp, and uniformly readable on `#0F111A`.
fn harmonize_rgb_to_tokyo_night(r: u8, g: u8, b: u8) -> [u8; 4] {
    let max_c = r.max(g).max(b);
    let min_c = r.min(g).min(b);
    let delta = max_c - min_c;
    // Neutral / grayscale tones: lift very dark text so it never vanishes on TERM_BG.
    if delta < 28 {
        return if max_c < 90 {
            [130, 144, 180, 255]
        } else if max_c < 170 {
            [184, 196, 224, 255]
        } else {
            TERM_FG
        };
    }
    let idx = if r >= g && r >= b {
        if g as u16 * 10 >= r as u16 * 7 && b < g {
            3usize // Yellow / Amber
        } else if b as u16 * 10 >= r as u16 * 6 {
            5usize // Magenta / Purple
        } else {
            1usize // Coral Red
        }
    } else if g >= r && g >= b {
        if b as u16 * 10 >= g as u16 * 7 {
            6usize // Cyan
        } else {
            2usize // Emerald Green
        }
    } else if r as u16 * 10 >= b as u16 * 6 {
        5usize // Purple
    } else if g as u16 * 10 >= b as u16 * 7 {
        6usize // Sky Cyan
    } else {
        4usize // Indigo Blue
    };
    let c = ANSI_16[idx];
    [c[0], c[1], c[2], 255]
}

fn resolve_restyled_fg(color: VtColor, bold: bool) -> [u8; 4] {
    match color {
        VtColor::Default => TERM_FG,
        VtColor::Idx(0) => [124, 138, 174, 255],
        VtColor::Idx(idx) if idx < 16 => resolve_vt_color(VtColor::Idx(idx), TERM_FG, bold),
        VtColor::Idx(idx) => {
            let [r, g, b, _] = resolve_vt_color(VtColor::Idx(idx), TERM_FG, false);
            harmonize_rgb_to_tokyo_night(r, g, b)
        }
        VtColor::Rgb(r, g, b) => harmonize_rgb_to_tokyo_night(r, g, b),
    }
}

/// Replaces Powerline/Nerd-Font Private Use Area glyphs in Viewer restyle mode so standard fonts
/// render clean separators without garbled boxes or slow Windows GDI disk font-linking stalls.
fn sanitize_restyled_cell_text(raw: &str) -> Cow<'_, str> {
    if raw.is_ascii() {
        return Cow::Borrowed(raw);
    }
    let has_pua = raw.chars().any(|ch| {
        let u = ch as u32;
        (0xE000..=0xF8FF).contains(&u) || (0xF0000..=0x10FFFF).contains(&u)
    });
    if !has_pua {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let u = ch as u32;
        match ch {
            '\u{E0B0}' | '\u{E0B1}' | '\u{E0B4}' | '\u{E0B5}' => out.push('›'),
            '\u{E0B2}' | '\u{E0B3}' | '\u{E0B6}' | '\u{E0B7}' => out.push('‹'),
            _ if (0xE000..=0xF8FF).contains(&u) || (0xF0000..=0x10FFFF).contains(&u) => {}
            other => out.push(other),
        }
    }
    Cow::Owned(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowSemanticStyle {
    Normal,
    Prompt {
        host_end_col: u16,
        path_end_col: u16,
        marker_col: u16,
    },
    Error,
    Warning,
    Success,
}

fn classify_restyled_row(cells: &[(u16, char)]) -> RowSemanticStyle {
    let mut start = 0usize;
    while start < cells.len() && cells[start].1.is_whitespace() {
        start += 1;
    }
    let mut end = cells.len();
    while end > start && cells[end - 1].1.is_whitespace() {
        end -= 1;
    }
    let slice = &cells[start..end];
    if slice.is_empty() {
        return RowSemanticStyle::Normal;
    }

    // 1. Windows PowerShell prompt: `PS C:\path> ...`
    if slice.len() >= 4
        && slice[0].1 == 'P'
        && slice[1].1 == 'S'
        && slice[2].1 == ' '
    {
        if let Some(gt_idx) = slice.iter().take(120).position(|(_, ch)| *ch == '>') {
            return RowSemanticStyle::Prompt {
                host_end_col: slice[2].0,
                path_end_col: slice[gt_idx].0,
                marker_col: slice[gt_idx].0,
            };
        }
    }

    // 2. Windows CMD prompt: `C:\path> ...`
    if slice.len() >= 4
        && slice[0].1.is_ascii_alphabetic()
        && slice[1].1 == ':'
        && slice[2].1 == '\\'
    {
        if let Some(gt_idx) = slice.iter().take(120).position(|(_, ch)| *ch == '>') {
            return RowSemanticStyle::Prompt {
                host_end_col: slice[0].0,
                path_end_col: slice[gt_idx].0,
                marker_col: slice[gt_idx].0,
            };
        }
    }

    // 3. Clean Unix prompt: `user@host path $ ...` / `user@host path % ...` / `user@host path # ...`
    if let Some(at_idx) = slice.iter().take(36).position(|(_, ch)| *ch == '@') {
        if at_idx > 0
            && slice[..at_idx]
                .iter()
                .all(|(_, ch)| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
        {
            if let Some(sp_rel) = slice[at_idx + 1..]
                .iter()
                .take(40)
                .position(|(_, ch)| *ch == ' ' || *ch == ':')
            {
                let host_end_idx = at_idx + 1 + sp_rel;
                if let Some(m_rel) = slice[host_end_idx..]
                    .iter()
                    .take(100)
                    .position(|(_, ch)| matches!(ch, '$' | '#' | '%' | '>' | '❯'))
                {
                    let m_idx = host_end_idx + m_rel;
                    let after_ok = m_idx + 1 == slice.len() || slice[m_idx + 1].1 == ' ';
                    if after_ok {
                        return RowSemanticStyle::Prompt {
                            host_end_col: slice[host_end_idx].0,
                            path_end_col: slice[m_idx].0,
                            marker_col: slice[m_idx].0,
                        };
                    }
                }
            }
        }
    }

    // 4. Semantic diagnostic lines (applied only to default-colored cells so explicit colors stay intact)
    let mut lower = String::with_capacity(slice.len().min(96));
    for (_, ch) in slice.iter().take(96) {
        for lc in ch.to_lowercase() {
            lower.push(lc);
        }
    }
    if lower.starts_with("error")
        || lower.starts_with("err:")
        || lower.starts_with("fatal:")
        || lower.contains(" error:")
        || lower.contains("error[")
        || lower.contains("panicked at")
        || lower.contains("failed:")
        || lower.starts_with("错误")
        || lower.starts_with("失败")
    {
        return RowSemanticStyle::Error;
    }
    if lower.starts_with("warn")
        || lower.contains(" warning:")
        || lower.starts_with("警告")
        || lower.starts_with("告警")
    {
        return RowSemanticStyle::Warning;
    }
    if lower.starts_with("test result: ok")
        || lower.starts_with("[ok]")
        || lower.starts_with("finished ")
        || lower.starts_with("success")
    {
        return RowSemanticStyle::Success;
    }
    RowSemanticStyle::Normal
}

fn fill_bg_fast(pixels: &mut [u8], w: u32, h: u32, color: [u8; 4]) {
    let row_bytes = (w as usize) * 4;
    if row_bytes == 0 || pixels.len() < row_bytes {
        return;
    }
    for px in pixels[..row_bytes].chunks_exact_mut(4) {
        px.copy_from_slice(&color);
    }
    let rows = (h as usize).min(pixels.len() / row_bytes);
    for r in 1..rows {
        let dst_off = r * row_bytes;
        pixels.copy_within(0..row_bytes, dst_off);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TerminalKeyAction {
    Bytes(Vec<u8>),
    CopySelection,
    PasteClipboard,
    SelectAll,
    ZoomDelta(i8),
    ScrollPage(i32),
    ScrollTop,
    ScrollBottom,
    ClearScreen,
    OpenSearch,
    OpenNewTerminal,
    CloseWindow,
    None,
}

fn xterm_mod_param(shift: bool, alt: bool, ctrl: bool) -> u8 {
    let mut bits = 0u8;
    if shift {
        bits |= 1;
    }
    if alt {
        bits |= 2;
    }
    if ctrl {
        bits |= 4;
    }
    if bits == 0 {
        0
    } else {
        bits + 1
    }
}

/// Translates a `winit` keyboard event into either a local terminal shortcut action (copy/paste,
/// font zoom, scrollback, clear, new/close tab) or exact VT100/xterm control bytes for the remote
/// shell/TUI application.
pub(crate) fn encode_terminal_key_event(
    event: &KeyEvent,
    mods: ModifiersState,
    app_cursor: bool,
    alt_screen: bool,
    has_selection: bool,
) -> TerminalKeyAction {
    if event.state != ElementState::Pressed {
        return TerminalKeyAction::None;
    }
    let ctrl = mods.control_key();
    let alt = mods.alt_key();
    let shift = mods.shift_key();
    let super_k = mods.super_key();

    #[cfg(target_os = "macos")]
    let is_macos = true;
    #[cfg(not(target_os = "macos"))]
    let is_macos = false;

    // 1. Local terminal shortcuts (copy/paste/zoom/scroll/clear/new/close)
    if let PhysicalKey::Code(code) = event.physical_key {
        // macOS `Cmd+*` native shortcuts
        if is_macos && super_k && !ctrl && !alt {
            match code {
                KeyCode::KeyC => return TerminalKeyAction::CopySelection,
                KeyCode::KeyV => return TerminalKeyAction::PasteClipboard,
                KeyCode::KeyA => return TerminalKeyAction::SelectAll,
                KeyCode::KeyF => return TerminalKeyAction::OpenSearch,
                KeyCode::KeyK => return TerminalKeyAction::ClearScreen,
                KeyCode::KeyT => return TerminalKeyAction::OpenNewTerminal,
                KeyCode::KeyW => return TerminalKeyAction::CloseWindow,
                KeyCode::Equal | KeyCode::NumpadAdd => return TerminalKeyAction::ZoomDelta(1),
                KeyCode::Minus | KeyCode::NumpadSubtract => return TerminalKeyAction::ZoomDelta(-1),
                KeyCode::Digit0 | KeyCode::Numpad0 => return TerminalKeyAction::ZoomDelta(0),
                _ => {}
            }
        }

        // Cross-platform `Ctrl+Shift+*` terminal standard shortcuts
        if ctrl && shift && !alt && !super_k {
            match code {
                KeyCode::KeyC => return TerminalKeyAction::CopySelection,
                KeyCode::KeyV => return TerminalKeyAction::PasteClipboard,
                KeyCode::KeyA => return TerminalKeyAction::SelectAll,
                KeyCode::KeyF => return TerminalKeyAction::OpenSearch,
                KeyCode::KeyK => return TerminalKeyAction::ClearScreen,
                KeyCode::KeyT => return TerminalKeyAction::OpenNewTerminal,
                KeyCode::KeyW => return TerminalKeyAction::CloseWindow,
                KeyCode::Equal | KeyCode::NumpadAdd => return TerminalKeyAction::ZoomDelta(1),
                _ => {}
            }
        }

        // Universal `Shift+Insert` paste / `Ctrl+Insert` copy
        if !ctrl && shift && !alt && !super_k && code == KeyCode::Insert {
            return TerminalKeyAction::PasteClipboard;
        }
        if ctrl && !shift && !alt && !super_k && code == KeyCode::Insert {
            return TerminalKeyAction::CopySelection;
        }

        // `Shift+PageUp/PageDown/Home/End` scrollback navigation (when not in alternate screen)
        if shift && !ctrl && !alt && !super_k && !alt_screen {
            match code {
                KeyCode::PageUp => return TerminalKeyAction::ScrollPage(1),
                KeyCode::PageDown => return TerminalKeyAction::ScrollPage(-1),
                KeyCode::Home => return TerminalKeyAction::ScrollTop,
                KeyCode::End => return TerminalKeyAction::ScrollBottom,
                _ => {}
            }
        }

        // Non-macOS `Ctrl+=` / `Ctrl+-` / `Ctrl+0` font zoom
        if !is_macos && ctrl && !alt && !super_k {
            match code {
                KeyCode::Equal | KeyCode::NumpadAdd => return TerminalKeyAction::ZoomDelta(1),
                KeyCode::Minus | KeyCode::NumpadSubtract if !shift => {
                    return TerminalKeyAction::ZoomDelta(-1);
                }
                KeyCode::Digit0 | KeyCode::Numpad0 if !shift => {
                    return TerminalKeyAction::ZoomDelta(0);
                }
                _ => {}
            }
        }

        // Smart `Ctrl+C` (if selection active on Windows/Linux -> copy; else -> SIGINT 0x03)
        if !is_macos && ctrl && !shift && !alt && !super_k && code == KeyCode::KeyC {
            if has_selection {
                return TerminalKeyAction::CopySelection;
            }
            return TerminalKeyAction::Bytes(vec![0x03]);
        }

        // Smart `Ctrl+V` on Windows outside TUI alternate screen -> paste (inside vim/tmux -> 0x16)
        #[cfg(target_os = "windows")]
        if ctrl && !shift && !alt && !super_k && code == KeyCode::KeyV && !alt_screen {
            return TerminalKeyAction::PasteClipboard;
        }
    }

    // 2. Named control / navigation / function keys -> standard xterm / VT100 sequences
    let mod_p = xterm_mod_param(shift, alt, ctrl);
    if let Key::Named(named) = &event.logical_key {
        let bytes_opt: Option<Vec<u8>> = match *named {
            NamedKey::Enter => Some(if alt { vec![0x1B, b'\r'] } else { vec![b'\r'] }),
            NamedKey::Tab => Some(if shift {
                b"\x1b[Z".to_vec()
            } else if alt {
                b"\x1b\t".to_vec()
            } else {
                vec![b'\t']
            }),
            NamedKey::Backspace => Some(if ctrl {
                // Standard readline / PowerShell / bash delete-previous-word (`^W` / `0x17`)
                vec![0x17]
            } else if alt {
                vec![0x1B, 0x7F]
            } else {
                vec![0x7F]
            }),
            NamedKey::Escape => Some(vec![0x1B]),
            NamedKey::Space => Some(if ctrl {
                vec![0x00]
            } else if alt {
                vec![0x1B, b' ']
            } else {
                vec![b' ']
            }),
            NamedKey::ArrowUp => Some(encode_cursor_key(b'A', app_cursor, mod_p)),
            NamedKey::ArrowDown => Some(encode_cursor_key(b'B', app_cursor, mod_p)),
            NamedKey::ArrowRight => Some(encode_cursor_key(b'C', app_cursor, mod_p)),
            NamedKey::ArrowLeft => Some(encode_cursor_key(b'D', app_cursor, mod_p)),
            NamedKey::Home => Some(encode_cursor_key(b'H', app_cursor, mod_p)),
            NamedKey::End => Some(encode_cursor_key(b'F', app_cursor, mod_p)),
            NamedKey::Insert => Some(encode_tilde_key(2, mod_p)),
            NamedKey::Delete => Some(encode_tilde_key(3, mod_p)),
            NamedKey::PageUp => Some(encode_tilde_key(5, mod_p)),
            NamedKey::PageDown => Some(encode_tilde_key(6, mod_p)),
            NamedKey::F1 => Some(encode_ss3_fn(b'P', mod_p)),
            NamedKey::F2 => Some(encode_ss3_fn(b'Q', mod_p)),
            NamedKey::F3 => Some(encode_ss3_fn(b'R', mod_p)),
            NamedKey::F4 => Some(encode_ss3_fn(b'S', mod_p)),
            NamedKey::F5 => Some(encode_tilde_key(15, mod_p)),
            NamedKey::F6 => Some(encode_tilde_key(17, mod_p)),
            NamedKey::F7 => Some(encode_tilde_key(18, mod_p)),
            NamedKey::F8 => Some(encode_tilde_key(19, mod_p)),
            NamedKey::F9 => Some(encode_tilde_key(20, mod_p)),
            NamedKey::F10 => Some(encode_tilde_key(21, mod_p)),
            NamedKey::F11 => Some(encode_tilde_key(23, mod_p)),
            NamedKey::F12 => Some(encode_tilde_key(24, mod_p)),
            _ => None,
        };
        if let Some(bytes) = bytes_opt {
            return TerminalKeyAction::Bytes(bytes);
        }
    }

    // 3. `Ctrl+<key>` control bytes (`Ctrl+A..Z`, `Ctrl+[`, `Ctrl+\`, `Ctrl+]`, `Ctrl+^`, `Ctrl+_`)
    if ctrl && !super_k {
        let ctrl_byte: Option<u8> = match event.physical_key {
            PhysicalKey::Code(KeyCode::KeyA) => Some(0x01),
            PhysicalKey::Code(KeyCode::KeyB) => Some(0x02),
            PhysicalKey::Code(KeyCode::KeyC) => Some(0x03),
            PhysicalKey::Code(KeyCode::KeyD) => Some(0x04),
            PhysicalKey::Code(KeyCode::KeyE) => Some(0x05),
            PhysicalKey::Code(KeyCode::KeyF) => Some(0x06),
            PhysicalKey::Code(KeyCode::KeyG) => Some(0x07),
            PhysicalKey::Code(KeyCode::KeyH) => Some(0x08),
            PhysicalKey::Code(KeyCode::KeyI) => Some(0x09),
            PhysicalKey::Code(KeyCode::KeyJ) => Some(0x0A),
            PhysicalKey::Code(KeyCode::KeyK) => Some(0x0B),
            PhysicalKey::Code(KeyCode::KeyL) => Some(0x0C),
            PhysicalKey::Code(KeyCode::KeyM) => Some(0x0D),
            PhysicalKey::Code(KeyCode::KeyN) => Some(0x0E),
            PhysicalKey::Code(KeyCode::KeyO) => Some(0x0F),
            PhysicalKey::Code(KeyCode::KeyP) => Some(0x10),
            PhysicalKey::Code(KeyCode::KeyQ) => Some(0x11),
            PhysicalKey::Code(KeyCode::KeyR) => Some(0x12),
            PhysicalKey::Code(KeyCode::KeyS) => Some(0x13),
            PhysicalKey::Code(KeyCode::KeyT) => Some(0x14),
            PhysicalKey::Code(KeyCode::KeyU) => Some(0x15),
            PhysicalKey::Code(KeyCode::KeyV) => Some(0x16),
            PhysicalKey::Code(KeyCode::KeyW) => Some(0x17),
            PhysicalKey::Code(KeyCode::KeyX) => Some(0x18),
            PhysicalKey::Code(KeyCode::KeyY) => Some(0x19),
            PhysicalKey::Code(KeyCode::KeyZ) => Some(0x1A),
            PhysicalKey::Code(KeyCode::BracketLeft) => Some(0x1B),
            PhysicalKey::Code(KeyCode::Backslash) => Some(0x1C),
            PhysicalKey::Code(KeyCode::BracketRight) => Some(0x1D),
            PhysicalKey::Code(KeyCode::Digit6) if shift => Some(0x1E),
            PhysicalKey::Code(KeyCode::Minus) if shift => Some(0x1F),
            PhysicalKey::Code(KeyCode::Digit2) if shift => Some(0x00),
            PhysicalKey::Code(KeyCode::Space) => Some(0x00),
            _ => None,
        };
        if let Some(b) = ctrl_byte {
            let mut seq = Vec::with_capacity(2);
            if alt {
                seq.push(0x1B);
            }
            seq.push(b);
            return TerminalKeyAction::Bytes(seq);
        }
        return TerminalKeyAction::None;
    }

    // 4. `Alt+<char>` (readline / bash / zsh / fish / tmux `Alt+B`, `Alt+F`, `Alt+D`, `Alt+.`)
    if alt && !super_k {
        if let Key::Character(ref s) = event.logical_key {
            if !s.is_empty() {
                let mut seq = Vec::with_capacity(1 + s.len());
                seq.push(0x1B);
                seq.extend_from_slice(s.as_bytes());
                return TerminalKeyAction::Bytes(seq);
            }
        }
        return TerminalKeyAction::None;
    }

    // 5. Regular printable UTF-8 text input
    if !super_k {
        if let Some(txt) = event.text.as_deref() {
            if !txt.is_empty() && !txt.chars().all(|c| c.is_control()) {
                return TerminalKeyAction::Bytes(txt.as_bytes().to_vec());
            }
        }
        if let Key::Character(ref s) = event.logical_key {
            if !s.is_empty() {
                return TerminalKeyAction::Bytes(s.as_bytes().to_vec());
            }
        }
    }

    TerminalKeyAction::None
}

fn encode_cursor_key(final_byte: u8, app_cursor: bool, mod_p: u8) -> Vec<u8> {
    if mod_p != 0 {
        format!("\x1b[1;{mod_p}{}", final_byte as char).into_bytes()
    } else if app_cursor {
        vec![0x1B, b'O', final_byte]
    } else {
        vec![0x1B, b'[', final_byte]
    }
}

fn encode_tilde_key(code: u8, mod_p: u8) -> Vec<u8> {
    if mod_p != 0 {
        format!("\x1b[{code};{mod_p}~").into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

fn encode_ss3_fn(final_byte: u8, mod_p: u8) -> Vec<u8> {
    if mod_p != 0 {
        format!("\x1b[1;{mod_p}{}", final_byte as char).into_bytes()
    } else {
        vec![0x1B, b'O', final_byte]
    }
}

fn read_local_clipboard_text() -> Option<String> {
    let mut cb = arboard::Clipboard::new().ok()?;
    cb.get_text().ok().filter(|s| !s.is_empty())
}

fn write_local_clipboard_text(text: &str) {
    if text.is_empty() {
        return;
    }
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(text.to_string());
    }
}

// ============================================================================
// High-Speed Monospace + CJK Glyph Rasterizer (Win32 GDI / ab_glyph)
// ============================================================================

#[derive(Clone)]
struct CachedGlyph {
    w: u32,
    h: u32,
    alpha: Vec<u8>,
}

#[cfg(target_os = "windows")]
mod glyph_backend {
    use super::CachedGlyph;
    use crate::terminal_fonts::{parse_sfnt_font_info, DiscoveredFont, TerminalFontPrefs};
    use std::collections::HashMap;

    const FR_PRIVATE: u32 = 0x10;

    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum FontRole {
        Mono,
        Cjk,
        Ui,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct WinSize {
        cx: i32,
        cy: i32,
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn SelectObject(hdc: isize, h: isize) -> isize;
        fn DeleteObject(ho: isize) -> i32;
        fn AddFontResourceExW(
            name: *const u16,
            fl: u32,
            res: *const std::ffi::c_void,
        ) -> i32;
        fn RemoveFontResourceExW(
            name: *const u16,
            fl: u32,
            res: *const std::ffi::c_void,
        ) -> i32;
        fn CreateFontW(
            c_height: i32,
            c_width: i32,
            c_escapement: i32,
            c_orientation: i32,
            c_weight: i32,
            b_italic: u32,
            b_underline: u32,
            b_strike_out: u32,
            i_char_set: u32,
            i_out_precision: u32,
            i_clip_precision: u32,
            i_quality: u32,
            i_pitch_and_family: u32,
            psz_face_name: *const u16,
        ) -> isize;
        fn CreateDIBSection(
            hdc: isize,
            pbmi: *const BitmapInfoHeader,
            usage: u32,
            ppv_bits: *mut *mut u32,
            h_section: isize,
            offset: u32,
        ) -> isize;
        fn GetTextExtentPoint32W(
            hdc: isize,
            lp_string: *const u16,
            c: i32,
            psizl: *mut WinSize,
        ) -> i32;
        fn SetBkColor(hdc: isize, color: u32) -> u32;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
        fn TextOutW(hdc: isize, x: i32, y: i32, lp_string: *const u16, c: i32) -> i32;
        fn GdiFlush() -> i32;
    }

    pub(super) struct MonoFontAtlas {
        hdc: isize,
        dib: isize,
        dib_bits: *mut u32,
        dib_w: u32,
        dib_h: u32,
        mono_family: String,
        cjk_family: String,
        private_font_w: Option<Vec<u16>>,
        applied_key: Option<(String, Option<String>, String)>,
        fonts: HashMap<(u16, bool, bool, FontRole), isize>,
        ascii_px: u16,
        ascii_glyphs: Vec<Option<CachedGlyph>>,
        glyphs: HashMap<(String, u16, bool, bool, bool), CachedGlyph>,
        ui_labels: HashMap<(String, u16, bool), CachedGlyph>,
    }

    impl Default for MonoFontAtlas {
        fn default() -> Self {
            Self {
                hdc: unsafe { CreateCompatibleDC(0) },
                dib: 0,
                dib_bits: std::ptr::null_mut(),
                dib_w: 0,
                dib_h: 0,
                mono_family: "Consolas".into(),
                cjk_family: "Microsoft YaHei UI".into(),
                private_font_w: None,
                applied_key: None,
                fonts: HashMap::new(),
                ascii_px: 0,
                ascii_glyphs: Vec::new(),
                glyphs: HashMap::with_capacity(512),
                ui_labels: HashMap::with_capacity(128),
            }
        }
    }

    impl Drop for MonoFontAtlas {
        fn drop(&mut self) {
            unsafe {
                for (_, hf) in self.fonts.drain() {
                    if hf != 0 {
                        let _ = DeleteObject(hf);
                    }
                }
                if let Some(ref wpath) = self.private_font_w {
                    let _ = RemoveFontResourceExW(wpath.as_ptr(), FR_PRIVATE, std::ptr::null());
                }
                if self.dib != 0 {
                    let _ = DeleteObject(self.dib);
                }
                if self.hdc != 0 {
                    let _ = DeleteDC(self.hdc);
                }
            }
        }
    }

    impl MonoFontAtlas {
        pub(super) fn apply_prefs(
            &mut self,
            prefs: &TerminalFontPrefs,
            mono_catalog: &[DiscoveredFont],
            _cjk_catalog: &[DiscoveredFont],
        ) -> bool {
            let key = (
                prefs.font_family.clone(),
                prefs.custom_font_path.clone(),
                prefs.cjk_fallback.clone(),
            );
            if self.applied_key.as_ref() == Some(&key) {
                return false;
            }
            self.applied_key = Some(key);

            unsafe {
                if let Some(prev) = self.private_font_w.take() {
                    let _ = RemoveFontResourceExW(prev.as_ptr(), FR_PRIVATE, std::ptr::null());
                }
                for (_, hf) in self.fonts.drain() {
                    if hf != 0 {
                        let _ = DeleteObject(hf);
                    }
                }
            }
            self.glyphs.clear();
            self.ascii_glyphs.clear();
            self.ascii_px = 0;

            let mut resolved_mono: Option<String> = None;
            if let Some(ref custom_path) = prefs.custom_font_path {
                if let Ok(bytes) = std::fs::read(custom_path) {
                    if let Some((fam, _)) = parse_sfnt_font_info(&bytes) {
                        let wide: Vec<u16> = custom_path
                            .encode_utf16()
                            .chain(std::iter::once(0))
                            .collect();
                        let loaded = unsafe {
                            AddFontResourceExW(wide.as_ptr(), FR_PRIVATE, std::ptr::null())
                        };
                        if loaded > 0 {
                            self.private_font_w = Some(wide);
                            resolved_mono = Some(fam);
                        }
                    }
                }
            }

            self.mono_family = if let Some(m) = resolved_mono {
                m
            } else if !prefs.is_auto_family() {
                prefs.font_family.clone()
            } else if mono_catalog
                .iter()
                .any(|f| f.family.eq_ignore_ascii_case("Cascadia Mono"))
            {
                "Cascadia Mono".into()
            } else {
                "Consolas".into()
            };

            self.cjk_family = if !prefs.is_auto_cjk() {
                prefs.cjk_fallback.clone()
            } else {
                "Microsoft YaHei UI".into()
            };
            true
        }

        fn ensure_font(&mut self, px: u16, bold: bool, italic: bool, role: FontRole) -> isize {
            let key = (px.max(10), bold, italic, role);
            if let Some(&hf) = self.fonts.get(&key) {
                return hf;
            }
            let face_name = match role {
                FontRole::Mono => self.mono_family.as_str(),
                FontRole::Cjk => self.cjk_family.as_str(),
                FontRole::Ui => "Microsoft YaHei UI",
            };
            let face: Vec<u16> = face_name.encode_utf16().chain(std::iter::once(0)).collect();
            let hf = unsafe {
                CreateFontW(
                    -(i32::from(key.0) * 2),
                    0,
                    0,
                    0,
                    if bold { 700 } else { 400 },
                    u32::from(italic),
                    0,
                    0,
                    1, // DEFAULT_CHARSET
                    0,
                    0,
                    5, // CLEARTYPE_QUALITY
                    0,
                    face.as_ptr(),
                )
            };
            self.fonts.insert(key, hf);
            hf
        }

        fn ensure_dib(&mut self, need_w: u32, need_h: u32) -> bool {
            if self.hdc == 0 {
                return false;
            }
            if self.dib != 0 && self.dib_w >= need_w && self.dib_h >= need_h {
                return true;
            }
            let alloc_w = need_w.max(self.dib_w).max(256).next_power_of_two().min(4096);
            let alloc_h = need_h.max(self.dib_h).max(128).next_power_of_two().min(256);
            let bmi = BitmapInfoHeader {
                bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                bi_width: alloc_w as i32,
                bi_height: -(alloc_h as i32),
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: 0,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            };
            unsafe {
                let mut bits: *mut u32 = std::ptr::null_mut();
                let hdib = CreateDIBSection(self.hdc, &bmi, 0, &mut bits, 0, 0);
                if hdib == 0 || bits.is_null() {
                    return false;
                }
                let _ = SelectObject(self.hdc, hdib);
                if self.dib != 0 {
                    let _ = DeleteObject(self.dib);
                }
                self.dib = hdib;
                self.dib_bits = bits;
                self.dib_w = alloc_w;
                self.dib_h = alloc_h;
            }
            true
        }

        fn rasterize_text(
            &mut self,
            text: &str,
            px: u16,
            bold: bool,
            italic: bool,
            role: FontRole,
        ) -> CachedGlyph {
            if text.is_empty() || self.hdc == 0 {
                return CachedGlyph {
                    w: 0,
                    h: u32::from(px),
                    alpha: Vec::new(),
                };
            }
            let wide: Vec<u16> = text.encode_utf16().collect();
            let hf = self.ensure_font(px, bold, italic, role);
            unsafe {
                if hf != 0 {
                    let _ = SelectObject(self.hdc, hf);
                }
                let mut sz = WinSize { cx: 0, cy: 0 };
                if GetTextExtentPoint32W(self.hdc, wide.as_ptr(), wide.len() as i32, &mut sz) == 0
                    || sz.cx <= 0
                    || sz.cy <= 0
                {
                    return CachedGlyph {
                        w: 0,
                        h: u32::from(px),
                        alpha: Vec::new(),
                    };
                }
                let ss_w = (sz.cx as u32 + 2).min(3800);
                let ss_h = (sz.cy as u32 + 2).min(240);
                if !self.ensure_dib(ss_w, ss_h) {
                    return CachedGlyph {
                        w: 0,
                        h: u32::from(px),
                        alpha: Vec::new(),
                    };
                }
                let stride = self.dib_w as usize;
                for row in 0..(ss_h as usize) {
                    std::slice::from_raw_parts_mut(self.dib_bits.add(row * stride), ss_w as usize)
                        .fill(0);
                }
                let _ = SetBkMode(self.hdc, 2);
                let _ = SetBkColor(self.hdc, 0x0000_0000);
                let _ = SetTextColor(self.hdc, 0x00FF_FFFF);
                let _ = TextOutW(self.hdc, 0, 0, wide.as_ptr(), wide.len() as i32);
                let _ = GdiFlush();

                let out_w = (ss_w + 1) / 2;
                let out_h = (ss_h + 1) / 2;
                let mut alpha = vec![0u8; (out_w * out_h) as usize];
                let max_sy = ss_h - 1;
                let max_sx = ss_w - 1;
                for oy in 0..out_h {
                    let sy0 = (oy * 2).min(max_sy) as usize;
                    let sy1 = (oy * 2 + 1).min(max_sy) as usize;
                    let s0 = std::slice::from_raw_parts(self.dib_bits.add(sy0 * stride), ss_w as usize);
                    let s1 = std::slice::from_raw_parts(self.dib_bits.add(sy1 * stride), ss_w as usize);
                    for ox in 0..out_w {
                        let sx0 = (ox * 2).min(max_sx) as usize;
                        let sx1 = (ox * 2 + 1).min(max_sx) as usize;
                        let lum = |p: u32| (((p >> 16) & 255) + (((p >> 8) & 255) << 1) + (p & 255)) >> 2;
                        let sum = lum(s0[sx0]) + lum(s0[sx1]) + lum(s1[sx0]) + lum(s1[sx1]);
                        let a = ((sum + 2) / 4).min(255) as u8;
                        alpha[(oy * out_w + ox) as usize] = a;
                    }
                }
                CachedGlyph {
                    w: out_w,
                    h: out_h,
                    alpha,
                }
            }
        }

        pub(super) fn cell_metrics(&mut self, font_px: u16, line_height_pct: u16) -> (u32, u32) {
            let m = self.get_glyph("M", font_px, false, false, false).clone();
            let z = self.get_glyph("0", font_px, false, false, false).clone();
            let cw = m
                .w
                .max(z.w)
                .max((f32::from(font_px) * 0.55).round() as u32)
                .max(6);
            let base_h = m.h.max(u32::from(font_px)) as f32;
            let scale = (f32::from(line_height_pct.clamp(100, 150)) / 100.0).max(1.0);
            let ch = (base_h * scale).round().max(12.0) as u32;
            (cw, ch)
        }

        pub(super) fn get_glyph(
            &mut self,
            text: &str,
            px: u16,
            bold: bool,
            italic: bool,
            wide_cjk: bool,
        ) -> &CachedGlyph {
            if !wide_cjk && text.len() == 1 {
                let b = text.as_bytes()[0];
                if (0x20..=0x7E).contains(&b) {
                    if self.ascii_px != px || self.ascii_glyphs.len() != 96 * 4 {
                        self.ascii_px = px;
                        self.ascii_glyphs.clear();
                        self.ascii_glyphs.resize(96 * 4, None);
                    }
                    let slot = ((b - 0x20) as usize) * 4
                        + (usize::from(bold) << 1)
                        + usize::from(italic);
                    if self.ascii_glyphs[slot].is_none() {
                        let g = self.rasterize_text(text, px, bold, italic, FontRole::Mono);
                        self.ascii_glyphs[slot] = Some(g);
                    }
                    return self.ascii_glyphs[slot].as_ref().expect("ascii glyph cached");
                }
            }
            let key = (text.to_string(), px, bold, italic, wide_cjk);
            if !self.glyphs.contains_key(&key) {
                if self.glyphs.len() >= 4096 {
                    self.glyphs.clear();
                }
                let role = if wide_cjk { FontRole::Cjk } else { FontRole::Mono };
                let g = self.rasterize_text(text, px, bold, italic, role);
                self.glyphs.insert(key.clone(), g);
            }
            self.glyphs.get(&key).expect("glyph cached")
        }

        pub(super) fn get_ui_label(&mut self, text: &str, px: u16, bold: bool) -> &CachedGlyph {
            let key = (text.to_string(), px, bold);
            if !self.ui_labels.contains_key(&key) {
                if self.ui_labels.len() >= 256 {
                    self.ui_labels.clear();
                }
                let g = self.rasterize_text(text, px, bold, false, FontRole::Ui);
                self.ui_labels.insert(key.clone(), g);
            }
            self.ui_labels.get(&key).expect("ui label cached")
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod glyph_backend {
    use super::CachedGlyph;
    use crate::terminal_fonts::{DiscoveredFont, TerminalFontPrefs};
    use ab_glyph::{point, Font, FontRef, FontVec, PxScale, ScaleFont};
    use std::{collections::HashMap, path::Path};

    fn load_font(path: &Path, require_cjk: bool) -> Option<FontVec> {
        let bytes = std::fs::read(path).ok()?;
        for idx in 0..8u32 {
            let Ok(fref) = FontRef::try_from_slice_and_index(&bytes, idx) else {
                if idx == 0 {
                    return None;
                }
                break;
            };
            if require_cjk {
                if fref.glyph_id('终').0 != 0 && fref.glyph_id('端').0 != 0 {
                    return FontVec::try_from_vec_and_index(bytes, idx).ok();
                }
            } else if fref.glyph_id('M').0 != 0 {
                return FontVec::try_from_vec_and_index(bytes, idx).ok();
            }
        }
        None
    }

    fn load_default_mono() -> Option<FontVec> {
        #[cfg(target_os = "macos")]
        let mono_paths: &[&str] = &[
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/SFNSMono.ttf",
            "/System/Library/Fonts/Monaco.ttf",
            "/System/Library/Fonts/Courier.ttc",
        ];
        #[cfg(not(target_os = "macos"))]
        let mono_paths: &[&str] = &[
            "/usr/share/fonts/TTF/JetBrainsMono-Regular.ttf",
            "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
            "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
        ];
        mono_paths.iter().find_map(|p| load_font(Path::new(p), false))
    }

    fn load_default_cjk() -> Option<FontVec> {
        #[cfg(target_os = "macos")]
        let cjk_paths: &[&str] = &[
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/STHeiti Medium.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        ];
        #[cfg(not(target_os = "macos"))]
        let cjk_paths: &[&str] = &[
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/wenquanyi/wqy-microhei/wqy-microhei.ttc",
        ];
        cjk_paths.iter().find_map(|p| load_font(Path::new(p), true))
    }

    #[derive(Default)]
    pub(super) struct MonoFontAtlas {
        mono: Option<FontVec>,
        cjk: Option<FontVec>,
        ui_font: Option<FontVec>,
        applied_key: Option<(String, Option<String>, String)>,
        ascii_px: u16,
        ascii_glyphs: Vec<Option<CachedGlyph>>,
        glyphs: HashMap<(String, u16, bool), CachedGlyph>,
        ui_labels: HashMap<(String, u16, bool), CachedGlyph>,
    }

    impl MonoFontAtlas {
        pub(super) fn apply_prefs(
            &mut self,
            prefs: &TerminalFontPrefs,
            mono_catalog: &[DiscoveredFont],
            cjk_catalog: &[DiscoveredFont],
        ) -> bool {
            let key = (
                prefs.font_family.clone(),
                prefs.custom_font_path.clone(),
                prefs.cjk_fallback.clone(),
            );
            if self.applied_key.as_ref() == Some(&key) {
                return false;
            }
            self.applied_key = Some(key);
            self.glyphs.clear();
            self.ascii_glyphs.clear();
            self.ascii_px = 0;

            if self.ui_font.is_none() {
                self.ui_font = load_default_cjk().or_else(load_default_mono);
            }

            let mut loaded_mono = prefs
                .custom_font_path
                .as_deref()
                .and_then(|p| load_font(Path::new(p), false));
            if loaded_mono.is_none() && !prefs.is_auto_family() {
                loaded_mono = mono_catalog
                    .iter()
                    .find(|f| f.family.eq_ignore_ascii_case(&prefs.font_family))
                    .and_then(|f| f.path.as_deref())
                    .and_then(|p| load_font(Path::new(p), false));
            }
            if loaded_mono.is_none() {
                loaded_mono = mono_catalog
                    .first()
                    .and_then(|f| f.path.as_deref())
                    .and_then(|p| load_font(Path::new(p), false))
                    .or_else(load_default_mono);
            }
            self.mono = loaded_mono;

            let mut loaded_cjk = if !prefs.is_auto_cjk() {
                cjk_catalog
                    .iter()
                    .find(|f| f.family.eq_ignore_ascii_case(&prefs.cjk_fallback))
                    .and_then(|f| f.path.as_deref())
                    .and_then(|p| load_font(Path::new(p), true))
            } else {
                None
            };
            if loaded_cjk.is_none() {
                loaded_cjk = load_default_cjk().or_else(|| {
                    cjk_catalog
                        .first()
                        .and_then(|f| f.path.as_deref())
                        .and_then(|p| load_font(Path::new(p), true))
                });
            }
            self.cjk = loaded_cjk;
            true
        }

        fn rasterize_str(
            &self,
            text: &str,
            px: u16,
            bold: bool,
            prefer_cjk: bool,
            for_ui: bool,
        ) -> CachedGlyph {
            let scale = PxScale::from(f32::from(px.max(10)) * 1.15);
            let out_h = (f32::from(px.max(10)) * 1.25).ceil() as u32;
            let baseline = (f32::from(px.max(10)) * 0.96).round();

            let mut total_w = 0.0f32;
            let mut positioned: Vec<(&FontVec, ab_glyph::Glyph)> = Vec::new();
            for ch in text.chars() {
                let chosen = if for_ui {
                    self.ui_font
                        .as_ref()
                        .filter(|uf| uf.glyph_id(ch).0 != 0)
                        .or(self.mono.as_ref())
                } else if prefer_cjk {
                    self.cjk
                        .as_ref()
                        .filter(|cf| cf.glyph_id(ch).0 != 0)
                        .or(self.mono.as_ref())
                } else {
                    self.mono
                        .as_ref()
                        .filter(|mf| mf.glyph_id(ch).0 != 0)
                        .or(self.cjk.as_ref())
                };
                if let Some(font) = chosen {
                    let sf = font.as_scaled(scale);
                    let gid = sf.glyph_id(ch);
                    let adv = sf.h_advance(gid).max(f32::from(px) * 0.45);
                    positioned
                        .push((font, gid.with_scale_and_position(scale, point(total_w, baseline))));
                    total_w += adv;
                } else {
                    total_w += f32::from(px) * 0.6;
                }
            }
            let out_w = total_w.ceil().max(1.0) as u32;
            let mut alpha = vec![0u8; (out_w * out_h) as usize];
            for (font, glyph) in positioned {
                if let Some(outlined) = font.outline_glyph(glyph) {
                    let bb = outlined.px_bounds();
                    outlined.draw(|gx, gy, cov| {
                        let px_x = bb.min.x.floor() as i32 + gx as i32;
                        let px_y = bb.min.y.floor() as i32 + gy as i32;
                        if px_x >= 0 && px_y >= 0 && (px_x as u32) < out_w && (px_y as u32) < out_h {
                            let idx = (px_y as u32 * out_w + px_x as u32) as usize;
                            let v = (cov.clamp(0.0, 1.0) * 255.0).round() as u8;
                            alpha[idx] = alpha[idx].max(v);
                            if bold && (px_x as u32 + 1) < out_w {
                                alpha[idx + 1] = alpha[idx + 1].max((u16::from(v) * 2 / 3) as u8);
                            }
                        }
                    });
                }
            }
            CachedGlyph {
                w: out_w,
                h: out_h,
                alpha,
            }
        }

        pub(super) fn cell_metrics(&mut self, font_px: u16, line_height_pct: u16) -> (u32, u32) {
            let scale = PxScale::from(f32::from(font_px.max(10)) * 1.15);
            let adv_cw = self
                .mono
                .as_ref()
                .map(|f| {
                    let sf = f.as_scaled(scale);
                    sf.h_advance(sf.glyph_id('M')).round() as u32
                })
                .unwrap_or(0);
            let cw = adv_cw
                .max((f32::from(font_px) * 0.56).round() as u32)
                .max(6);
            let base_h = (f32::from(font_px.max(10)) * 1.18).ceil();
            let lh = (f32::from(line_height_pct.clamp(100, 150)) / 100.0).max(1.0);
            let ch = (base_h * lh).round().max(12.0) as u32;
            (cw, ch)
        }

        pub(super) fn get_glyph(
            &mut self,
            text: &str,
            px: u16,
            bold: bool,
            _italic: bool,
            wide_cjk: bool,
        ) -> &CachedGlyph {
            if !wide_cjk && text.len() == 1 {
                let b = text.as_bytes()[0];
                if (0x20..=0x7E).contains(&b) {
                    if self.ascii_px != px || self.ascii_glyphs.len() != 96 * 2 {
                        self.ascii_px = px;
                        self.ascii_glyphs.clear();
                        self.ascii_glyphs.resize(96 * 2, None);
                    }
                    let slot = ((b - 0x20) as usize) * 2 + usize::from(bold);
                    if self.ascii_glyphs[slot].is_none() {
                        let g = self.rasterize_str(text, px, bold, false, false);
                        self.ascii_glyphs[slot] = Some(g);
                    }
                    return self.ascii_glyphs[slot].as_ref().expect("ascii glyph cached");
                }
            }
            let key = (text.to_string(), px, bold);
            if !self.glyphs.contains_key(&key) {
                if self.glyphs.len() >= 4096 {
                    self.glyphs.clear();
                }
                let g = self.rasterize_str(text, px, bold, wide_cjk, false);
                self.glyphs.insert(key.clone(), g);
            }
            self.glyphs.get(&key).expect("glyph cached")
        }

        pub(super) fn get_ui_label(&mut self, text: &str, px: u16, bold: bool) -> &CachedGlyph {
            let key = (text.to_string(), px, bold);
            if !self.ui_labels.contains_key(&key) {
                if self.ui_labels.len() >= 256 {
                    self.ui_labels.clear();
                }
                let g = self.rasterize_str(text, px, bold, true, true);
                self.ui_labels.insert(key.clone(), g);
            }
            self.ui_labels.get(&key).expect("ui label cached")
        }
    }
}

#[derive(Clone)]
enum HeaderAction {
    ToggleSearch,
    ToggleSnippets,
    RunSnippet(String),
    SearchStep(i32),
    CloseSearch,
    ToggleCopyOnSelect,
    ToggleRestyleMode,
    OpenFontSettings,
    ClearScreen,
    ToggleNewShellMenu,
    OpenNewTerminalWithShell(Option<String>),
    CloseTerminal,
    BackToDesktop,
}

#[derive(Clone)]
struct HeaderButtonHit {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    action: HeaderAction,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CellPos {
    row: u16,
    col: u16,
}

struct WgpuTermPipeline {
    pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    tex: wgpu::Texture,
    bind_group: wgpu::BindGroup,
}

/// Shared GPU blit pipeline + font atlas + backing RGBA texture used to render whichever
/// [`EmbeddedTerminal`] is currently active in the remote-desktop viewport canvas.
pub(crate) struct TerminalCanvasRenderer {
    gpu: Option<WgpuTermPipeline>,
    tex_w: u32,
    tex_h: u32,
    pixels: Vec<u8>,
    atlas: glyph_backend::MonoFontAtlas,
    pub prefs: TerminalFontPrefs,
    pub mono_fonts: Vec<DiscoveredFont>,
    pub cjk_fonts: Vec<DiscoveredFont>,
    font_generation: u64,
    last_rendered_terminal_id: Option<u64>,
    last_rendered_focused: bool,
    last_rendered_font_gen: u64,
}

impl TerminalCanvasRenderer {
    pub fn new(device: &wgpu::Device, surface_format: wgpu::TextureFormat) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("Terminal Blit Shader"),
            source: wgpu::ShaderSource::Wgsl(TERM_SHADER_WGSL.into()),
        });
        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("Terminal Blit BGL"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("Terminal Blit PL"),
            bind_group_layouts: &[&bind_group_layout],
            push_constant_ranges: &[],
        });
        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("Terminal Blit Pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: surface_format,
                    blend: None,
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });
        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("Terminal Nearest Sampler"),
            mag_filter: wgpu::FilterMode::Nearest,
            min_filter: wgpu::FilterMode::Nearest,
            ..Default::default()
        });
        let (tex, bind_group) = Self::create_texture(device, &bind_group_layout, &sampler, 1, 1);
        let prefs = TerminalFontPrefs::load();
        let (mono_fonts, cjk_fonts) = discover_system_fonts();
        let mut atlas = glyph_backend::MonoFontAtlas::default();
        let _ = atlas.apply_prefs(&prefs, &mono_fonts, &cjk_fonts);
        Self {
            gpu: Some(WgpuTermPipeline {
                pipeline,
                bind_group_layout,
                sampler,
                tex,
                bind_group,
            }),
            tex_w: 1,
            tex_h: 1,
            pixels: vec![0u8; 4],
            atlas,
            prefs,
            mono_fonts,
            cjk_fonts,
            font_generation: 1,
            last_rendered_terminal_id: None,
            last_rendered_focused: true,
            last_rendered_font_gen: 0,
        }
    }

    /// Creates a CPU-rasterizing terminal renderer without a `wgpu` pipeline (used by native
    /// swapchain backends such as Windows D3D11).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn new_cpu_only() -> Self {
        let prefs = TerminalFontPrefs::load();
        let (mono_fonts, cjk_fonts) = discover_system_fonts();
        let mut atlas = glyph_backend::MonoFontAtlas::default();
        let _ = atlas.apply_prefs(&prefs, &mono_fonts, &cjk_fonts);
        Self {
            gpu: None,
            tex_w: 1,
            tex_h: 1,
            pixels: vec![0u8; 4],
            atlas,
            prefs,
            mono_fonts,
            cjk_fonts,
            font_generation: 1,
            last_rendered_terminal_id: None,
            last_rendered_focused: true,
            last_rendered_font_gen: 0,
        }
    }

    pub fn apply_font_prefs(&mut self, next: TerminalFontPrefs) {
        let sanitized = next.sanitized();
        if sanitized == self.prefs {
            return;
        }
        self.prefs = sanitized;
        let _ = self
            .atlas
            .apply_prefs(&self.prefs, &self.mono_fonts, &self.cjk_fonts);
        self.font_generation = self.font_generation.wrapping_add(1);
        self.prefs.save();
    }

    pub fn adjust_font_size(&mut self, delta: i8) -> bool {
        let next_sz = if delta == 0 {
            DEFAULT_FONT_PX
        } else if delta > 0 {
            self.prefs.font_size.saturating_add(1).min(MAX_FONT_PX)
        } else {
            self.prefs.font_size.saturating_sub(1).max(MIN_FONT_PX)
        };
        if next_sz == self.prefs.font_size {
            return false;
        }
        let mut next = self.prefs.clone();
        next.font_size = next_sz;
        self.apply_font_prefs(next);
        true
    }

    pub fn toggle_restyle_theme(&mut self) {
        let mut next = self.prefs.clone();
        next.restyle_theme = !next.restyle_theme;
        self.apply_font_prefs(next);
    }

    /// Shrinks the full-window CPU RGBA pixel buffer and GPU canvas texture back to 1x1 when the
    /// terminal is hidden or minimized while keeping the lightweight VT100 terminal state intact.
    pub fn release_canvas_buffers(&mut self, device: Option<&wgpu::Device>) {
        if self.tex_w > 1 || self.tex_h > 1 {
            if let (Some(dev), Some(gpu)) = (device, self.gpu.as_mut()) {
                let (tex, bg) = Self::create_texture(
                    dev,
                    &gpu.bind_group_layout,
                    &gpu.sampler,
                    1,
                    1,
                );
                gpu.tex = tex;
                gpu.bind_group = bg;
            }
            self.tex_w = 1;
            self.tex_h = 1;
        }
        if self.pixels.len() > 4 || self.pixels.capacity() > 4096 {
            self.pixels = vec![0u8; 4];
            self.pixels.shrink_to_fit();
        }
        self.last_rendered_terminal_id = None;
    }

    fn create_texture(
        device: &wgpu::Device,
        bgl: &wgpu::BindGroupLayout,
        sampler: &wgpu::Sampler,
        w: u32,
        h: u32,
    ) -> (wgpu::Texture, wgpu::BindGroup) {
        let tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("Embedded Terminal RGBA Canvas"),
            size: wgpu::Extent3d {
                width: w.max(1),
                height: h.max(1),
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
        let bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("Embedded Terminal Blit BG"),
            layout: bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(&view),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::Sampler(sampler),
                },
            ],
        });
        (tex, bg)
    }

    /// Estimates initial `(cols, rows)` for launching a new remote PTY sized to the current
    /// viewport canvas below the top bar.
    pub fn estimate_grid(&mut self, canvas_w: u32, canvas_h: u32, scale_factor: f64) -> (u16, u16) {
        let s = scale_factor.clamp(1.0, 2.5) as f32;
        let font_px = (f32::from(self.prefs.font_size) * s)
            .round()
            .clamp(11.0, 56.0) as u16;
        let (cw, ch) = self
            .atlas
            .cell_metrics(font_px, self.prefs.line_height_pct);
        let header_h = (34.0 * s).round() as u32;
        let pad_x = (10.0 * s).round() as u32;
        let pad_y = (8.0 * s).round() as u32;
        let cols = canvas_w
            .saturating_sub(pad_x * 2 + (18.0 * s).round() as u32)
            .checked_div(cw)
            .unwrap_or(112)
            .clamp(20, 400) as u16;
        let rows = canvas_h
            .saturating_sub(header_h + pad_y * 2)
            .checked_div(ch)
            .unwrap_or(32)
            .clamp(5, 200) as u16;
        (cols, rows)
    }

    /// Synchronizes grid dimensions and rasterizes `term` into CPU RGBA8 pixels when dirty or
    /// resized. Returns `Some((pixels, w, h, resized))` if the backing texture needs an upload.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_cpu(
        &mut self,
        window: &Window,
        canvas_w: u32,
        canvas_h: u32,
        top_px: u32,
        focused: bool,
        term: &mut EmbeddedTerminal,
    ) -> Option<(&[u8], u32, u32, bool)> {
        let w = canvas_w.max(1);
        let h = canvas_h.max(1);
        let mut need_upload = term.dirty
            || self.last_rendered_terminal_id != Some(term.terminal_id)
            || self.last_rendered_focused != focused
            || self.last_rendered_font_gen != self.font_generation;
        let resized = self.tex_w != w || self.tex_h != h;
        if resized {
            self.tex_w = w;
            self.tex_h = h;
            self.pixels.resize((w * h * 4) as usize, 0);
            need_upload = true;
        }

        let s = window.scale_factor().clamp(1.0, 2.5) as f32;
        let font_px = (f32::from(self.prefs.font_size) * s)
            .round()
            .clamp(11.0, 56.0) as u16;
        let (cw, ch) = self
            .atlas
            .cell_metrics(font_px, self.prefs.line_height_pct);
        let header_h = (34.0 * s).round() as u32;
        let pad_x = (10.0 * s).round() as u32;
        let pad_y = (8.0 * s).round() as u32;

        let metrics_changed = term.cell_w != cw
            || term.cell_h != ch
            || term.header_h != header_h
            || term.pad_x != pad_x
            || term.pad_y != pad_y;
        term.cell_w = cw;
        term.cell_h = ch;
        term.header_h = header_h;
        term.pad_x = pad_x;
        term.pad_y = pad_y;

        let new_cols = w
            .saturating_sub(pad_x * 2 + (18.0 * s).round() as u32)
            .checked_div(cw)
            .unwrap_or(80)
            .clamp(20, 400) as u16;
        let new_rows = h
            .saturating_sub(header_h + pad_y * 2)
            .checked_div(ch)
            .unwrap_or(24)
            .clamp(5, 200) as u16;
        if new_cols != term.cols || new_rows != term.rows {
            term.cols = new_cols;
            term.rows = new_rows;
            term.parser.set_size(new_rows, new_cols);
            term.refresh_scrollback_len();
            term.sel_anchor = None;
            term.sel_end = None;
            let _ = term.tx_to_net.send(TerminalOutbound::Resize {
                cols: new_cols,
                rows: new_rows,
            });
            need_upload = true;
        } else if metrics_changed {
            need_upload = true;
        }

        if !need_upload {
            return None;
        }

        term.rasterize_into(
            &mut self.pixels,
            &mut self.atlas,
            w,
            h,
            s,
            font_px,
            self.prefs.font_size,
            self.prefs.restyle_theme,
            top_px,
            focused,
            window,
        );
        term.dirty = false;
        self.last_rendered_terminal_id = Some(term.terminal_id);
        self.last_rendered_focused = focused;
        self.last_rendered_font_gen = self.font_generation;
        Some((&self.pixels, w, h, resized))
    }

    /// Synchronizes grid dimensions, rasterizes `term` if dirty or resized, updates OS IME cursor
    /// anchor, and uploads the RGBA texture to the wgpu backend.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        window: &Window,
        canvas_w: u32,
        canvas_h: u32,
        top_px: u32,
        focused: bool,
        term: &mut EmbeddedTerminal,
    ) {
        let Some((_, w, h, resized)) =
            self.prepare_cpu(window, canvas_w, canvas_h, top_px, focused, term)
        else {
            return;
        };
        let Some(gpu) = self.gpu.as_mut() else {
            return;
        };
        if resized {
            let (tex, bg) =
                Self::create_texture(device, &gpu.bind_group_layout, &gpu.sampler, w, h);
            gpu.tex = tex;
            gpu.bind_group = bg;
        }

        queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &gpu.tex,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            &self.pixels,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(w * 4),
                rows_per_image: Some(h),
            },
            wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
        );
    }

    pub fn draw<'a>(&'a self, rpass: &mut wgpu::RenderPass<'a>) {
        if let Some(gpu) = &self.gpu {
            rpass.set_pipeline(&gpu.pipeline);
            rpass.set_bind_group(0, &gpu.bind_group, &[]);
            rpass.draw(0..3, 0..1);
        }
    }
}

/// One live remote PTY terminal session embedded inside the main viewport window and strictly
/// scoped to its owning Host (`session_id`).
pub(crate) struct EmbeddedTerminal {
    pub terminal_id: u64,
    pub session_id: u64,
    pub label_index: u32,
    pub active_shell: String,
    pub available_shells: Vec<(String, String)>,
    pub os_name: String,
    pub elevated_tag: Option<String>,
    pub exited_status: Option<String>,
    tx_to_net: UnboundedSender<TerminalOutbound>,
    parser: VtParser,
    cell_w: u32,
    cell_h: u32,
    header_h: u32,
    pad_x: u32,
    pad_y: u32,
    cols: u16,
    rows: u16,
    scrollback_offset: usize,
    scrollback_len: usize,
    scrollbar_track: Option<(u32, u32, u32, u32)>,
    scrollbar_thumb: Option<(u32, u32)>,
    dragging_scrollbar: bool,
    scrollbar_drag_grab_y: f64,
    scrollbar_hovered: bool,
    cursor_pos_canvas: Option<(f64, f64)>,
    header_hits: Vec<HeaderButtonHit>,
    selecting: bool,
    sel_anchor: Option<CellPos>,
    sel_end: Option<CellPos>,
    last_click: Option<(Instant, CellPos, u8)>,
    ime_preedit: Option<String>,
    last_ime_cursor: Option<(u16, u16)>,
    osc52: Osc52Scanner,
    copy_on_select: bool,
    search_open: bool,
    search_query: String,
    search_matches: Vec<SearchMatch>,
    search_active_idx: usize,
    snippets_open: bool,
    snippets: Vec<TerminalSnippet>,
    new_shell_menu_open: bool,
    new_btn_rect: Option<(u32, u32, u32, u32)>,
    floating_hits: Vec<HeaderButtonHit>,
    pub dirty: bool,
}

impl EmbeddedTerminal {
    pub fn new(spec: TerminalLaunchSpec, label_index: u32) -> Self {
        let cols = spec.initial_cols.clamp(20, 400);
        let rows = spec.initial_rows.clamp(5, 200);
        let parser = VtParser::new(rows, cols, SCROLLBACK_LIMIT);
        Self {
            terminal_id: spec.terminal_id,
            session_id: spec.session_id,
            label_index,
            active_shell: spec.active_shell,
            available_shells: spec.available_shells,
            os_name: spec.os_name,
            elevated_tag: spec.elevated_tag,
            exited_status: None,
            tx_to_net: spec.tx_to_net,
            parser,
            cell_w: 9,
            cell_h: 18,
            header_h: 34,
            pad_x: 10,
            pad_y: 8,
            cols,
            rows,
            scrollback_offset: 0,
            scrollback_len: 0,
            scrollbar_track: None,
            scrollbar_thumb: None,
            dragging_scrollbar: false,
            scrollbar_drag_grab_y: 0.0,
            scrollbar_hovered: false,
            cursor_pos_canvas: None,
            header_hits: Vec::new(),
            selecting: false,
            sel_anchor: None,
            sel_end: None,
            last_click: None,
            ime_preedit: None,
            last_ime_cursor: None,
            osc52: Osc52Scanner::new(),
            copy_on_select: true,
            search_open: false,
            search_query: String::new(),
            search_matches: Vec::new(),
            search_active_idx: 0,
            snippets_open: false,
            snippets: TerminalSnippetStore::load_or_default().snippets,
            new_shell_menu_open: false,
            new_btn_rect: None,
            floating_hits: Vec::new(),
            dirty: true,
        }
    }

    pub fn is_dragging_scrollbar(&self) -> bool {
        self.dragging_scrollbar
    }

    pub fn is_selecting(&self) -> bool {
        self.selecting
    }

    pub fn is_over_scrollbar(&self, cx: f64, cy: f64) -> bool {
        let Some((hx, ty, hw, th)) = self.scrollbar_track else {
            return false;
        };
        cx >= f64::from(hx)
            && cx <= f64::from(hx + hw)
            && cy >= f64::from(ty)
            && cy <= f64::from(ty + th)
    }

    fn refresh_scrollback_len(&mut self) {
        if self.parser.screen().alternate_screen() {
            self.scrollback_len = 0;
            self.scrollback_offset = 0;
            return;
        }
        let saved = self.scrollback_offset;
        self.parser.set_scrollback(SCROLLBACK_LIMIT);
        let max_sb = self.parser.screen().scrollback();
        self.scrollback_len = max_sb;
        let clamped = saved.min(max_sb);
        self.parser.set_scrollback(clamped);
        self.scrollback_offset = self.parser.screen().scrollback();
    }

    pub fn summary(&self, is_active: bool) -> TerminalTabInfo {
        let osc = self.parser.screen().title().trim();
        let subtitle = if let Some(ref ex) = self.exited_status {
            format!("{} · {ex}", self.active_shell)
        } else if !osc.is_empty() {
            format!("{} · {osc}", self.active_shell)
        } else if let Some(ref tag) = self.elevated_tag {
            format!("{} · {} [{tag}]", self.active_shell, self.os_name)
        } else {
            format!("{} · {}", self.active_shell, self.os_name)
        };
        TerminalTabInfo {
            terminal_id: self.terminal_id,
            title: format!("终端 {}", self.label_index),
            active_shell: self.active_shell.clone(),
            subtitle,
            exited: self.exited_status.is_some(),
            is_active,
        }
    }

    /// Returns `(title_changed, osc52_clipboard_text)` after feeding PTY bytes into VT100 + OSC 52.
    pub fn push_output(&mut self, bytes: &[u8]) -> (bool, Option<String>) {
        let osc52_text = self.osc52.feed(bytes);
        let prev_title = self.parser.screen().title().to_string();
        self.parser.process(bytes);
        self.refresh_scrollback_len();
        if self.search_open && !self.search_query.is_empty() {
            self.recompute_search_matches(false);
        }
        self.dirty = true;
        (self.parser.screen().title() != prev_title, osc52_text)
    }

    fn recompute_search_matches(&mut self, jump_to_first: bool) {
        self.search_matches.clear();
        let needle = self.search_query.trim().to_lowercase();
        if needle.is_empty() {
            self.search_active_idx = 0;
            return;
        }
        let saved_sb = self.scrollback_offset;
        let max_sb = self.scrollback_len.min(SCROLLBACK_LIMIT);
        let page = usize::from(self.rows).max(1);
        let mut off = 0usize;
        loop {
            self.parser.set_scrollback(off);
            let actual_off = self.parser.screen().scrollback();
            let screen = self.parser.screen();
            let mut row_buf = String::with_capacity(usize::from(self.cols));
            for r in 0..self.rows {
                row_buf.clear();
                for c in 0..self.cols {
                    if let Some(cell) = screen.cell(r, c) {
                        if cell.has_contents() {
                            row_buf.push_str(&cell.contents());
                        } else {
                            row_buf.push(' ');
                        }
                    } else {
                        row_buf.push(' ');
                    }
                }
                for (sc, ec) in find_matches_in_row(&row_buf, &needle) {
                    self.search_matches.push(SearchMatch {
                        scrollback_offset: actual_off,
                        row: r,
                        start_col: sc,
                        end_col: ec,
                    });
                    if self.search_matches.len() >= 512 {
                        break;
                    }
                }
                if self.search_matches.len() >= 512 {
                    break;
                }
            }
            if self.search_matches.len() >= 512 || actual_off >= max_sb || max_sb == 0 {
                break;
            }
            off = actual_off.saturating_add(page).min(max_sb);
            if off == actual_off {
                break;
            }
        }
        self.parser.set_scrollback(saved_sb);
        self.scrollback_offset = self.parser.screen().scrollback();
        if self.search_matches.is_empty() {
            self.search_active_idx = 0;
        } else if jump_to_first {
            self.search_active_idx = 0;
            let target_sb = self.search_matches[0].scrollback_offset;
            self.set_scrollback_clamped(target_sb);
        } else if self.search_active_idx >= self.search_matches.len() {
            self.search_active_idx = self.search_matches.len() - 1;
        }
    }

    fn step_search_match(&mut self, delta: i32) {
        if self.search_matches.is_empty() {
            return;
        }
        let len = self.search_matches.len() as isize;
        let next = (self.search_active_idx as isize + delta as isize).rem_euclid(len) as usize;
        self.search_active_idx = next;
        let target_sb = self.search_matches[next].scrollback_offset;
        self.set_scrollback_clamped(target_sb);
        self.dirty = true;
    }

    /// Resolves the human-readable display label of the currently active shell (read-only badge).
    fn current_shell_display_label(&self) -> String {
        if let Some((_, lbl)) = self.available_shells.iter().find(|(id, lbl)| {
            self.active_shell.eq_ignore_ascii_case(lbl)
                || self.active_shell.eq_ignore_ascii_case(id)
        }) {
            return lbl.clone();
        }
        self.active_shell.clone()
    }

    pub fn on_exited(&mut self, code: i32) {
        let msg = format!(
            "\r\n\x1b[90m[远程终端会话已结束，退出码: {code} — 点击右上角「+ 新建」可打开新终端]\x1b[0m\r\n"
        );
        self.parser.process(msg.as_bytes());
        self.refresh_scrollback_len();
        self.exited_status = Some(format!("已退出 ({code})"));
        self.dirty = true;
    }

    pub fn on_error(&mut self, err: &str) {
        let msg = format!("\r\n\x1b[91m[连接中断: {err}]\x1b[0m\r\n");
        self.parser.process(msg.as_bytes());
        self.refresh_scrollback_len();
        self.exited_status = Some("已断开".into());
        self.dirty = true;
    }

    pub fn on_blur(&mut self) {
        self.selecting = false;
        self.dragging_scrollbar = false;
        self.scrollbar_hovered = false;
        self.ime_preedit = None;
        self.snippets_open = false;
        self.new_shell_menu_open = false;
        self.dirty = true;
    }

    pub fn close_remote(&self) {
        let _ = self.tx_to_net.send(TerminalOutbound::Close);
    }

    fn px_to_cell(&self, x: f64, y: f64) -> Option<CellPos> {
        let ux = x.max(0.0) as u32;
        let uy = y.max(0.0) as u32;
        if uy < self.header_h + self.pad_y {
            return None;
        }
        let rel_x = ux.saturating_sub(self.pad_x);
        let rel_y = uy.saturating_sub(self.header_h + self.pad_y);
        let col = (rel_x / self.cell_w.max(1)).min(u32::from(self.cols.saturating_sub(1))) as u16;
        let row = (rel_y / self.cell_h.max(1)).min(u32::from(self.rows.saturating_sub(1))) as u16;
        Some(CellPos { row, col })
    }

    fn normalized_selection(&self) -> Option<(CellPos, CellPos)> {
        let (a, b) = (self.sel_anchor?, self.sel_end?);
        if (a.row, a.col) <= (b.row, b.col) {
            Some((a, b))
        } else {
            Some((b, a))
        }
    }

    fn copy_selection_to_clipboard(&mut self) -> bool {
        let Some((s, e)) = self.normalized_selection() else {
            return false;
        };
        let end_col = e.col.saturating_add(1).min(self.cols);
        let text = self
            .parser
            .screen()
            .contents_between(s.row, s.col, e.row, end_col);
        if text.is_empty() {
            return false;
        }
        write_local_clipboard_text(&text);
        self.sel_anchor = None;
        self.sel_end = None;
        self.dirty = true;
        true
    }

    fn paste_clipboard_to_pty(&mut self) {
        let Some(raw) = read_local_clipboard_text() else {
            return;
        };
        self.snap_to_live_bottom();
        let normalized = raw.replace("\r\n", "\r").replace('\n', "\r");
        let bytes = if self.parser.screen().bracketed_paste() {
            let mut v = Vec::with_capacity(normalized.len() + 12);
            v.extend_from_slice(b"\x1b[200~");
            v.extend_from_slice(normalized.as_bytes());
            v.extend_from_slice(b"\x1b[201~");
            v
        } else {
            normalized.into_bytes()
        };
        let _ = self.tx_to_net.send(TerminalOutbound::Data(bytes));
    }

    fn snap_to_live_bottom(&mut self) {
        if self.scrollback_offset != 0 {
            self.scrollback_offset = 0;
            self.parser.set_scrollback(0);
            self.dirty = true;
        }
        if self.sel_anchor.is_some() {
            self.sel_anchor = None;
            self.sel_end = None;
            self.dirty = true;
        }
    }

    fn set_scrollback_clamped(&mut self, next: usize) {
        let clamped = next.min(SCROLLBACK_LIMIT);
        self.parser.set_scrollback(clamped);
        let actual = self.parser.screen().scrollback();
        if actual != self.scrollback_offset {
            self.scrollback_offset = actual;
            self.dirty = true;
        }
    }

    fn apply_scrollbar_thumb_top(&mut self, thumb_top: f64) {
        let (Some((_, ty, _, th)), Some((_, thumb_h))) =
            (self.scrollbar_track, self.scrollbar_thumb)
        else {
            return;
        };
        let next = scrollbar_offset_from_thumb_y(thumb_top, ty, th, thumb_h, self.scrollback_len);
        self.set_scrollback_clamped(next);
    }

    fn send_sgr_mouse(&self, btn_code: u8, cell: CellPos, pressed: bool) {
        let suffix = if pressed { 'M' } else { 'm' };
        let seq = format!(
            "\x1b[<{};{};{}{}",
            btn_code,
            cell.col + 1,
            cell.row + 1,
            suffix
        );
        let _ = self.tx_to_net.send(TerminalOutbound::Data(seq.into_bytes()));
    }

    fn find_header_hit(&self, x: u32, y: u32) -> Option<HeaderAction> {
        self.floating_hits
            .iter()
            .rev()
            .chain(self.header_hits.iter())
            .find(|h| x >= h.x && x < h.x + h.w && y >= h.y && y < h.y + h.h)
            .map(|h| h.action.clone())
    }

    fn handle_header_action(&mut self, action: HeaderAction) -> TerminalUiOutcome {
        match action {
            HeaderAction::ToggleSearch => {
                self.search_open = !self.search_open;
                self.snippets_open = false;
                self.new_shell_menu_open = false;
                if self.search_open {
                    self.recompute_search_matches(true);
                } else {
                    self.search_matches.clear();
                }
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            HeaderAction::CloseSearch => {
                self.search_open = false;
                self.search_matches.clear();
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            HeaderAction::SearchStep(delta) => {
                self.step_search_match(delta);
                TerminalUiOutcome::Redraw
            }
            HeaderAction::ToggleSnippets => {
                self.snippets_open = !self.snippets_open;
                if self.snippets_open {
                    self.search_open = false;
                    self.new_shell_menu_open = false;
                }
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            HeaderAction::RunSnippet(cmd) => {
                self.snippets_open = false;
                self.snap_to_live_bottom();
                let mut payload = cmd.into_bytes();
                payload.push(b'\r');
                let _ = self.tx_to_net.send(TerminalOutbound::Data(payload));
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            HeaderAction::ToggleCopyOnSelect => {
                self.copy_on_select = !self.copy_on_select;
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            HeaderAction::ToggleRestyleMode => TerminalUiOutcome::ToggleRestyleMode,
            HeaderAction::OpenFontSettings => {
                self.new_shell_menu_open = false;
                self.snippets_open = false;
                TerminalUiOutcome::ToggleFontPopover
            }
            HeaderAction::ClearScreen => {
                self.new_shell_menu_open = false;
                self.snippets_open = false;
                self.snap_to_live_bottom();
                self.parser.process(b"\x1b[2J\x1b[3J\x1b[H");
                self.refresh_scrollback_len();
                let _ = self.tx_to_net.send(TerminalOutbound::Data(vec![0x0C]));
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            HeaderAction::ToggleNewShellMenu => {
                self.new_shell_menu_open = !self.new_shell_menu_open;
                if self.new_shell_menu_open {
                    self.search_open = false;
                    self.snippets_open = false;
                }
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            HeaderAction::OpenNewTerminalWithShell(shell) => {
                self.new_shell_menu_open = false;
                self.dirty = true;
                let _ = self.tx_to_net.send(TerminalOutbound::OpenNewWindow {
                    shell,
                    cols: self.cols,
                    rows: self.rows,
                });
                TerminalUiOutcome::Redraw
            }
            HeaderAction::CloseTerminal => {
                self.close_remote();
                TerminalUiOutcome::CloseThis
            }
            HeaderAction::BackToDesktop => TerminalUiOutcome::BackToDesktop,
        }
    }

    pub fn handle_ime(&mut self, ime: Ime) -> TerminalUiOutcome {
        match ime {
            Ime::Enabled => TerminalUiOutcome::None,
            Ime::Preedit(text, _) => {
                self.ime_preedit = if text.is_empty() { None } else { Some(text) };
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            Ime::Commit(text) => {
                self.ime_preedit = None;
                if !text.is_empty() {
                    self.snap_to_live_bottom();
                    let _ = self
                        .tx_to_net
                        .send(TerminalOutbound::Data(text.into_bytes()));
                }
                self.dirty = true;
                TerminalUiOutcome::Redraw
            }
            Ime::Disabled => {
                if self.ime_preedit.take().is_some() {
                    self.dirty = true;
                    TerminalUiOutcome::Redraw
                } else {
                    TerminalUiOutcome::None
                }
            }
        }
    }

    pub fn handle_keyboard(
        &mut self,
        event: &KeyEvent,
        mods: ModifiersState,
    ) -> TerminalUiOutcome {
        if (self.new_shell_menu_open || self.snippets_open)
            && event.state == ElementState::Pressed
            && matches!(event.logical_key, Key::Named(NamedKey::Escape))
        {
            self.new_shell_menu_open = false;
            self.snippets_open = false;
            self.dirty = true;
            return TerminalUiOutcome::Redraw;
        }
        if self.search_open && event.state == ElementState::Pressed {
            match &event.logical_key {
                Key::Named(NamedKey::Escape) => {
                    self.search_open = false;
                    self.search_matches.clear();
                    self.dirty = true;
                    return TerminalUiOutcome::Redraw;
                }
                Key::Named(NamedKey::Enter) => {
                    self.step_search_match(if mods.shift_key() { -1 } else { 1 });
                    return TerminalUiOutcome::Redraw;
                }
                Key::Named(NamedKey::ArrowUp) => {
                    self.step_search_match(-1);
                    return TerminalUiOutcome::Redraw;
                }
                Key::Named(NamedKey::ArrowDown) => {
                    self.step_search_match(1);
                    return TerminalUiOutcome::Redraw;
                }
                Key::Named(NamedKey::Backspace) => {
                    self.search_query.pop();
                    self.recompute_search_matches(true);
                    self.dirty = true;
                    return TerminalUiOutcome::Redraw;
                }
                _ => {
                    if !mods.control_key() && !mods.alt_key() && !mods.super_key() {
                        if let Some(txt) = event.text.as_deref() {
                            let clean: String = txt.chars().filter(|c| !c.is_control()).collect();
                            if !clean.is_empty() && self.search_query.len() < 80 {
                                self.search_query.push_str(&clean);
                                self.recompute_search_matches(true);
                                self.dirty = true;
                                return TerminalUiOutcome::Redraw;
                            }
                        }
                    }
                }
            }
        }
        let screen = self.parser.screen();
        let action = encode_terminal_key_event(
            event,
            mods,
            screen.application_cursor(),
            screen.alternate_screen(),
            self.normalized_selection().is_some(),
        );
        match action {
            TerminalKeyAction::Bytes(bytes) => {
                self.snap_to_live_bottom();
                let _ = self.tx_to_net.send(TerminalOutbound::Data(bytes));
            }
            TerminalKeyAction::CopySelection => {
                let _ = self.copy_selection_to_clipboard();
            }
            TerminalKeyAction::PasteClipboard => {
                self.paste_clipboard_to_pty();
            }
            TerminalKeyAction::SelectAll => {
                self.sel_anchor = Some(CellPos { row: 0, col: 0 });
                self.sel_end = Some(CellPos {
                    row: self.rows.saturating_sub(1),
                    col: self.cols.saturating_sub(1),
                });
                self.dirty = true;
            }
            TerminalKeyAction::ZoomDelta(d) => return TerminalUiOutcome::ZoomDelta(d),
            TerminalKeyAction::ScrollPage(dir) => {
                let step = usize::from(self.rows.saturating_sub(2).max(1));
                let next = if dir > 0 {
                    self.scrollback_offset.saturating_add(step)
                } else {
                    self.scrollback_offset.saturating_sub(step)
                };
                self.set_scrollback_clamped(next);
            }
            TerminalKeyAction::ScrollTop => self.set_scrollback_clamped(SCROLLBACK_LIMIT),
            TerminalKeyAction::ScrollBottom => self.set_scrollback_clamped(0),
            TerminalKeyAction::ClearScreen => {
                self.snap_to_live_bottom();
                self.parser.process(b"\x1b[2J\x1b[3J\x1b[H");
                self.refresh_scrollback_len();
                let _ = self.tx_to_net.send(TerminalOutbound::Data(vec![0x0C]));
                self.dirty = true;
            }
            TerminalKeyAction::OpenSearch => {
                self.search_open = true;
                self.snippets_open = false;
                self.new_shell_menu_open = false;
                self.recompute_search_matches(true);
                self.dirty = true;
            }
            TerminalKeyAction::OpenNewTerminal => {
                let _ = self.tx_to_net.send(TerminalOutbound::OpenNewWindow {
                    shell: None,
                    cols: self.cols,
                    rows: self.rows,
                });
            }
            TerminalKeyAction::CloseWindow => {
                self.close_remote();
                return TerminalUiOutcome::CloseThis;
            }
            TerminalKeyAction::None => {}
        }
        if self.dirty {
            TerminalUiOutcome::Redraw
        } else {
            TerminalUiOutcome::None
        }
    }

    pub fn handle_cursor_moved(
        &mut self,
        cx: f64,
        cy: f64,
        mods: ModifiersState,
    ) -> (TerminalUiOutcome, CursorIcon) {
        let prev_in_header = self
            .cursor_pos_canvas
            .is_some_and(|(_, py)| (py.max(0.0) as u32) < self.header_h);
        self.cursor_pos_canvas = Some((cx, cy));

        if self.dragging_scrollbar {
            let thumb_top = cy - self.scrollbar_drag_grab_y;
            self.apply_scrollbar_thumb_top(thumb_top);
            let out = if self.dirty {
                TerminalUiOutcome::Redraw
            } else {
                TerminalUiOutcome::None
            };
            return (out, CursorIcon::Grabbing);
        }

        let in_header = (cy.max(0.0) as u32) < self.header_h;
        let ux = cx.max(0.0) as u32;
        let uy = cy.max(0.0) as u32;
        let over_floating = !in_header
            && (self.new_shell_menu_open || self.snippets_open || self.search_open)
            && self
                .floating_hits
                .iter()
                .any(|h| ux >= h.x && ux < h.x + h.w && uy >= h.y && uy < h.y + h.h);
        let over_sb = !in_header && !over_floating && self.is_over_scrollbar(cx, cy);
        if over_sb != self.scrollbar_hovered {
            self.scrollbar_hovered = over_sb;
            self.dirty = true;
        }
        let icon = if in_header {
            let over_btn = self.find_header_hit(ux, uy).is_some();
            self.dirty = true;
            if over_btn {
                CursorIcon::Pointer
            } else {
                CursorIcon::Default
            }
        } else if over_floating {
            self.dirty = true;
            CursorIcon::Pointer
        } else if over_sb && !self.selecting {
            if prev_in_header || self.new_shell_menu_open || self.snippets_open {
                self.dirty = true;
            }
            CursorIcon::Default
        } else {
            if prev_in_header || self.new_shell_menu_open || self.snippets_open {
                self.dirty = true;
            }
            if self.selecting {
                if let Some(cell) = self.px_to_cell(cx, cy) {
                    if self.sel_end != Some(cell) {
                        self.sel_end = Some(cell);
                        self.dirty = true;
                    }
                }
            } else if !mods.shift_key()
                && matches!(
                    self.parser.screen().mouse_protocol_mode(),
                    MouseProtocolMode::AnyMotion
                )
            {
                if let Some(cell) = self.px_to_cell(cx, cy) {
                    self.send_sgr_mouse(35, cell, true);
                }
            }
            CursorIcon::Text
        };
        let out = if self.dirty {
            TerminalUiOutcome::Redraw
        } else {
            TerminalUiOutcome::None
        };
        (out, icon)
    }

    pub fn handle_mouse_input(
        &mut self,
        state: ElementState,
        button: MouseButton,
        cx: f64,
        cy: f64,
        mods: ModifiersState,
    ) -> TerminalUiOutcome {
        self.cursor_pos_canvas = Some((cx, cy));
        if button == MouseButton::Left && state == ElementState::Released && self.dragging_scrollbar
        {
            self.dragging_scrollbar = false;
            self.dirty = true;
            return TerminalUiOutcome::Redraw;
        }
        if (cy.max(0.0) as u32) < self.header_h {
            if button == MouseButton::Left && state == ElementState::Pressed {
                if let Some(action) =
                    self.find_header_hit(cx.max(0.0) as u32, cy.max(0.0) as u32)
                {
                    return self.handle_header_action(action);
                }
            } else if button == MouseButton::Left
                && state == ElementState::Released
                && self.selecting
            {
                self.selecting = false;
                if self.sel_anchor == self.sel_end {
                    self.sel_anchor = None;
                    self.sel_end = None;
                    self.dirty = true;
                    return TerminalUiOutcome::Redraw;
                }
            }
            return TerminalUiOutcome::None;
        }

        // Floating in-terminal popovers (search bar / command snippets) intercept clicks before canvas
        if button == MouseButton::Left && state == ElementState::Pressed {
            if let Some(action) = self
                .floating_hits
                .iter()
                .rev()
                .find(|h| {
                    let x = cx.max(0.0) as u32;
                    let y = cy.max(0.0) as u32;
                    x >= h.x && x < h.x + h.w && y >= h.y && y < h.y + h.h
                })
                .map(|h| h.action.clone())
            {
                return self.handle_header_action(action);
            }
            if self.snippets_open || self.new_shell_menu_open {
                self.snippets_open = false;
                self.new_shell_menu_open = false;
                self.dirty = true;
                return TerminalUiOutcome::Redraw;
            }
        }

        // Right-edge draggable scrollbar takes priority over text selection & TUI mouse forwarding.
        if button == MouseButton::Left
            && state == ElementState::Pressed
            && self.is_over_scrollbar(cx, cy)
        {
            self.dragging_scrollbar = true;
            self.selecting = false;
            self.scrollbar_hovered = true;
            if let Some((thumb_y, thumb_h)) = self.scrollbar_thumb {
                if cy >= f64::from(thumb_y) && cy <= f64::from(thumb_y + thumb_h) {
                    self.scrollbar_drag_grab_y = cy - f64::from(thumb_y);
                } else {
                    self.scrollbar_drag_grab_y = f64::from(thumb_h) * 0.5;
                    self.apply_scrollbar_thumb_top(cy - self.scrollbar_drag_grab_y);
                }
            }
            self.dirty = true;
            return TerminalUiOutcome::Redraw;
        }

        let mouse_mode = self.parser.screen().mouse_protocol_mode();
        let forward_tui_mouse = mouse_mode != MouseProtocolMode::None && !mods.shift_key();
        if forward_tui_mouse {
            if let Some(cell) = self.px_to_cell(cx, cy) {
                let code = match button {
                    MouseButton::Left => Some(0u8),
                    MouseButton::Middle => Some(1),
                    MouseButton::Right => Some(2),
                    _ => None,
                };
                if let Some(btn) = code {
                    let pressed = state == ElementState::Pressed;
                    if pressed || mouse_mode != MouseProtocolMode::Press {
                        self.send_sgr_mouse(btn, cell, pressed);
                    }
                }
            }
            return TerminalUiOutcome::None;
        }

        match (button, state) {
            (MouseButton::Left, ElementState::Pressed) => {
                if let Some(cell) = self.px_to_cell(cx, cy) {
                    let click_count = match self.last_click {
                        Some((at, prev_cell, n))
                            if at.elapsed().as_millis() <= 420 && prev_cell == cell =>
                        {
                            (n % 3) + 1
                        }
                        _ => 1,
                    };
                    self.last_click = Some((Instant::now(), cell, click_count));
                    if click_count == 2 {
                        self.select_word_at(cell);
                        self.selecting = false;
                        if self.copy_on_select {
                            let _ = self.copy_selection_to_clipboard();
                        }
                    } else if click_count == 3 {
                        self.sel_anchor = Some(CellPos {
                            row: cell.row,
                            col: 0,
                        });
                        self.sel_end = Some(CellPos {
                            row: cell.row,
                            col: self.cols.saturating_sub(1),
                        });
                        self.selecting = false;
                        if self.copy_on_select {
                            let _ = self.copy_selection_to_clipboard();
                        }
                    } else {
                        self.selecting = true;
                        self.sel_anchor = Some(cell);
                        self.sel_end = Some(cell);
                    }
                    self.dirty = true;
                }
            }
            (MouseButton::Left, ElementState::Released) => {
                if self.selecting {
                    self.selecting = false;
                    if self.sel_anchor == self.sel_end {
                        self.sel_anchor = None;
                        self.sel_end = None;
                        self.dirty = true;
                    } else if self.copy_on_select {
                        let _ = self.copy_selection_to_clipboard();
                    }
                }
            }
            (MouseButton::Right, ElementState::Pressed) => {
                if !self.copy_selection_to_clipboard() {
                    self.paste_clipboard_to_pty();
                }
            }
            (MouseButton::Middle, ElementState::Pressed) => {
                self.paste_clipboard_to_pty();
            }
            _ => {}
        }

        if self.dirty {
            TerminalUiOutcome::Redraw
        } else {
            TerminalUiOutcome::None
        }
    }

    pub fn handle_mouse_wheel(
        &mut self,
        delta: MouseScrollDelta,
        mods: ModifiersState,
    ) -> TerminalUiOutcome {
        let lines: i32 = match delta {
            MouseScrollDelta::LineDelta(_, ly) => (ly * 3.0).round() as i32,
            MouseScrollDelta::PixelDelta(px) => (px.y / 18.0).round() as i32,
        };
        if lines == 0 {
            return TerminalUiOutcome::None;
        }
        let screen = self.parser.screen();
        if screen.mouse_protocol_mode() != MouseProtocolMode::None && !mods.shift_key() {
            if let Some((cx, cy)) = self.cursor_pos_canvas {
                if let Some(cell) = self.px_to_cell(cx, cy) {
                    let btn = if lines > 0 { 64 } else { 65 };
                    for _ in 0..lines.unsigned_abs().clamp(1, 5) {
                        self.send_sgr_mouse(btn, cell, true);
                    }
                }
            }
        } else if screen.alternate_screen() {
            let key_byte = if lines > 0 { b'A' } else { b'B' };
            let seq = encode_cursor_key(key_byte, screen.application_cursor(), 0);
            let mut batch = Vec::new();
            for _ in 0..lines.unsigned_abs().clamp(1, 4) {
                batch.extend_from_slice(&seq);
            }
            let _ = self.tx_to_net.send(TerminalOutbound::Data(batch));
        } else {
            let next = if lines > 0 {
                self.scrollback_offset.saturating_add(lines as usize)
            } else {
                self.scrollback_offset
                    .saturating_sub(lines.unsigned_abs() as usize)
            };
            self.set_scrollback_clamped(next);
        }
        if self.dirty {
            TerminalUiOutcome::Redraw
        } else {
            TerminalUiOutcome::None
        }
    }

    fn select_word_at(&mut self, cell: CellPos) {
        let is_word = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '~'))
        };
        let screen = self.parser.screen();
        let mut start = cell.col;
        while start > 0 {
            if let Some(c) = screen.cell(cell.row, start - 1) {
                if is_word(&c.contents()) {
                    start -= 1;
                    continue;
                }
            }
            break;
        }
        let mut end = cell.col;
        while end + 1 < self.cols {
            if let Some(c) = screen.cell(cell.row, end + 1) {
                if is_word(&c.contents()) {
                    end += 1;
                    continue;
                }
            }
            break;
        }
        self.sel_anchor = Some(CellPos {
            row: cell.row,
            col: start,
        });
        self.sel_end = Some(CellPos {
            row: cell.row,
            col: end,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn rasterize_into(
        &mut self,
        pixels: &mut [u8],
        atlas: &mut glyph_backend::MonoFontAtlas,
        w: u32,
        h: u32,
        s: f32,
        font_px: u16,
        font_size_logical: u16,
        restyle_theme: bool,
        top_px: u32,
        focused: bool,
        window: &Window,
    ) {
        let ui_px = (12.0 * s).round().clamp(11.0, 28.0) as u16;

        // 1. Fast row-memcpy terminal canvas background fill
        fill_bg_fast(pixels, w, h, TERM_BG);

        // 2. Dark sub-header bar (status dot + terminal # + OS + Shell switcher pills + quick actions)
        let header_h = self.header_h.min(h);
        fill_rect(pixels, w, h, 0, 0, w, header_h, HEADER_BG);
        if header_h > 0 {
            fill_rect(pixels, w, h, 0, header_h - 1, w, 1, HEADER_DIVIDER);
        }
        self.header_hits.clear();
        let hover_px = self
            .cursor_pos_canvas
            .map(|(x, y)| (x.max(0.0) as u32, y.max(0.0) as u32));
        let pad = (10.0 * s).round() as u32;
        let pill_h = ((22.0 * s).round() as u32).min(header_h.saturating_sub(6));
        let pill_y = header_h.saturating_sub(pill_h) / 2;
        let gap = (6.0 * s).round() as u32;

        // Right-side controls: `cols×rows`, `关闭`, `← 桌面`, `+ 新建`, `清屏`, `A+`, `A-`
        let mut rx = w.saturating_sub(pad);
        let dim_txt = if self.scrollback_offset > 0 {
            format!("↑{} · {}×{}", self.scrollback_offset, self.cols, self.rows)
        } else {
            format!("{}×{}", self.cols, self.rows)
        };
        let dim_g = atlas.get_ui_label(&dim_txt, ui_px, false).clone();
        if rx > dim_g.w + (260.0 * s).round() as u32 {
            rx = rx.saturating_sub(dim_g.w);
            blit_glyph(
                pixels,
                w,
                h,
                rx,
                header_h.saturating_sub(dim_g.h) / 2,
                &dim_g,
                PILL_MUTED,
            );
            rx = rx.saturating_sub(gap + (4.0 * s).round() as u32);
        }

        let font_btn_lbl = format!("Aa 字体 {font_size_logical}");
        let restyle_lbl = if restyle_theme {
            "极速重绘"
        } else {
            "原生样式"
        };
        self.floating_hits.clear();
        self.new_btn_rect = None;
        let right_actions: [(&str, HeaderAction, bool, bool); 8] = [
            ("关闭", HeaderAction::CloseTerminal, true, false),
            ("返回桌面", HeaderAction::BackToDesktop, false, false),
            (
                "+ 新建 ▾",
                HeaderAction::ToggleNewShellMenu,
                false,
                self.new_shell_menu_open,
            ),
            ("清屏", HeaderAction::ClearScreen, false, false),
            ("片段", HeaderAction::ToggleSnippets, false, self.snippets_open),
            ("搜索", HeaderAction::ToggleSearch, false, self.search_open),
            (&font_btn_lbl, HeaderAction::OpenFontSettings, false, false),
            (restyle_lbl, HeaderAction::ToggleRestyleMode, false, restyle_theme),
        ];
        for (lbl, act, is_danger, is_accent) in right_actions {
            let g = atlas.get_ui_label(lbl, ui_px, is_accent);
            let gw = g.w;
            let gh = g.h;
            let bw = gw + (14.0 * s).round() as u32;
            if rx < bw + (140.0 * s).round() as u32 {
                break;
            }
            let bx = rx - bw;
            if matches!(act, HeaderAction::ToggleNewShellMenu) {
                self.new_btn_rect = Some((bx, pill_y, bw, pill_h));
            }
            let hov = hover_px
                .is_some_and(|(hx, hy)| hx >= bx && hx < bx + bw && hy >= pill_y && hy < pill_y + pill_h);
            let bg = if hov {
                if is_danger {
                    PILL_DANGER_HOV
                } else if is_accent {
                    PILL_ACTIVE_BG
                } else {
                    PILL_HOV
                }
            } else if is_accent {
                [49, 52, 92, 255]
            } else {
                PILL_BG
            };
            fill_rect(pixels, w, h, bx, pill_y, bw, pill_h, bg);
            blit_glyph(
                pixels,
                w,
                h,
                bx + bw.saturating_sub(gw) / 2,
                pill_y + pill_h.saturating_sub(gh) / 2,
                g,
                if hov || is_accent { [255, 255, 255, 255] } else { PILL_TEXT },
            );
            self.header_hits.push(HeaderButtonHit {
                x: bx,
                y: pill_y,
                w: bw,
                h: pill_h,
                action: act,
            });
            rx = bx.saturating_sub(gap);
        }

        // Left-side sub-header: live status dot + `终端 N · OS` + elevated tag + Shell switcher pills
        let mut lx = pad;
        let dot_sz = (8.0 * s).round().max(6.0) as u32;
        let dot_col = if self.exited_status.is_some() {
            [245, 158, 11, 255]
        } else {
            [16, 185, 129, 255]
        };
        fill_rect(
            pixels,
            w,
            h,
            lx,
            header_h.saturating_sub(dot_sz) / 2,
            dot_sz,
            dot_sz,
            dot_col,
        );
        lx += dot_sz + (8.0 * s).round() as u32;

        let head_lbl = if let Some(ref ex) = self.exited_status {
            format!("终端 {} · {} ({ex})", self.label_index, self.os_name)
        } else {
            format!("终端 {} · {}", self.label_index, self.os_name)
        };
        let head_g = atlas.get_ui_label(&head_lbl, ui_px, true).clone();
        let max_head_w = rx.saturating_sub(lx + (12.0 * s).round() as u32);
        if max_head_w > 24 {
            blit_glyph_clipped(
                pixels,
                w,
                h,
                lx,
                header_h.saturating_sub(head_g.h) / 2,
                max_head_w,
                &head_g,
                [241, 245, 249, 255],
            );
            lx += head_g.w.min(max_head_w) + (10.0 * s).round() as u32;
        }

        if let Some(ref tag) = self.elevated_tag {
            let tg = atlas.get_ui_label(tag, ui_px, true).clone();
            let tw = tg.w + (12.0 * s).round() as u32;
            if lx + tw + gap < rx {
                fill_rect(pixels, w, h, lx, pill_y, tw, pill_h, [180, 83, 9, 220]);
                blit_glyph(
                    pixels,
                    w,
                    h,
                    lx + tw.saturating_sub(tg.w) / 2,
                    pill_y + pill_h.saturating_sub(tg.h) / 2,
                    &tg,
                    [254, 243, 199, 255],
                );
                lx += tw + gap;
            }
        }

        // Top-left displays ONLY the current shell type as a read-only indicator badge
        // (no in-place shell switching; new terminals with chosen shells are opened via `+ 新建 ▾`
        // or the top toolbar `远程终端` menu).
        let current_shell_lbl = self.current_shell_display_label();
        if !current_shell_lbl.is_empty() {
            let sg = atlas.get_ui_label(&current_shell_lbl, ui_px, true).clone();
            let sw = sg.w + (16.0 * s).round() as u32;
            if lx + sw + gap <= rx {
                fill_rect(pixels, w, h, lx, pill_y, sw, pill_h, [44, 51, 82, 255]);
                blit_glyph(
                    pixels,
                    w,
                    h,
                    lx + sw.saturating_sub(sg.w) / 2,
                    pill_y + pill_h.saturating_sub(sg.h) / 2,
                    &sg,
                    [199, 210, 254, 255],
                );
            }
        }

        // 3. Render VT100 cell grid (zero-alloc glyph borrowing + optional Viewer-side theme redraw)
        let sel = self.normalized_selection();
        let grid_x0 = self.pad_x;
        let grid_y0 = self.header_h + self.pad_y;
        let cw = self.cell_w;
        let ch = self.cell_h;
        let screen = self.parser.screen();
        let alt_screen = screen.alternate_screen();
        let apply_restyle = restyle_theme && !alt_screen;
        let cursor_pos = screen.cursor_position();
        let show_cursor = self.scrollback_offset == 0 && !screen.hide_cursor();

        // Update OS IME candidate-window anchor in full window coordinates (including `top_px`)
        if focused && self.last_ime_cursor != Some(cursor_pos) {
            self.last_ime_cursor = Some(cursor_pos);
            let cx = grid_x0 + u32::from(cursor_pos.1) * cw;
            let cy = top_px + grid_y0 + u32::from(cursor_pos.0) * ch;
            window.set_ime_cursor_area(
                PhysicalPosition::new(cx as i32, cy as i32),
                PhysicalSize::new(cw, ch),
            );
        }

        let mut row_chars: Vec<(u16, char)> = Vec::with_capacity(usize::from(self.cols));
        for r in 0..self.rows {
            let py = grid_y0 + u32::from(r) * ch;
            if py >= h {
                break;
            }
            let row_style = if apply_restyle {
                row_chars.clear();
                for c in 0..self.cols {
                    if let Some(cell) = screen.cell(r, c) {
                        if cell.is_wide_continuation() {
                            continue;
                        }
                        if cell.has_contents() {
                            let raw = cell.contents();
                            let clean = sanitize_restyled_cell_text(&raw);
                            if let Some(first_ch) = clean.chars().next() {
                                row_chars.push((c, first_ch));
                            } else {
                                row_chars.push((c, ' '));
                            }
                        } else {
                            row_chars.push((c, ' '));
                        }
                    }
                }
                classify_restyled_row(&row_chars)
            } else {
                RowSemanticStyle::Normal
            };

            for c in 0..self.cols {
                let px = grid_x0 + u32::from(c) * cw;
                if px >= w {
                    break;
                }
                let Some(cell) = screen.cell(r, c) else {
                    continue;
                };
                if cell.is_wide_continuation() {
                    continue;
                }
                let span_cols = if cell.is_wide() { 2u32 } else { 1u32 };
                let cell_span_w = cw * span_cols;
                let bold = cell.bold();
                let italic = cell.italic();
                let underline = cell.underline();
                let inverse = cell.inverse();
                let (mut fg, mut bg) = if apply_restyle {
                    let raw_fg = cell.fgcolor();
                    let styled_fg = match (row_style, raw_fg) {
                        (
                            RowSemanticStyle::Prompt {
                                host_end_col,
                                path_end_col,
                                marker_col,
                            },
                            _,
                        ) if c <= marker_col => {
                            if c < host_end_col {
                                [125, 207, 255, 255] // Cyan host/PS badge
                            } else if c < path_end_col {
                                [122, 162, 247, 255] // Indigo-Blue cwd path
                            } else {
                                [158, 206, 106, 255] // Emerald prompt chevron
                            }
                        }
                        (RowSemanticStyle::Error, VtColor::Default) => [247, 118, 142, 255],
                        (RowSemanticStyle::Warning, VtColor::Default) => [224, 175, 104, 255],
                        (RowSemanticStyle::Success, VtColor::Default) => [158, 206, 106, 255],
                        (_, other) => resolve_restyled_fg(other, bold),
                    };
                    (styled_fg, TERM_BG)
                } else {
                    (
                        resolve_vt_color(cell.fgcolor(), TERM_FG, bold),
                        resolve_vt_color(cell.bgcolor(), TERM_BG, false),
                    )
                };
                if inverse {
                    std::mem::swap(&mut fg, &mut bg);
                }
                let is_cursor = show_cursor && cursor_pos == (r, c);
                if is_cursor && focused {
                    bg = CURSOR_BG;
                    fg = CURSOR_FG;
                }
                if bg != TERM_BG {
                    fill_rect(pixels, w, h, px, py, cell_span_w, ch, bg);
                }
                if let Some((s_pos, e_pos)) = sel {
                    let cur = (r, c);
                    if cur >= (s_pos.row, s_pos.col) && cur <= (e_pos.row, e_pos.col) {
                        blend_rect(pixels, w, h, px, py, cell_span_w, ch, SEL_BG);
                    }
                }
                if self.search_open && !self.search_matches.is_empty() {
                    for (mi, m) in self.search_matches.iter().enumerate() {
                        if m.scrollback_offset == self.scrollback_offset
                            && m.row == r
                            && c >= m.start_col
                            && c <= m.end_col
                        {
                            let hl = if mi == self.search_active_idx {
                                [245, 158, 11, 200]
                            } else {
                                [234, 179, 8, 92]
                            };
                            blend_rect(pixels, w, h, px, py, cell_span_w, ch, hl);
                            break;
                        }
                    }
                }
                if is_cursor && !focused {
                    fill_rect(pixels, w, h, px, py, cell_span_w, 1, CURSOR_BG);
                    fill_rect(
                        pixels,
                        w,
                        h,
                        px,
                        py + ch.saturating_sub(1),
                        cell_span_w,
                        1,
                        CURSOR_BG,
                    );
                    fill_rect(pixels, w, h, px, py, 1, ch, CURSOR_BG);
                    fill_rect(
                        pixels,
                        w,
                        h,
                        px + cell_span_w.saturating_sub(1),
                        py,
                        1,
                        ch,
                        CURSOR_BG,
                    );
                }

                if cell.has_contents() {
                    let raw_txt = cell.contents();
                    let txt: Cow<'_, str> = if apply_restyle {
                        sanitize_restyled_cell_text(&raw_txt)
                    } else {
                        Cow::Borrowed(&raw_txt)
                    };
                    if !txt.is_empty() && txt.as_ref() != " " {
                        let wide_cjk = cell.is_wide() || txt.width() > 1;
                        let g = atlas.get_glyph(txt.as_ref(), font_px, bold, italic, wide_cjk);
                        let gx = px + cell_span_w.saturating_sub(g.w) / 2;
                        let gy = py + ch.saturating_sub(g.h) / 2;
                        blit_glyph_clipped(pixels, w, h, gx, gy, cell_span_w, g, fg);
                    }
                }
                if underline {
                    fill_rect(
                        pixels,
                        w,
                        h,
                        px,
                        py + ch.saturating_sub(2),
                        cell_span_w,
                        1,
                        fg,
                    );
                }
            }
        }

        // 4. Live IME Preedit composition overlay right at the cursor cell
        if let Some(ref preedit) = self.ime_preedit {
            let cx = grid_x0 + u32::from(cursor_pos.1) * cw;
            let cy = grid_y0 + u32::from(cursor_pos.0) * ch;
            let g = atlas.get_ui_label(preedit, font_px, false);
            let box_w = (g.w + 8).min(w.saturating_sub(cx));
            fill_rect(pixels, w, h, cx, cy, box_w, ch, [37, 45, 72, 255]);
            fill_rect(
                pixels,
                w,
                h,
                cx,
                cy + ch.saturating_sub(2),
                box_w,
                2,
                [129, 140, 248, 255],
            );
            blit_glyph_clipped(
                pixels,
                w,
                h,
                cx + 4,
                cy + ch.saturating_sub(g.h) / 2,
                box_w.saturating_sub(4),
                g,
                [248, 250, 252, 255],
            );
        }

        // 5. Right-edge interactive draggable scrollbar (visible whenever scrollback exists)
        if !alt_screen && self.scrollback_len > 0 {
            let sb_w = (8.0 * s).round().max(6.0) as u32;
            let sb_pad_r = (4.0 * s).round().max(3.0) as u32;
            let sb_x = w.saturating_sub(sb_w + sb_pad_r);
            let hit_w = (18.0 * s).round().max(16.0) as u32;
            let hit_x = w.saturating_sub(hit_w);
            let track_y = self.header_h + (4.0 * s).round() as u32;
            let track_h = h.saturating_sub(track_y + (4.0 * s).round() as u32);
            if track_h >= 24 {
                let total_lines = usize::from(self.rows) + self.scrollback_len;
                let min_thumb = (24.0 * s).round().max(20.0) as u32;
                let thumb_h = ((track_h as f64 * (f64::from(self.rows) / total_lines.max(1) as f64))
                    .round() as u32)
                    .clamp(min_thumb, track_h);
                let ratio =
                    (self.scrollback_offset as f64 / self.scrollback_len.max(1) as f64).clamp(0.0, 1.0);
                let thumb_y =
                    track_y + ((track_h.saturating_sub(thumb_h)) as f64 * (1.0 - ratio)).round() as u32;

                self.scrollbar_track = Some((hit_x, track_y, hit_w, track_h));
                self.scrollbar_thumb = Some((thumb_y, thumb_h));

                let track_col = if self.dragging_scrollbar || self.scrollbar_hovered {
                    [34, 40, 58, 235]
                } else {
                    [26, 30, 44, 185]
                };
                let thumb_col = if self.dragging_scrollbar {
                    [165, 180, 252, 255]
                } else if self.scrollbar_hovered {
                    [129, 140, 248, 245]
                } else if self.scrollback_offset > 0 {
                    [129, 140, 248, 210]
                } else {
                    [100, 114, 152, 165]
                };

                fill_rect(pixels, w, h, sb_x, track_y, sb_w, track_h, track_col);
                fill_rect(pixels, w, h, sb_x, thumb_y, sb_w, thumb_h, thumb_col);
            } else {
                self.scrollbar_track = None;
                self.scrollbar_thumb = None;
            }
        } else {
            self.scrollbar_track = None;
            self.scrollbar_thumb = None;
        }

        // 6. Floating Search Bar (`Ctrl+Shift+F`) or Command Snippets Dropdown (`片段`)
        if self.search_open {
            let bar_w = (330.0 * s).round().min(w.saturating_sub(24) as f32) as u32;
            let bar_h = (32.0 * s).round() as u32;
            let bx = w.saturating_sub(bar_w + (20.0 * s).round() as u32);
            let by = self.header_h + (8.0 * s).round() as u32;
            fill_rect(pixels, w, h, bx, by, bar_w, bar_h, [24, 28, 43, 250]);
            fill_rect(pixels, w, h, bx, by, bar_w, 1, [99, 102, 241, 200]);
            fill_rect(pixels, w, h, bx, by + bar_h.saturating_sub(1), bar_w, 1, [99, 102, 241, 200]);
            let count_txt = if self.search_query.is_empty() {
                "输入搜索".to_string()
            } else if self.search_matches.is_empty() {
                "0/0".to_string()
            } else {
                format!("{}/{}", self.search_active_idx + 1, self.search_matches.len())
            };
            let q_disp = if self.search_query.is_empty() {
                "Ctrl+Shift+F 搜索输出...".to_string()
            } else {
                format!("搜索: {}", self.search_query)
            };
            let qg = atlas.get_ui_label(&q_disp, ui_px, false).clone();
            let cg = atlas.get_ui_label(&count_txt, ui_px, false).clone();
            let btn_sz = (22.0 * s).round() as u32;
            let btn_y = by + bar_h.saturating_sub(btn_sz) / 2;
            let close_x = bx + bar_w.saturating_sub(btn_sz + 6);
            let next_x = close_x.saturating_sub(btn_sz + 4);
            let prev_x = next_x.saturating_sub(btn_sz + 4);
            let cnt_x = prev_x.saturating_sub(cg.w + 8);
            blit_glyph_clipped(
                pixels,
                w,
                h,
                bx + 8,
                by + bar_h.saturating_sub(qg.h) / 2,
                cnt_x.saturating_sub(bx + 14),
                &qg,
                if self.search_query.is_empty() { PILL_MUTED } else { TERM_FG },
            );
            blit_glyph(
                pixels,
                w,
                h,
                cnt_x,
                by + bar_h.saturating_sub(cg.h) / 2,
                &cg,
                PILL_MUTED,
            );
            for (btn_x, lbl, act) in [
                (prev_x, "↑", HeaderAction::SearchStep(-1)),
                (next_x, "↓", HeaderAction::SearchStep(1)),
                (close_x, "×", HeaderAction::CloseSearch),
            ] {
                fill_rect(pixels, w, h, btn_x, btn_y, btn_sz, btn_sz, PILL_BG);
                let bg = atlas.get_ui_label(lbl, ui_px, true);
                blit_glyph(
                    pixels,
                    w,
                    h,
                    btn_x + btn_sz.saturating_sub(bg.w) / 2,
                    btn_y + btn_sz.saturating_sub(bg.h) / 2,
                    bg,
                    PILL_TEXT,
                );
                self.floating_hits.push(HeaderButtonHit {
                    x: btn_x,
                    y: btn_y,
                    w: btn_sz,
                    h: btn_sz,
                    action: act,
                });
            }
        } else if self.snippets_open {
            let pop_w = (280.0 * s).round().min(w.saturating_sub(24) as f32) as u32;
            let row_h = (28.0 * s).round() as u32;
            let pad_p = (8.0 * s).round() as u32;
            let total_rows = self.snippets.len() + 1;
            let pop_h = pad_p * 2 + row_h * (total_rows as u32);
            let px = w.saturating_sub(pop_w + (20.0 * s).round() as u32);
            let py = self.header_h + (8.0 * s).round() as u32;
            fill_rect(pixels, w, h, px, py, pop_w, pop_h, [22, 26, 40, 252]);
            fill_rect(pixels, w, h, px, py, pop_w, 1, [99, 102, 241, 180]);
            fill_rect(pixels, w, h, px, py + pop_h.saturating_sub(1), pop_w, 1, [99, 102, 241, 180]);
            let mut ry = py + pad_p;
            let cos_lbl = if self.copy_on_select {
                "✓ 选中即自动复制（右键粘贴）"
            } else {
                "○ 选中即自动复制（右键粘贴）"
            };
            let cos_g = atlas.get_ui_label(cos_lbl, ui_px, self.copy_on_select).clone();
            fill_rect(pixels, w, h, px + pad_p, ry, pop_w - pad_p * 2, row_h - 2, [32, 38, 58, 255]);
            blit_glyph_clipped(
                pixels,
                w,
                h,
                px + pad_p + 8,
                ry + row_h.saturating_sub(cos_g.h) / 2,
                pop_w.saturating_sub(pad_p * 2 + 12),
                &cos_g,
                if self.copy_on_select { [158, 206, 106, 255] } else { PILL_MUTED },
            );
            self.floating_hits.push(HeaderButtonHit {
                x: px + pad_p,
                y: ry,
                w: pop_w.saturating_sub(pad_p * 2),
                h: row_h,
                action: HeaderAction::ToggleCopyOnSelect,
            });
            ry += row_h;

            let snaps = self.snippets.clone();
            for sn in snaps {
                let hov = hover_px.is_some_and(|(hx, hy)| {
                    hx >= px + pad_p && hx < px + pop_w - pad_p && hy >= ry && hy < ry + row_h
                });
                if hov {
                    fill_rect(pixels, w, h, px + pad_p, ry, pop_w - pad_p * 2, row_h - 2, PILL_ACTIVE_BG);
                }
                let sg = atlas.get_ui_label(&sn.label, ui_px, false).clone();
                blit_glyph_clipped(
                    pixels,
                    w,
                    h,
                    px + pad_p + 8,
                    ry + row_h.saturating_sub(sg.h) / 2,
                    pop_w.saturating_sub(pad_p * 2 + 12),
                    &sg,
                    if hov { [255, 255, 255, 255] } else { PILL_TEXT },
                );
                self.floating_hits.push(HeaderButtonHit {
                    x: px + pad_p,
                    y: ry,
                    w: pop_w.saturating_sub(pad_p * 2),
                    h: row_h,
                    action: HeaderAction::RunSnippet(sn.command),
                });
                ry += row_h;
            }
        } else if self.new_shell_menu_open {
            let shell_choices: Vec<(Option<String>, String)> = if self.available_shells.is_empty() {
                vec![(None, "默认 Shell".to_string())]
            } else {
                self.available_shells
                    .iter()
                    .map(|(id, lbl)| (Some(id.clone()), lbl.clone()))
                    .collect()
            };
            let row_h = (30.0 * s).round() as u32;
            let cap_h = (22.0 * s).round() as u32;
            let pad_p = (8.0 * s).round() as u32;
            let mut max_lbl_w = (170.0 * s).round() as u32;
            for (_, lbl) in &shell_choices {
                let row_txt = format!(">_  {lbl}");
                let g = atlas.get_ui_label(&row_txt, ui_px, false);
                max_lbl_w = max_lbl_w.max(g.w + (44.0 * s).round() as u32);
            }
            let pop_w = max_lbl_w
                .clamp((204.0 * s).round() as u32, (288.0 * s).round() as u32)
                .min(w.saturating_sub(24));
            let pop_h = pad_p * 2 + cap_h + (4.0 * s).round() as u32 + row_h * (shell_choices.len() as u32);
            let anchor_right = self
                .new_btn_rect
                .map(|(bx, _, bw, _)| bx + bw)
                .unwrap_or_else(|| w.saturating_sub((20.0 * s).round() as u32));
            let px = anchor_right
                .saturating_sub(pop_w)
                .clamp((10.0 * s).round() as u32, w.saturating_sub(pop_w + (10.0 * s).round() as u32).max(1));
            let py = self.header_h + (6.0 * s).round() as u32;

            fill_rect(pixels, w, h, px, py, pop_w, pop_h, [22, 26, 40, 252]);
            fill_rect(pixels, w, h, px, py, pop_w, 1, [99, 102, 241, 185]);
            fill_rect(pixels, w, h, px, py + pop_h.saturating_sub(1), pop_w, 1, [99, 102, 241, 185]);
            fill_rect(pixels, w, h, px, py, 1, pop_h, [99, 102, 241, 145]);
            fill_rect(pixels, w, h, px + pop_w.saturating_sub(1), py, 1, pop_h, [99, 102, 241, 145]);

            let mut ry = py + pad_p;
            let cap_g = atlas.get_ui_label("新建终端 · 选择 Shell", ui_px, false).clone();
            blit_glyph_clipped(
                pixels,
                w,
                h,
                px + pad_p + (6.0 * s).round() as u32,
                ry + cap_h.saturating_sub(cap_g.h) / 2,
                pop_w.saturating_sub(pad_p * 2 + 12),
                &cap_g,
                PILL_MUTED,
            );
            ry += cap_h + (4.0 * s).round() as u32;

            for (shell_opt, shell_lbl) in shell_choices {
                let row_x = px + pad_p;
                let row_w = pop_w.saturating_sub(pad_p * 2);
                let hov = hover_px
                    .is_some_and(|(hx, hy)| hx >= row_x && hx < row_x + row_w && hy >= ry && hy < ry + row_h);
                if hov {
                    fill_rect(pixels, w, h, row_x, ry, row_w, row_h.saturating_sub(2), PILL_ACTIVE_BG);
                } else {
                    fill_rect(pixels, w, h, row_x, ry, row_w, row_h.saturating_sub(2), [30, 35, 53, 255]);
                }
                let row_txt = format!(">_  {shell_lbl}");
                let rg = atlas.get_ui_label(&row_txt, ui_px, hov).clone();
                blit_glyph_clipped(
                    pixels,
                    w,
                    h,
                    row_x + (8.0 * s).round() as u32,
                    ry + row_h.saturating_sub(rg.h) / 2,
                    row_w.saturating_sub((16.0 * s).round() as u32),
                    &rg,
                    if hov { [255, 255, 255, 255] } else { PILL_TEXT },
                );
                self.floating_hits.push(HeaderButtonHit {
                    x: row_x,
                    y: ry,
                    w: row_w,
                    h: row_h,
                    action: HeaderAction::OpenNewTerminalWithShell(shell_opt),
                });
                ry += row_h;
            }
        }
    }
}

fn scrollbar_offset_from_thumb_y(
    thumb_top: f64,
    track_y: u32,
    track_h: u32,
    thumb_h: u32,
    scrollback_len: usize,
) -> usize {
    let travel = track_h.saturating_sub(thumb_h) as f64;
    if travel <= 0.5 || scrollback_len == 0 {
        return 0;
    }
    let frac_from_top = ((thumb_top - f64::from(track_y)) / travel).clamp(0.0, 1.0);
    ((1.0 - frac_from_top) * (scrollback_len as f64)).round() as usize
}

fn fill_rect(buf: &mut [u8], w: u32, h: u32, x: u32, y: u32, rw: u32, rh: u32, c: [u8; 4]) {
    let x1 = x.saturating_add(rw).min(w);
    let y1 = y.saturating_add(rh).min(h);
    for py in y.min(h)..y1 {
        let row = (py * w) as usize;
        for px in x.min(w)..x1 {
            let i = (row + px as usize) * 4;
            buf[i..i + 4].copy_from_slice(&c);
        }
    }
}

fn blend_rect(buf: &mut [u8], w: u32, h: u32, x: u32, y: u32, rw: u32, rh: u32, c: [u8; 4]) {
    let a = u32::from(c[3]);
    let inv = 255 - a;
    let x1 = x.saturating_add(rw).min(w);
    let y1 = y.saturating_add(rh).min(h);
    for py in y.min(h)..y1 {
        let row = (py * w) as usize;
        for px in x.min(w)..x1 {
            let i = (row + px as usize) * 4;
            buf[i] = ((u32::from(c[0]) * a + u32::from(buf[i]) * inv + 127) / 255) as u8;
            buf[i + 1] = ((u32::from(c[1]) * a + u32::from(buf[i + 1]) * inv + 127) / 255) as u8;
            buf[i + 2] = ((u32::from(c[2]) * a + u32::from(buf[i + 2]) * inv + 127) / 255) as u8;
            buf[i + 3] = 255;
        }
    }
}

fn blit_glyph(buf: &mut [u8], w: u32, h: u32, x: u32, y: u32, g: &CachedGlyph, fg: [u8; 4]) {
    blit_glyph_clipped(buf, w, h, x, y, g.w, g, fg);
}

fn blit_glyph_clipped(
    buf: &mut [u8],
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    max_w: u32,
    g: &CachedGlyph,
    fg: [u8; 4],
) {
    let draw_w = g.w.min(max_w);
    if draw_w == 0 || g.h == 0 {
        return;
    }
    let x1 = x.saturating_add(draw_w).min(w);
    let y1 = y.saturating_add(g.h).min(h);
    for py in y.min(h)..y1 {
        let gy = py - y;
        let dst_row = (py * w) as usize;
        let src_row = (gy * g.w) as usize;
        for px in x.min(w)..x1 {
            let gx = px - x;
            let cov = u32::from(g.alpha[src_row + gx as usize]);
            if cov == 0 {
                continue;
            }
            let a = (cov * u32::from(fg[3]) + 127) / 255;
            let inv = 255 - a;
            let i = (dst_row + px as usize) * 4;
            buf[i] = ((u32::from(fg[0]) * a + u32::from(buf[i]) * inv + 127) / 255) as u8;
            buf[i + 1] = ((u32::from(fg[1]) * a + u32::from(buf[i + 1]) * inv + 127) / 255) as u8;
            buf[i + 2] = ((u32::from(fg[2]) * a + u32::from(buf[i + 2]) * inv + 127) / 255) as u8;
            buf[i + 3] = 255;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_cursor_tilde_and_function_keys_accurately() {
        assert_eq!(encode_cursor_key(b'A', false, 0), b"\x1b[A");
        assert_eq!(encode_cursor_key(b'A', true, 0), b"\x1bOA");
        assert_eq!(encode_cursor_key(b'C', false, 5), b"\x1b[1;5C");
        assert_eq!(encode_cursor_key(b'D', true, 3), b"\x1b[1;3D");
        assert_eq!(encode_tilde_key(3, 0), b"\x1b[3~");
        assert_eq!(encode_tilde_key(5, 0), b"\x1b[5~");
        assert_eq!(encode_ss3_fn(b'P', 0), b"\x1bOP");
        assert_eq!(encode_ss3_fn(b'P', 2), b"\x1b[1;2P");
        assert_eq!(xterm_mod_param(false, false, false), 0);
        assert_eq!(xterm_mod_param(true, false, false), 2);
        assert_eq!(xterm_mod_param(false, true, false), 3);
        assert_eq!(xterm_mod_param(false, false, true), 5);
        assert_eq!(xterm_mod_param(true, false, true), 6);
    }

    #[test]
    fn resolves_ansi_16_256_and_truecolor_correctly() {
        assert_eq!(resolve_vt_color(VtColor::Default, TERM_FG, false), TERM_FG);
        assert_eq!(
            resolve_vt_color(VtColor::Idx(1), TERM_FG, false),
            [ANSI_16[1][0], ANSI_16[1][1], ANSI_16[1][2], 255]
        );
        assert_eq!(
            resolve_vt_color(VtColor::Idx(1), TERM_FG, true),
            [ANSI_16[9][0], ANSI_16[9][1], ANSI_16[9][2], 255]
        );
        assert_eq!(
            resolve_vt_color(VtColor::Rgb(12, 34, 56), TERM_FG, false),
            [12, 34, 56, 255]
        );
    }

    #[test]
    fn scrollbar_drag_maps_top_mid_and_bottom_precisely() {
        assert_eq!(scrollbar_offset_from_thumb_y(40.0, 40, 400, 40, 200), 200);
        assert_eq!(scrollbar_offset_from_thumb_y(400.0, 40, 400, 40, 200), 0);
        assert_eq!(scrollbar_offset_from_thumb_y(220.0, 40, 400, 40, 200), 100);
        assert_eq!(scrollbar_offset_from_thumb_y(10.0, 40, 400, 40, 200), 200);
        assert_eq!(scrollbar_offset_from_thumb_y(999.0, 40, 400, 40, 200), 0);
        assert_eq!(scrollbar_offset_from_thumb_y(100.0, 40, 400, 40, 0), 0);
    }

    #[test]
    fn restyle_sanitizes_pua_glyphs_and_classifies_prompts() {
        assert_eq!(sanitize_restyled_cell_text("\u{E0B0}").as_ref(), "›");
        assert_eq!(sanitize_restyled_cell_text("\u{E0B2}").as_ref(), "‹");
        assert_eq!(sanitize_restyled_cell_text("\u{F0123}").as_ref(), "");
        assert_eq!(sanitize_restyled_cell_text("hello").as_ref(), "hello");

        let ps_row: Vec<(u16, char)> = "PS D:\\AetherDesk> dir"
            .chars()
            .enumerate()
            .map(|(i, c)| (i as u16, c))
            .collect();
        assert!(matches!(
            classify_restyled_row(&ps_row),
            RowSemanticStyle::Prompt {
                host_end_col: 2,
                path_end_col: 16,
                marker_col: 16
            }
        ));

        let err_row: Vec<(u16, char)> = "error[E0425]: cannot find value"
            .chars()
            .enumerate()
            .map(|(i, c)| (i as u16, c))
            .collect();
        assert_eq!(classify_restyled_row(&err_row), RowSemanticStyle::Error);
    }

    #[test]
    fn header_new_shell_menu_and_readonly_shell_label() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut term = EmbeddedTerminal::new(
            TerminalLaunchSpec {
                terminal_id: 7,
                session_id: 1,
                peer_label: "WIN-HOST".into(),
                active_shell: "pwsh".into(),
                available_shells: vec![
                    ("pwsh".into(), "PowerShell 7".into()),
                    ("cmd".into(), "CMD".into()),
                    ("wsl".into(), "WSL".into()),
                ],
                os_name: "Windows".into(),
                elevated_tag: None,
                initial_cols: 100,
                initial_rows: 30,
                tx_to_net: tx,
            },
            1,
        );
        assert_eq!(term.current_shell_display_label(), "PowerShell 7");
        assert!(!term.new_shell_menu_open);

        assert_eq!(
            term.handle_header_action(HeaderAction::ToggleNewShellMenu),
            TerminalUiOutcome::Redraw
        );
        assert!(term.new_shell_menu_open);

        assert_eq!(
            term.handle_header_action(HeaderAction::OpenNewTerminalWithShell(Some("cmd".into()))),
            TerminalUiOutcome::Redraw
        );
        assert!(!term.new_shell_menu_open);
        match rx.try_recv().expect("expected OpenNewWindow outbound command") {
            TerminalOutbound::OpenNewWindow { shell, cols, rows } => {
                assert_eq!(shell.as_deref(), Some("cmd"));
                assert_eq!((cols, rows), (100, 30));
            }
            other => panic!("unexpected outbound: {other:?}"),
        }
    }
}
