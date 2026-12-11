//! Permanently docked top header bar (AetherDesk Slate-Dark Pro aesthetic with anti-aliased SDF
//! vector icons), interactive Status Details and unified Control popovers, right-side file transfer
//! drawer, and bidirectional disconnect confirmation modal rendered natively onto the wgpu swapchain.

use crate::DisplayScaleMode;
use aether_codec::StreamResolution;
use aether_proto::RemoteDirEntry;

/// Logical pixel height of the docked top header bar in windowed/maximized mode (`40 px`).
/// In fullscreen mode the top bar is hidden completely (`effective_top_bar_height_px == 0`) and
/// replaced by a compact floating control capsule in the top-right corner.
pub const TOP_BAR_LOGICAL_H: u32 = 40;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayPopover {
    StatusDetails,
    Control,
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
    MinimizeWindow,
    ToggleMaximizeWindow,
    TogglePopover(OverlayPopover),
    SelectMonitor(u8),
    ToggleVdd,
    SetVddRes(u32, u32),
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
    ToggleFiles,
    RequestDisconnect,
    ConfirmDisconnect,
    CancelDisconnect,
    FileUp,
    FileRoots,
    FileRefresh,
    FileClose,
    FileOpenDir(String),
    FilePull(String),
}

pub struct OverlayState {
    pub peer_label: String,
    pub open_popover: Option<OverlayPopover>,
    pub show_files: bool,
    pub hud_pill_text: String,
    pub hud_warn: bool,
    pub status_details: StatusDetailsSnapshot,
    pub status_pill_x: u32,
    pub control_btn_right_x: u32,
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
    pub confirm_disconnect_open: bool,
    pub reconnect_banner: Option<String>,
    pub file_status: Option<String>,
    pub file_cwd: String,
    pub file_parent: Option<String>,
    pub file_entries: Vec<RemoteDirEntry>,
    pub file_error: Option<String>,
    pub hits: Vec<HitTarget>,
    pub dirty: bool,
    pub tex_w: u32,
    pub tex_h: u32,
    pub ui_scale_q: u32,
}

impl Default for OverlayState {
    fn default() -> Self {
        Self {
            peer_label: "远程桌面".into(),
            open_popover: None,
            show_files: false,
            hud_pill_text: "连接中".into(),
            hud_warn: false,
            status_details: StatusDetailsSnapshot::default(),
            status_pill_x: 0,
            control_btn_right_x: 0,
            hover_pos: None,
            resolution: StreamResolution::Auto,
            resolution_label: "Auto".into(),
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
            confirm_disconnect_open: false,
            reconnect_banner: None,
            file_status: None,
            file_cwd: String::new(),
            file_parent: None,
            file_entries: Vec::new(),
            file_error: None,
            hits: Vec::new(),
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
}

// ============================================================================
// Smooth Anti-Aliased Text Rasterizer (Win32 GDI `Microsoft YaHei UI` + Fallback)
// ============================================================================

struct GlyphRun {
    width: u32,
    height: u32,
    alpha: Vec<u8>,
}

#[cfg(target_os = "windows")]
mod win_text {
    use super::GlyphRun;
    use std::collections::HashMap;
    use std::sync::OnceLock;

    #[repr(C)]
    struct WinSize {
        cx: i32,
        cy: i32,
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

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn SelectObject(hdc: isize, h: isize) -> isize;
        fn DeleteObject(ho: isize) -> i32;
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

    const DEFAULT_CHARSET: u32 = 1;
    const CLEARTYPE_QUALITY: u32 = 5;
    const OPAQUE_MODE: i32 = 2;

    static GAMMA_LUT: OnceLock<[u8; 1021]> = OnceLock::new();

    /// Stem-darkening sRGB coverage LUT (`powf(0.72)`) applied after 2x2 box downsampling so
    /// dark-on-light UI glyphs blended through `Rgba8UnormSrgb` look bold, crisp, and uniform.
    fn gamma_lut() -> &'static [u8; 1021] {
        GAMMA_LUT.get_or_init(|| {
            let mut lut = [0u8; 1021];
            for (i, slot) in lut.iter_mut().enumerate().skip(1) {
                let norm = (i as f32) / 1020.0;
                *slot = (norm.powf(0.72) * 255.0).round().clamp(1.0, 255.0) as u8;
            }
            lut
        })
    }

    #[inline(always)]
    fn px_lum(px: u32) -> u32 {
        let r = (px >> 16) & 0xFF;
        let g = (px >> 8) & 0xFF;
        let b = px & 0xFF;
        (r + (g << 1) + b) >> 2
    }

    pub struct TextEngine {
        hdc: isize,
        dib: isize,
        dib_bits: *mut u32,
        dib_w: u32,
        dib_h: u32,
        fonts: HashMap<(u16, bool), isize>,
        cache: HashMap<(String, u16, bool), GlyphRun>,
    }

    unsafe impl Send for TextEngine {}

    impl Default for TextEngine {
        fn default() -> Self {
            let hdc = unsafe { CreateCompatibleDC(0) };
            Self {
                hdc,
                dib: 0,
                dib_bits: std::ptr::null_mut(),
                dib_w: 0,
                dib_h: 0,
                fonts: HashMap::new(),
                cache: HashMap::with_capacity(384),
            }
        }
    }

    impl Drop for TextEngine {
        fn drop(&mut self) {
            unsafe {
                for (_, hf) in self.fonts.drain() {
                    if hf != 0 {
                        let _ = DeleteObject(hf);
                    }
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

    impl TextEngine {
        fn ensure_font(&mut self, ss_px_height: u16, bold: bool) -> isize {
            let key = (ss_px_height.max(16), bold);
            if let Some(&hf) = self.fonts.get(&key) {
                return hf;
            }
            let face: Vec<u16> = "Microsoft YaHei UI\0".encode_utf16().collect();
            // Use Semibold (600) for regular UI text and Bold (700) for active/header labels so
            // CJK + Latin glyphs never degenerate into thin washed-out hairlines.
            let weight = if bold { 700 } else { 600 };
            let hf = unsafe {
                CreateFontW(
                    -(i32::from(key.0)),
                    0,
                    0,
                    0,
                    weight,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET,
                    0,
                    0,
                    CLEARTYPE_QUALITY,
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
            let alloc_w = need_w.max(self.dib_w).max(1024).next_power_of_two().min(8192);
            let alloc_h = need_h.max(self.dib_h).max(128).next_power_of_two().min(512);
            let bmi = BitmapInfoHeader {
                bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                bi_width: alloc_w as i32,
                bi_height: -(alloc_h as i32), // top-down DIB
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

        #[inline(never)]
        pub fn shape_and_rasterize(&mut self, text: &str, px_height: u16, bold: bool) -> &GlyphRun {
            let key = (text.to_string(), px_height.max(10), bold);
            if !self.cache.contains_key(&key) {
                if self.cache.len() >= 512 {
                    self.cache.clear();
                }
                let run = self.rasterize_uncached(text, key.1, bold);
                self.cache.insert(key.clone(), run);
            }
            self.cache.get(&key).expect("cached glyph run")
        }

        #[inline(never)]
        fn rasterize_uncached(&mut self, text: &str, px_height: u16, bold: bool) -> GlyphRun {
            if text.is_empty() || self.hdc == 0 {
                return GlyphRun {
                    width: 0,
                    height: px_height as u32,
                    alpha: Vec::new(),
                };
            }
            let wide: Vec<u16> = text.encode_utf16().collect();
            let ss_px = px_height.saturating_mul(2).clamp(20, 160);
            let hf = self.ensure_font(ss_px, bold);
            unsafe {
                if hf != 0 {
                    let _ = SelectObject(self.hdc, hf);
                }
                let mut sz = WinSize { cx: 0, cy: 0 };
                if GetTextExtentPoint32W(self.hdc, wide.as_ptr(), wide.len() as i32, &mut sz) == 0
                    || sz.cx <= 0
                    || sz.cy <= 0
                {
                    return GlyphRun {
                        width: 0,
                        height: px_height as u32,
                        alpha: Vec::new(),
                    };
                }
                let ss_w = (sz.cx as u32 + 4).min(7600);
                let ss_h = (sz.cy as u32 + 4).min(480);
                if !self.ensure_dib(ss_w, ss_h) {
                    return GlyphRun {
                        width: 0,
                        height: px_height as u32,
                        alpha: Vec::new(),
                    };
                }
                let stride = self.dib_w as usize;
                for row in 0..(ss_h as usize) {
                    let row_slice = std::slice::from_raw_parts_mut(
                        self.dib_bits.add(row * stride),
                        ss_w as usize,
                    );
                    row_slice.fill(0);
                }
                let _ = SetBkMode(self.hdc, OPAQUE_MODE);
                let _ = SetBkColor(self.hdc, 0x0000_0000);
                let _ = SetTextColor(self.hdc, 0x00FF_FFFF);
                let _ = TextOutW(self.hdc, 1, 1, wide.as_ptr(), wide.len() as i32);
                let _ = GdiFlush();

                let out_w = (ss_w + 1) / 2;
                let out_h = (ss_h + 1) / 2;
                let lut = gamma_lut();
                let mut alpha = vec![0u8; (out_w * out_h) as usize];
                let max_sy = (ss_h - 1) as usize;
                let max_sx = (ss_w - 1) as usize;
                for oy in 0..(out_h as usize) {
                    let sy0 = (oy * 2).min(max_sy);
                    let sy1 = (sy0 + 1).min(max_sy);
                    let src0 =
                        std::slice::from_raw_parts(self.dib_bits.add(sy0 * stride), ss_w as usize);
                    let src1 =
                        std::slice::from_raw_parts(self.dib_bits.add(sy1 * stride), ss_w as usize);
                    let dst = &mut alpha[oy * (out_w as usize)..(oy + 1) * (out_w as usize)];
                    for (ox, d) in dst.iter_mut().enumerate() {
                        let sx0 = (ox * 2).min(max_sx);
                        let sx1 = (sx0 + 1).min(max_sx);
                        let sum = px_lum(src0[sx0])
                            + px_lum(src0[sx1])
                            + px_lum(src1[sx0])
                            + px_lum(src1[sx1]);
                        *d = lut[(sum as usize).min(1020)];
                    }
                }
                GlyphRun {
                    width: out_w,
                    height: out_h,
                    alpha,
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod fallback_text {
    use super::GlyphRun;
    use ab_glyph::{point, Font, FontRef, FontVec, PxScale, ScaleFont};
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    const FONT_W: u32 = 5;
    const FONT_H: u32 = 7;

    struct LoadedFonts {
        primary: Option<FontVec>,
        fallback: Option<FontVec>,
    }

    static SYSTEM_FONTS: OnceLock<LoadedFonts> = OnceLock::new();

    fn load_font_from_path(path: &Path, require_cjk: bool) -> Option<FontVec> {
        let bytes = std::fs::read(path).ok()?;
        let mut chosen_idx: Option<u32> = None;
        for idx in 0..8u32 {
            let Ok(fref) = FontRef::try_from_slice_and_index(&bytes, idx) else {
                if idx == 0 {
                    return None;
                }
                break;
            };
            if require_cjk {
                if fref.glyph_id('控').0 != 0 && fref.glyph_id('屏').0 != 0 {
                    chosen_idx = Some(idx);
                    break;
                }
            } else if fref.glyph_id('A').0 != 0 {
                chosen_idx = Some(idx);
                break;
            }
        }
        let idx = chosen_idx?;
        FontVec::try_from_vec_and_index(bytes, idx).ok()
    }

    fn scan_font_dir_for_cjk(root: &Path, max_depth: usize, budget: &mut usize) -> Option<FontVec> {
        if *budget == 0 || max_depth == 0 {
            return None;
        }
        let rd = std::fs::read_dir(root).ok()?;
        let mut dirs = Vec::new();
        let mut priority_files: Vec<PathBuf> = Vec::new();
        let mut other_files: Vec<PathBuf> = Vec::new();

        for entry in rd.flatten() {
            if *budget == 0 {
                break;
            }
            let p = entry.path();
            if p.is_dir() {
                dirs.push(p);
                continue;
            }
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(ext.as_str(), "ttf" | "ttc" | "otf") {
                continue;
            }
            *budget = budget.saturating_sub(1);
            let name_l = p
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if name_l.contains("cjk")
                || name_l.contains("noto")
                || name_l.contains("wqy")
                || name_l.contains("sourcehan")
                || name_l.contains("pingfang")
                || name_l.contains("hei")
                || name_l.contains("sc")
            {
                priority_files.push(p);
            } else {
                other_files.push(p);
            }
        }
        for p in priority_files.into_iter().chain(other_files) {
            if let Some(f) = load_font_from_path(&p, true) {
                return Some(f);
            }
        }
        for d in dirs {
            if let Some(f) = scan_font_dir_for_cjk(&d, max_depth - 1, budget) {
                return Some(f);
            }
        }
        None
    }

    fn init_system_fonts() -> &'static LoadedFonts {
        SYSTEM_FONTS.get_or_init(|| {
            #[cfg(target_os = "macos")]
            let cjk_candidates: &[&str] = &[
                "/System/Library/Fonts/PingFang.ttc",
                "/System/Library/Fonts/STHeiti Medium.ttc",
                "/System/Library/Fonts/STHeiti Light.ttc",
                "/System/Library/Fonts/Hiragino Sans GB.ttc",
                "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
                "/Library/Fonts/Arial Unicode.ttf",
            ];
            #[cfg(not(target_os = "macos"))]
            let cjk_candidates: &[&str] = &[
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Medium.ttc",
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                "/usr/share/fonts/noto-cjk/NotoSansCJK-Medium.ttc",
                "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
                "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
                "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
                "/usr/share/fonts/wenquanyi/wqy-microhei/wqy-microhei.ttc",
                "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
                "/usr/share/fonts/truetype/arphic/uming.ttc",
                "/usr/share/fonts/droid/DroidSansFallbackFull.ttf",
            ];

            #[cfg(target_os = "macos")]
            let latin_candidates: &[&str] = &[
                "/System/Library/Fonts/SFNS.ttf",
                "/System/Library/Fonts/Helvetica.ttc",
                "/System/Library/Fonts/Supplemental/Arial.ttf",
            ];
            #[cfg(not(target_os = "macos"))]
            let latin_candidates: &[&str] = &[
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                "/usr/share/fonts/TTF/DejaVuSans.ttf",
                "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
                "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
                "/usr/share/fonts/noto/NotoSans-Regular.ttf",
            ];

            let mut primary = cjk_candidates
                .iter()
                .find_map(|p| load_font_from_path(Path::new(p), true));

            if primary.is_none() {
                let mut scan_roots: Vec<PathBuf> = vec![
                    PathBuf::from("/usr/share/fonts"),
                    PathBuf::from("/usr/local/share/fonts"),
                    PathBuf::from("/Library/Fonts"),
                ];
                if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
                    scan_roots.push(home.join(".local/share/fonts"));
                    scan_roots.push(home.join(".fonts"));
                    scan_roots.push(home.join("Library/Fonts"));
                }
                let mut budget = 400usize;
                for root in scan_roots {
                    if let Some(f) = scan_font_dir_for_cjk(&root, 4, &mut budget) {
                        primary = Some(f);
                        break;
                    }
                }
            }

            let fallback = latin_candidates
                .iter()
                .find_map(|p| load_font_from_path(Path::new(p), false));

            if primary.is_none() {
                primary = fallback.as_ref().and_then(|_| {
                    latin_candidates
                        .iter()
                        .find_map(|p| load_font_from_path(Path::new(p), false))
                });
            }

            LoadedFonts { primary, fallback }
        })
    }

    #[derive(Default)]
    pub struct TextEngine;

    impl TextEngine {
        #[inline(never)]
        pub fn shape_and_rasterize(&mut self, text: &str, px_height: u16, bold: bool) -> GlyphRun {
            let fonts = init_system_fonts();
            if let Some(ref primary) = fonts.primary {
                return rasterize_truetype(primary, fonts.fallback.as_ref(), text, px_height, bold);
            }
            rasterize_ascii_fallback(text, px_height)
        }
    }

    fn rasterize_truetype(
        primary: &FontVec,
        fallback: Option<&FontVec>,
        text: &str,
        px_height: u16,
        bold: bool,
    ) -> GlyphRun {
        let out_h = (px_height as u32).max(10);
        if text.is_empty() {
            return GlyphRun {
                width: 0,
                height: out_h,
                alpha: Vec::new(),
            };
        }
        let scale = PxScale::from((px_height as f32 * 1.06).max(10.0));
        let p_scaled = primary.as_scaled(scale);
        let ascent = p_scaled.ascent();
        let descent = p_scaled.descent();
        let line_span = (ascent - descent).max(1.0);
        let baseline_y = ((out_h as f32 - line_span) * 0.5 + ascent).clamp(ascent * 0.72, out_h as f32 - 1.0);

        struct Positioned {
            use_fallback: bool,
            glyph: ab_glyph::Glyph,
        }

        let mut positioned = Vec::with_capacity(text.chars().count());
        let mut pen_x: f32 = 1.0;
        let mut prev_primary_gid: Option<ab_glyph::GlyphId> = None;

        for ch in text.chars() {
            let p_gid = primary.glyph_id(ch);
            let (use_fb, gid) = if p_gid.0 != 0 || ch.is_whitespace() {
                (false, p_gid)
            } else if let Some(fb) = fallback {
                let f_gid = fb.glyph_id(ch);
                if f_gid.0 != 0 {
                    (true, f_gid)
                } else {
                    (false, p_gid)
                }
            } else {
                (false, p_gid)
            };

            if !use_fb {
                if let Some(prev) = prev_primary_gid {
                    pen_x += p_scaled.kern(prev, gid);
                }
                let advance = p_scaled.h_advance(gid) + if bold { 0.45 } else { 0.0 };
                positioned.push(Positioned {
                    use_fallback: false,
                    glyph: gid.with_scale_and_position(scale, point(pen_x, baseline_y)),
                });
                pen_x += advance;
                prev_primary_gid = Some(gid);
            } else if let Some(fb) = fallback {
                let fb_scaled = fb.as_scaled(scale);
                let advance = fb_scaled.h_advance(gid) + if bold { 0.45 } else { 0.0 };
                positioned.push(Positioned {
                    use_fallback: true,
                    glyph: gid.with_scale_and_position(scale, point(pen_x, baseline_y)),
                });
                pen_x += advance;
                prev_primary_gid = None;
            }
        }

        let out_w = (pen_x.ceil() as u32 + 2).max(1);
        let mut alpha = vec![0u8; (out_w * out_h) as usize];

        for item in positioned {
            let font_ref = if item.use_fallback {
                fallback.unwrap_or(primary)
            } else {
                primary
            };
            if let Some(outlined) = font_ref.outline_glyph(item.glyph) {
                let bb = outlined.px_bounds();
                outlined.draw(|gx, gy, cov| {
                    let px = bb.min.x.floor() as i32 + gx as i32;
                    let py = bb.min.y.floor() as i32 + gy as i32;
                    if px >= 0 && py >= 0 && (px as u32) < out_w && (py as u32) < out_h {
                        let c = cov.clamp(0.0, 1.0);
                        let boosted = if bold { c.powf(0.76) } else { c.powf(0.88) };
                        let a = (boosted * 255.0).round().clamp(0.0, 255.0) as u8;
                        let idx = (py as u32 * out_w + px as u32) as usize;
                        if a > alpha[idx] {
                            alpha[idx] = a;
                        }
                    }
                });
            }
        }

        if bold && out_w >= 2 {
            // Subtle horizontal stem-darkening matching Windows GDI bold clarity on HiDPI/Retina.
            for y in 0..out_h {
                let row = (y * out_w) as usize;
                for x in (1..out_w as usize).rev() {
                    let left = ((alpha[row + x - 1] as u16) * 165 / 255) as u8;
                    if left > alpha[row + x] {
                        alpha[row + x] = left;
                    }
                }
            }
        }

        GlyphRun {
            width: out_w,
            height: out_h,
            alpha,
        }
    }

    fn rasterize_ascii_fallback(text: &str, px_height: u16) -> GlyphRun {
        let scale = ((px_height as u32) / 7).max(1);
        let chars: Vec<char> = text.chars().collect();
        if chars.is_empty() {
            return GlyphRun {
                width: 0,
                height: FONT_H * scale,
                alpha: Vec::new(),
            };
        }
        let tw = (chars.len() as u32) * (FONT_W + 1) * scale;
        let th = FONT_H * scale;
        let mut alpha = vec![0u8; (tw * th) as usize];
        let mut cx = 0u32;
        for ch in chars {
            let g = glyph_5x7(if ch.is_ascii() {
                ch.to_ascii_uppercase()
            } else {
                '*'
            });
            for (ry, bits) in g.iter().enumerate() {
                for col in 0..FONT_W {
                    if (bits >> (4 - col)) & 1 == 1 {
                        for sy in 0..scale {
                            for sx in 0..scale {
                                let px = cx + col * scale + sx;
                                let py = (ry as u32) * scale + sy;
                                if px < tw && py < th {
                                    alpha[(py * tw + px) as usize] = 255;
                                }
                            }
                        }
                    }
                }
            }
            cx += (FONT_W + 1) * scale;
        }
        GlyphRun {
            width: tw,
            height: th,
            alpha,
        }
    }

    fn glyph_5x7(ch: char) -> [u8; 7] {
        match ch {
            'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
            'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
            'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
            'D' => [0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E],
            'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
            'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
            'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
            'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
            'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
            'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
            'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
            'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
            'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
            'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
            'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
            'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
            'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
            'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
            'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
            'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
            'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
            'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
            'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
            'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
            'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
            'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
            '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
            '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
            '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
            '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
            '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
            '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
            '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
            '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
            '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
            '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
            '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
            ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
            ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
            '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
            '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
            '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
            '\\' => [0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01],
            '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
            '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
            ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
            '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
            ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
            '*' => [0x00, 0x15, 0x0E, 0x1F, 0x0E, 0x15, 0x00],
            '%' => [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13],
            '~' => [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00],
            '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
            '!' => [0x04, 0x04, 0x04, 0x04, 0x00, 0x04, 0x04],
            _ => [0x00; 7],
        }
    }
}

#[cfg(target_os = "windows")]
use win_text::TextEngine;
#[cfg(not(target_os = "windows"))]
use fallback_text::TextEngine;

pub struct OverlayRenderer {
    pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    texture: wgpu::Texture,
    bind_group: wgpu::BindGroup,
    pixels: Vec<u8>,
    tex_w: u32,
    tex_h: u32,
    text_engine: TextEngine,
}

impl OverlayRenderer {
    pub fn new(device: &wgpu::Device, surface_format: wgpu::TextureFormat) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("Overlay Quad Shader"),
            source: wgpu::ShaderSource::Wgsl(OVERLAY_WGSL.into()),
        });
        let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("Overlay BindGroupLayout"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: false },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::NonFiltering),
                    count: None,
                },
            ],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("Overlay PipelineLayout"),
            bind_group_layouts: &[&bind_group_layout],
            push_constant_ranges: &[],
        });
        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("Overlay Pipeline"),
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
                    blend: Some(wgpu::BlendState::ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleList,
                ..Default::default()
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });
        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("Overlay Nearest Sampler"),
            mag_filter: wgpu::FilterMode::Nearest,
            min_filter: wgpu::FilterMode::Nearest,
            ..Default::default()
        });
        let (texture, bind_group) = Self::alloc_tex(device, &bind_group_layout, &sampler, 16, 16);
        Self {
            pipeline,
            bind_group_layout,
            sampler,
            texture,
            bind_group,
            pixels: vec![0; 16 * 16 * 4],
            tex_w: 16,
            tex_h: 16,
            text_engine: TextEngine::default(),
        }
    }

    fn alloc_tex(
        device: &wgpu::Device,
        layout: &wgpu::BindGroupLayout,
        sampler: &wgpu::Sampler,
        w: u32,
        h: u32,
    ) -> (wgpu::Texture, wgpu::BindGroup) {
        let tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("Overlay RGBA Texture"),
            size: wgpu::Extent3d {
                width: w.max(1),
                height: h.max(1),
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8UnormSrgb,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
        let bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("Overlay BindGroup"),
            layout,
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

    pub fn prepare_and_draw<'a>(
        &'a mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        rpass: &mut wgpu::RenderPass<'a>,
        surf_w: u32,
        surf_h: u32,
        ui_scale: f32,
        state: &mut OverlayState,
    ) {
        let w = surf_w.max(1);
        let h = surf_h.max(1);
        let scale_q = (ui_scale.clamp(1.0, 2.25) * 100.0).round() as u32;
        if self.tex_w != w || self.tex_h != h {
            self.tex_w = w;
            self.tex_h = h;
            self.pixels.resize((w * h * 4) as usize, 0);
            let (t, bg) = Self::alloc_tex(device, &self.bind_group_layout, &self.sampler, w, h);
            self.texture = t;
            self.bind_group = bg;
            state.dirty = true;
        }
        if state.dirty || state.tex_w != w || state.tex_h != h || state.ui_scale_q != scale_q {
            state.tex_w = w;
            state.tex_h = h;
            state.ui_scale_q = scale_q;
            state.dirty = false;
            rasterize_scene(
                &mut self.pixels,
                &mut self.text_engine,
                w,
                h,
                ui_scale.clamp(1.0, 2.25),
                state,
            );
            queue.write_texture(
                wgpu::TexelCopyTextureInfo {
                    texture: &self.texture,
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
        rpass.set_pipeline(&self.pipeline);
        rpass.set_bind_group(0, &self.bind_group, &[]);
        rpass.draw(0..3, 0..1);
    }
}

fn sc(px: u32, s: f32) -> u32 {
    ((px as f32) * s).round().max(1.0) as u32
}

#[inline(never)]
fn measure_text(te: &mut TextEngine, text: &str, px: u16, bold: bool) -> (u32, u32) {
    let run = te.shape_and_rasterize(text, px, bold);
    (run.width, run.height)
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_label(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    max_w: u32,
    text: &str,
    px: u16,
    bold: bool,
    color: [u8; 4],
) -> u32 {
    if max_w == 0 || text.is_empty() {
        return 0;
    }
    let run = te.shape_and_rasterize(text, px, bold);
    let draw_w = run.width.min(max_w);
    let draw_h = run.height;
    let x1 = (x + draw_w).min(w);
    let y1 = (y + draw_h).min(h);
    for py in y.min(h)..y1 {
        let ry = py - y;
        let dst_row = (py * w) as usize;
        let src_row = (ry * run.width) as usize;
        for px_x in x.min(w)..x1 {
            let rx = px_x - x;
            let cov = run.alpha[src_row + rx as usize];
            if cov > 0 {
                let sa = ((u32::from(color[3]) * u32::from(cov) + 127) / 255) as u8;
                let idx = (dst_row + px_x as usize) * 4;
                blend_pixel(&mut buf[idx..idx + 4], [color[0], color[1], color[2], sa]);
            }
        }
    }
    draw_w
}

/// Public pure rasterizer entry point exercised by unit tests to verify top-bar controls,
/// video-area click-through below `top_bar_height_px`, popovers, and disconnect modal blocking.
pub fn rasterize_overlay_for_test(state: &mut OverlayState, w: u32, h: u32) {
    let mut pixels = vec![0u8; (w * h * 4) as usize];
    let mut te = TextEngine::default();
    rasterize_scene(&mut pixels, &mut te, w, h, 1.0, state);
}

fn signal_color(level: u8, warn: bool) -> [u8; 4] {
    if level <= 1 {
        [244, 63, 94, 250] // Rose-500
    } else if level == 2 || warn {
        [245, 158, 11, 250] // Amber-500
    } else {
        [16, 185, 129, 250] // Emerald-500
    }
}

#[inline]
fn rect_hovered(hover: Option<(u32, u32)>, x: u32, y: u32, w: u32, h: u32) -> bool {
    hover.is_some_and(|(hx, hy)| hx >= x && hx < x + w && hy >= y && hy < y + h)
}

#[inline(never)]
fn rasterize_scene(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    state: &mut OverlayState,
) {
    buf.fill(0);
    state.hits.clear();

    let f_sm = sc(12, s) as u16;
    let f_md = sc(13, s) as u16;
    let f_lg = sc(15, s) as u16;
    let hover = if state.confirm_disconnect_open {
        None
    } else {
        state.hover_pos
    };

    // ========================================================================
    // 1. Fullscreen Top-Right Floating Control Pill  OR  Windowed Top Header Bar
    // ========================================================================
    let (pop_y, toast_y, drawer_top_y) = if state.is_fullscreen {
        let ctrl_open = state.open_popover == Some(OverlayPopover::Control);
        let (ctrl_tw, ctrl_th) = measure_text(te, "控制", f_md, true);
        let pad_x = sc(12, s);
        let sig_w = sc(15, s);
        let sliders_w = sc(14, s);
        let chev_w = sc(8, s);
        let fab_h = sc(32, s).min(h.saturating_sub(4)).max(1);
        let fab_w = (pad_x + sig_w + sc(7, s) + sliders_w + sc(6, s) + ctrl_tw + sc(6, s) + chev_w + pad_x)
            .min(w.saturating_sub(sc(16, s)));
        let fab_x = w.saturating_sub(fab_w + sc(14, s));
        let fab_y = sc(10, s);
        let fab_rad = fab_h / 2;
        state.control_btn_right_x = fab_x + fab_w;
        state.status_pill_x = fab_x + fab_w;

        let fab_hov = rect_hovered(hover, fab_x, fab_y, fab_w, fab_h);
        let (fab_bg, fab_bd, fab_fg, sig_override) = if ctrl_open {
            (
                [37, 99, 235, 250],
                [29, 78, 216, 255],
                [255, 255, 255, 255],
                Some([191, 219, 254, 255]),
            )
        } else if fab_hov {
            (
                [255, 255, 255, 252],
                [96, 165, 250, 255],
                [29, 78, 216, 255],
                None,
            )
        } else {
            (
                [255, 255, 255, 228],
                [203, 213, 225, 240],
                [15, 23, 42, 255],
                None,
            )
        };
        draw_soft_shadow(buf, w, h, fab_x, fab_y, fab_w, fab_h, fab_rad, s, 44);
        blend_rounded_rect(buf, w, h, fab_x, fab_y, fab_w, fab_h, fab_rad, fab_bg);
        stroke_rounded_rect(buf, w, h, fab_x, fab_y, fab_w, fab_h, fab_rad, fab_bd);

        let sig_col = sig_override
            .unwrap_or_else(|| signal_color(state.status_details.signal_level, state.hud_warn));
        draw_icon_signal_bars(
            buf,
            w,
            h,
            fab_x + pad_x,
            fab_y + (fab_h.saturating_sub(sc(13, s))) / 2,
            s,
            state.status_details.signal_level,
            sig_col,
        );
        let sliders_cx = (fab_x + pad_x + sig_w + sc(7, s)) as f32 + sliders_w as f32 * 0.5;
        let fab_cy = fab_y as f32 + fab_h as f32 * 0.5;
        let icon_col = if ctrl_open {
            [255, 255, 255, 255]
        } else {
            [37, 99, 235, 255]
        };
        draw_icon_sliders(buf, w, h, sliders_cx, fab_cy, s, icon_col);
        draw_label(
            buf,
            te,
            w,
            h,
            fab_x + pad_x + sig_w + sc(7, s) + sliders_w + sc(6, s),
            fab_y + (fab_h.saturating_sub(ctrl_th)) / 2,
            ctrl_tw + sc(2, s),
            "控制",
            f_md,
            true,
            fab_fg,
        );
        draw_icon_chevron_down(
            buf,
            w,
            h,
            (fab_x + fab_w - pad_x) as f32 - chev_w as f32 * 0.5,
            fab_cy,
            s,
            ctrl_open,
            fab_fg,
        );
        state.hits.push(HitTarget {
            x: fab_x,
            y: fab_y,
            w: fab_w,
            h: fab_h,
            action: OverlayClick::TogglePopover(OverlayPopover::Control),
        });

        (fab_y + fab_h + sc(8, s), sc(12, s), fab_y + fab_h + sc(4, s))
    } else {
        // Windowed / Maximized Unified Single-Row Custom Titlebar & Control Bar (`40px` Light UI)
        let top_bar_h = top_bar_height_px(s).min(h);
        blend_rounded_rect(buf, w, h, 0, 0, w, top_bar_h, 0, [248, 250, 252, 255]);
        if top_bar_h >= 2 {
            blend_rounded_rect(
                buf,
                w,
                h,
                0,
                top_bar_h - 1,
                w,
                1,
                0,
                [203, 213, 225, 255],
            );
        }
        state.hits.push(HitTarget {
            x: 0,
            y: 0,
            w,
            h: top_bar_h,
            action: OverlayClick::DragTitleBar,
        });

        let btn_h = sc(28, s).min(top_bar_h.saturating_sub(4)).max(1);
        let btn_y = (top_bar_h.saturating_sub(btn_h)) / 2;
        let btn_rad = sc(8, s);
        let gap = sc(6, s);
        let icon_btn_w = sc(32, s);

        // ---- 1a. Far-Right Window Caption Controls (Minimize ─, Maximize/Restore □/❐, Close ✕) ----
        let cap_w = sc(42, s);
        let cap_h = top_bar_h.saturating_sub(1).max(1);
        let cap_cy = cap_h as f32 * 0.5;

        // Close (✕) — flush top-right, crimson highlight on hover
        let close_x = w.saturating_sub(cap_w);
        let close_hov = rect_hovered(hover, close_x, 0, cap_w, cap_h);
        if close_hov {
            blend_rounded_rect(buf, w, h, close_x, 0, cap_w, cap_h, 0, [225, 29, 72, 250]);
        }
        draw_icon_caption_close(
            buf,
            w,
            h,
            close_x as f32 + cap_w as f32 * 0.5,
            cap_cy,
            s,
            if close_hov {
                [255, 255, 255, 255]
            } else {
                [51, 65, 85, 255]
            },
        );
        state.hits.push(HitTarget {
            x: close_x,
            y: 0,
            w: cap_w,
            h: cap_h,
            action: OverlayClick::RequestDisconnect,
        });

        // Maximize / Restore (□ / ❐)
        let max_x = close_x.saturating_sub(cap_w);
        let max_hov = rect_hovered(hover, max_x, 0, cap_w, cap_h);
        if max_hov {
            blend_rounded_rect(buf, w, h, max_x, 0, cap_w, cap_h, 0, [226, 232, 240, 255]);
        }
        let max_col = if max_hov {
            [15, 23, 42, 255]
        } else {
            [51, 65, 85, 255]
        };
        if state.is_maximized || state.is_fullscreen {
            draw_icon_caption_restore(
                buf,
                w,
                h,
                max_x as f32 + cap_w as f32 * 0.5,
                cap_cy,
                s,
                max_col,
            );
        } else {
            draw_icon_caption_maximize(
                buf,
                w,
                h,
                max_x as f32 + cap_w as f32 * 0.5,
                cap_cy,
                s,
                max_col,
            );
        }
        state.hits.push(HitTarget {
            x: max_x,
            y: 0,
            w: cap_w,
            h: cap_h,
            action: OverlayClick::ToggleMaximizeWindow,
        });

        // Minimize (─)
        let min_x = max_x.saturating_sub(cap_w);
        let min_hov = rect_hovered(hover, min_x, 0, cap_w, cap_h);
        if min_hov {
            blend_rounded_rect(buf, w, h, min_x, 0, cap_w, cap_h, 0, [226, 232, 240, 255]);
        }
        draw_icon_caption_minimize(
            buf,
            w,
            h,
            min_x as f32 + cap_w as f32 * 0.5,
            cap_cy,
            s,
            if min_hov {
                [15, 23, 42, 255]
            } else {
                [51, 65, 85, 255]
            },
        );
        state.hits.push(HitTarget {
            x: min_x,
            y: 0,
            w: cap_w,
            h: cap_h,
            action: OverlayClick::MinimizeWindow,
        });

        // Subtle vertical separator between session controls and OS window caption buttons
        let div_x = min_x.saturating_sub(sc(6, s));
        blend_rounded_rect(
            buf,
            w,
            h,
            div_x,
            btn_y + sc(5, s),
            1,
            btn_h.saturating_sub(sc(10, s)),
            0,
            [203, 213, 225, 255],
        );

        // ---- 1b. Right Session Controls (laid out right-to-left before the divider) ----
        let mut rx = div_x.saturating_sub(sc(8, s));

        // (1) Standalone Disconnect Icon Button (exit-doorway `[→`)
        let disc_x = rx.saturating_sub(icon_btn_w);
        let disc_hov = rect_hovered(hover, disc_x, btn_y, icon_btn_w, btn_h);
        blend_rounded_rect(
            buf,
            w,
            h,
            disc_x,
            btn_y,
            icon_btn_w,
            btn_h,
            btn_rad,
            if disc_hov {
                [255, 228, 230, 255]
            } else {
                [255, 241, 242, 255]
            },
        );
        stroke_rounded_rect(
            buf,
            w,
            h,
            disc_x,
            btn_y,
            icon_btn_w,
            btn_h,
            btn_rad,
            if disc_hov {
                [244, 63, 94, 255]
            } else {
                [253, 164, 175, 255]
            },
        );
        draw_icon_disconnect_exit(
            buf,
            w,
            h,
            disc_x as f32 + icon_btn_w as f32 * 0.5,
            btn_y as f32 + btn_h as f32 * 0.5,
            s,
            if disc_hov {
                [190, 18, 60, 255]
            } else {
                [225, 29, 72, 255]
            },
        );
        state.hits.push(HitTarget {
            x: disc_x,
            y: btn_y,
            w: icon_btn_w,
            h: btn_h,
            action: OverlayClick::RequestDisconnect,
        });
        rx = disc_x.saturating_sub(gap);

        // (2) Standalone File Transfer Icon Button (folder icon)
        let file_x = rx.saturating_sub(icon_btn_w);
        let file_hov = rect_hovered(hover, file_x, btn_y, icon_btn_w, btn_h);
        let (file_bg, file_bd, file_fg) = if state.show_files {
            ([239, 246, 255, 255], [59, 130, 246, 255], [29, 78, 216, 255])
        } else if file_hov {
            ([239, 246, 255, 255], [147, 197, 253, 255], [29, 78, 216, 255])
        } else {
            ([255, 255, 255, 255], [203, 213, 225, 255], [51, 65, 85, 255])
        };
        blend_rounded_rect(buf, w, h, file_x, btn_y, icon_btn_w, btn_h, btn_rad, file_bg);
        stroke_rounded_rect(buf, w, h, file_x, btn_y, icon_btn_w, btn_h, btn_rad, file_bd);
        draw_icon_folder(
            buf,
            w,
            h,
            file_x as f32 + icon_btn_w as f32 * 0.5,
            btn_y as f32 + btn_h as f32 * 0.5,
            s,
            file_fg,
        );
        state.hits.push(HitTarget {
            x: file_x,
            y: btn_y,
            w: icon_btn_w,
            h: btn_h,
            action: OverlayClick::ToggleFiles,
        });
        rx = file_x.saturating_sub(gap);

        // (3) Standalone Audio Icon Button (speaker + waves / muted cross)
        let aud_x = rx.saturating_sub(icon_btn_w);
        let aud_hov = rect_hovered(hover, aud_x, btn_y, icon_btn_w, btn_h);
        let (aud_bg, aud_bd, aud_fg) = if state.audio_muted {
            if aud_hov {
                ([255, 228, 230, 255], [244, 63, 94, 255], [190, 18, 60, 255])
            } else {
                ([255, 241, 242, 255], [253, 164, 175, 255], [225, 29, 72, 255])
            }
        } else if aud_hov {
            ([239, 246, 255, 255], [147, 197, 253, 255], [29, 78, 216, 255])
        } else {
            ([255, 255, 255, 255], [203, 213, 225, 255], [51, 65, 85, 255])
        };
        blend_rounded_rect(buf, w, h, aud_x, btn_y, icon_btn_w, btn_h, btn_rad, aud_bg);
        stroke_rounded_rect(buf, w, h, aud_x, btn_y, icon_btn_w, btn_h, btn_rad, aud_bd);
        draw_icon_speaker(
            buf,
            w,
            h,
            aud_x as f32 + icon_btn_w as f32 * 0.5,
            btn_y as f32 + btn_h as f32 * 0.5,
            s,
            state.audio_muted,
            aud_fg,
        );
        state.hits.push(HitTarget {
            x: aud_x,
            y: btn_y,
            w: icon_btn_w,
            h: btn_h,
            action: OverlayClick::ToggleAudio,
        });
        rx = aud_x.saturating_sub(gap);

        // (4) Standalone Control Menu Button (sliders icon + bold "控制" + chevron)
        let (ctrl_tw, ctrl_th) = measure_text(te, "控制", f_md, true);
        let ctrl_pad = sc(10, s);
        let sliders_w = sc(14, s);
        let chev_w = sc(8, s);
        let ctrl_w = ctrl_pad + sliders_w + sc(6, s) + ctrl_tw + sc(5, s) + chev_w + ctrl_pad;
        let ctrl_x = rx.saturating_sub(ctrl_w);
        state.control_btn_right_x = ctrl_x + ctrl_w;
        let ctrl_open = state.open_popover == Some(OverlayPopover::Control);
        let ctrl_hov = rect_hovered(hover, ctrl_x, btn_y, ctrl_w, btn_h);
        let (ctrl_bg, ctrl_bd, ctrl_fg, ctrl_icon_fg) = if ctrl_open {
            (
                [37, 99, 235, 255],
                [29, 78, 216, 255],
                [255, 255, 255, 255],
                [255, 255, 255, 255],
            )
        } else if ctrl_hov {
            (
                [239, 246, 255, 255],
                [96, 165, 250, 255],
                [29, 78, 216, 255],
                [37, 99, 235, 255],
            )
        } else {
            (
                [255, 255, 255, 255],
                [203, 213, 225, 255],
                [15, 23, 42, 255],
                [37, 99, 235, 255],
            )
        };
        blend_rounded_rect(buf, w, h, ctrl_x, btn_y, ctrl_w, btn_h, btn_rad, ctrl_bg);
        stroke_rounded_rect(buf, w, h, ctrl_x, btn_y, ctrl_w, btn_h, btn_rad, ctrl_bd);
        draw_icon_sliders(
            buf,
            w,
            h,
            (ctrl_x + ctrl_pad) as f32 + sliders_w as f32 * 0.5,
            btn_y as f32 + btn_h as f32 * 0.5,
            s,
            ctrl_icon_fg,
        );
        draw_label(
            buf,
            te,
            w,
            h,
            ctrl_x + ctrl_pad + sliders_w + sc(6, s),
            btn_y + (btn_h.saturating_sub(ctrl_th)) / 2,
            ctrl_tw + sc(2, s),
            "控制",
            f_md,
            true,
            ctrl_fg,
        );
        draw_icon_chevron_down(
            buf,
            w,
            h,
            (ctrl_x + ctrl_w - ctrl_pad) as f32 - chev_w as f32 * 0.5,
            btn_y as f32 + btn_h as f32 * 0.5,
            s,
            ctrl_open,
            ctrl_fg,
        );
        state.hits.push(HitTarget {
            x: ctrl_x,
            y: btn_y,
            w: ctrl_w,
            h: btn_h,
            action: OverlayClick::TogglePopover(OverlayPopover::Control),
        });
        rx = ctrl_x.saturating_sub(sc(8, s));

        // (5) Clickable Status Pill (4-bar signal meter + bold latency/FPS + session timer)
        let status_txt = format!(
            "{}  {}",
            state.hud_pill_text, state.status_details.session_timer_text
        );
        let (st_tw, st_th) = measure_text(te, &status_txt, f_md, true);
        let st_pad = sc(10, s);
        let sig_w = sc(15, s);
        let st_w = (st_pad + sig_w + sc(7, s) + st_tw + sc(6, s) + chev_w + st_pad)
            .min(rx.saturating_sub(sc(120, s)).max(sc(104, s)));
        let st_x = rx.saturating_sub(st_w);
        state.status_pill_x = st_x;
        let st_open = state.open_popover == Some(OverlayPopover::StatusDetails);
        let st_hov = rect_hovered(hover, st_x, btn_y, st_w, btn_h);
        let (st_bg, st_bd, st_fg) = if st_open {
            ([239, 246, 255, 255], [59, 130, 246, 255], [29, 78, 216, 255])
        } else if state.hud_warn {
            ([255, 251, 235, 255], [245, 158, 11, 255], [180, 83, 9, 255])
        } else if st_hov {
            ([239, 246, 255, 255], [147, 197, 253, 255], [15, 23, 42, 255])
        } else {
            ([255, 255, 255, 255], [203, 213, 225, 255], [15, 23, 42, 255])
        };
        blend_rounded_rect(buf, w, h, st_x, btn_y, st_w, btn_h, btn_rad, st_bg);
        stroke_rounded_rect(buf, w, h, st_x, btn_y, st_w, btn_h, btn_rad, st_bd);
        let sig_col = signal_color(state.status_details.signal_level, state.hud_warn);
        draw_icon_signal_bars(
            buf,
            w,
            h,
            st_x + st_pad,
            btn_y + (btn_h.saturating_sub(sc(13, s))) / 2,
            s,
            state.status_details.signal_level,
            sig_col,
        );
        let st_text_max_w = st_w.saturating_sub(st_pad * 2 + sig_w + sc(13, s) + chev_w);
        draw_label(
            buf,
            te,
            w,
            h,
            st_x + st_pad + sig_w + sc(7, s),
            btn_y + (btn_h.saturating_sub(st_th)) / 2,
            st_text_max_w,
            &status_txt,
            f_md,
            true,
            st_fg,
        );
        draw_icon_chevron_down(
            buf,
            w,
            h,
            (st_x + st_w - st_pad) as f32 - chev_w as f32 * 0.5,
            btn_y as f32 + btn_h as f32 * 0.5,
            s,
            st_open,
            [71, 85, 105, 255],
        );
        state.hits.push(HitTarget {
            x: st_x,
            y: btn_y,
            w: st_w,
            h: btn_h,
            action: OverlayClick::TogglePopover(OverlayPopover::StatusDetails),
        });

        // ---- 1c. Left Section: Peer Identity + Segmented Controlled Screen Tabs ----
        let left_limit = st_x.saturating_sub(sc(10, s));
        let mut lx = sc(12, s);

        if !state.peer_label.is_empty() && left_limit > sc(270, s) {
            let mon_icon_w = sc(15, s);
            let (peer_tw, peer_th) = measure_text(te, &state.peer_label, f_md, true);
            let max_peer_tw = peer_tw.min(sc(132, s));
            draw_icon_monitor(
                buf,
                w,
                h,
                lx as f32 + mon_icon_w as f32 * 0.5,
                btn_y as f32 + btn_h as f32 * 0.5,
                s,
                [37, 99, 235, 255],
            );
            lx += mon_icon_w + sc(6, s);
            draw_label(
                buf,
                te,
                w,
                h,
                lx,
                btn_y + (btn_h.saturating_sub(peer_th)) / 2,
                max_peer_tw,
                &state.peer_label,
                f_md,
                true,
                [15, 23, 42, 255],
            );
            lx += max_peer_tw + sc(10, s);
            blend_rounded_rect(
                buf,
                w,
                h,
                lx,
                btn_y + sc(5, s),
                1,
                btn_h.saturating_sub(sc(10, s)),
                0,
                [203, 213, 225, 255],
            );
            lx += sc(10, s);
        }

        let total_mons = state.monitor_count.max(1);
        // Pre-measure screen tabs so they sit inside a unified segmented pill track
        let seg_pad = sc(3, s);
        let seg_gap = sc(3, s);
        let seg_inner_h = btn_h.saturating_sub(seg_pad * 2).max(1);
        let seg_inner_y = btn_y + seg_pad;
        let mut mon_tabs: Vec<(u8, String, bool, bool, u32, u32, u32, u32)> = Vec::new();
        let mut track_inner_w = 0u32;
        for idx in 0..total_mons {
            let is_cur = state.active_monitor == idx;
            let is_vdd_tab = (state.active_is_vdd && is_cur)
                || (state.vdd_enabled && state.known_vdd_monitor == Some(idx));
            let lbl = if is_vdd_tab {
                let tag = if state.vdd_dims.0 >= 3800 {
                    "4K"
                } else if state.vdd_dims.0 >= 2500 {
                    "2K"
                } else {
                    "1080P"
                };
                format!("虚拟屏 {tag}")
            } else {
                format!("屏幕 {}", idx + 1)
            };
            let show_close_x = is_vdd_tab && state.vdd_enabled;
            let (tw, th) = measure_text(te, &lbl, f_sm, true);
            let pad_l = sc(10, s);
            let pad_r = if show_close_x { sc(4, s) } else { sc(10, s) };
            let close_w = if show_close_x { sc(18, s) } else { 0 };
            let tab_w = pad_l + tw + pad_r + close_w;
            let next_track_w = seg_pad * 2
                + track_inner_w
                + if mon_tabs.is_empty() { 0 } else { seg_gap }
                + tab_w;
            if lx + next_track_w > left_limit {
                break;
            }
            if !mon_tabs.is_empty() {
                track_inner_w += seg_gap;
            }
            track_inner_w += tab_w;
            mon_tabs.push((idx, lbl, is_cur, is_vdd_tab, tab_w, tw, th, close_w));
        }

        if !mon_tabs.is_empty() {
            let track_w = seg_pad * 2 + track_inner_w;
            blend_rounded_rect(buf, w, h, lx, btn_y, track_w, btn_h, btn_rad, [226, 232, 240, 210]);
            stroke_rounded_rect(buf, w, h, lx, btn_y, track_w, btn_h, btn_rad, [203, 213, 225, 255]);
            let mut tx = lx + seg_pad;
            let inner_rad = btn_rad.saturating_sub(2).max(4);
            for (idx, lbl, is_cur, is_vdd_tab, tab_w, tw, th, close_w) in mon_tabs {
                let show_close_x = close_w > 0;
                let tab_hov = rect_hovered(hover, tx, seg_inner_y, tab_w, seg_inner_h);
                let (tab_bg, tab_fg) = if is_cur {
                    if is_vdd_tab {
                        ([79, 70, 229, 255], [255, 255, 255, 255])
                    } else {
                        ([37, 99, 235, 255], [255, 255, 255, 255])
                    }
                } else if tab_hov {
                    ([255, 255, 255, 245], [15, 23, 42, 255])
                } else {
                    ([0, 0, 0, 0], [51, 65, 85, 255])
                };
                if tab_bg[3] > 0 {
                    blend_rounded_rect(
                        buf,
                        w,
                        h,
                        tx,
                        seg_inner_y,
                        tab_w,
                        seg_inner_h,
                        inner_rad,
                        tab_bg,
                    );
                }
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    tx + sc(10, s),
                    seg_inner_y + (seg_inner_h.saturating_sub(th)) / 2,
                    tw + sc(2, s),
                    &lbl,
                    f_sm,
                    true,
                    tab_fg,
                );
                state.hits.push(HitTarget {
                    x: tx,
                    y: btn_y,
                    w: tab_w,
                    h: btn_h,
                    action: OverlayClick::SelectMonitor(idx),
                });
                if show_close_x {
                    let cx_box = tx + tab_w.saturating_sub(close_w);
                    draw_icon_close_x(
                        buf,
                        w,
                        h,
                        cx_box as f32 + close_w as f32 * 0.45,
                        seg_inner_y as f32 + seg_inner_h as f32 * 0.5,
                        s,
                        if is_cur {
                            [224, 231, 255, 255]
                        } else {
                            [71, 85, 105, 255]
                        },
                    );
                    state.hits.push(HitTarget {
                        x: cx_box,
                        y: btn_y,
                        w: close_w,
                        h: btn_h,
                        action: OverlayClick::ToggleVdd,
                    });
                }
                tx += tab_w + seg_gap;
            }
            lx += track_w + sc(6, s);
        }

        if !state.vdd_enabled {
            let add_lbl = "+ 虚拟屏";
            let (aw, ah) = measure_text(te, add_lbl, f_sm, true);
            let add_w = aw + sc(18, s);
            if lx + add_w <= left_limit {
                let add_hov = rect_hovered(hover, lx, btn_y, add_w, btn_h);
                blend_rounded_rect(
                    buf,
                    w,
                    h,
                    lx,
                    btn_y,
                    add_w,
                    btn_h,
                    btn_rad,
                    if add_hov {
                        [237, 233, 254, 255]
                    } else {
                        [245, 243, 255, 255]
                    },
                );
                stroke_rounded_rect(
                    buf,
                    w,
                    h,
                    lx,
                    btn_y,
                    add_w,
                    btn_h,
                    btn_rad,
                    if add_hov {
                        [139, 92, 246, 255]
                    } else {
                        [196, 181, 253, 255]
                    },
                );
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    lx + sc(9, s),
                    btn_y + (btn_h.saturating_sub(ah)) / 2,
                    aw + sc(2, s),
                    add_lbl,
                    f_sm,
                    true,
                    [109, 40, 217, 255],
                );
                state.hits.push(HitTarget {
                    x: lx,
                    y: btn_y,
                    w: add_w,
                    h: btn_h,
                    action: OverlayClick::ToggleVdd,
                });
            }
        }

        (top_bar_h + sc(6, s), top_bar_h + sc(8, s), top_bar_h)
    };

    // ========================================================================
    // 2. Short-Lived Action Toast (100% Click-Through, Clean Light Pill)
    // ========================================================================
    let show_toast = !state.confirm_disconnect_open
        && match state.open_popover {
            None => true,
            Some(OverlayPopover::Control) => state
                .status_details
                .active_note
                .as_deref()
                .is_some_and(|n| n.starts_with("告警:")),
            Some(OverlayPopover::StatusDetails) => false,
        };
    if show_toast {
        if let Some(ref note) = state.status_details.active_note {
            if !note.is_empty() {
                let (nw, nh) = measure_text(te, note, f_sm, true);
                let pad_x = sc(12, s);
                let pad_y = sc(6, s);
                let box_w = (nw + pad_x * 2).min(w.saturating_sub(sc(28, s)));
                let box_h = nh + pad_y * 2;
                let tx = sc(14, s);
                let ty = toast_y;
                let is_alert = note.starts_with("告警:") || note.contains("失败");
                let (bg, bd, fg) = if is_alert {
                    ([255, 251, 235, 252], [245, 158, 11, 250], [180, 83, 9, 255])
                } else {
                    ([255, 255, 255, 250], [147, 197, 253, 255], [15, 23, 42, 255])
                };
                draw_soft_shadow(buf, w, h, tx, ty, box_w, box_h, sc(9, s), s, 36);
                blend_rounded_rect(buf, w, h, tx, ty, box_w, box_h, sc(9, s), bg);
                stroke_rounded_rect(buf, w, h, tx, ty, box_w, box_h, sc(9, s), bd);
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    tx + pad_x,
                    ty + pad_y,
                    box_w.saturating_sub(pad_x * 2),
                    note,
                    f_sm,
                    true,
                    fg,
                );
            }
        }
    }

    // ========================================================================
    // 3. Interactive Popovers (Status Details / Unified Control Menu)
    // ========================================================================
    if let Some(pop) = state.open_popover {
        match pop {
            OverlayPopover::StatusDetails => {
                draw_status_details_popover(buf, te, w, h, s, pop_y, f_sm, f_md, f_lg, hover, state);
            }
            OverlayPopover::Control => {
                draw_control_popover(buf, te, w, h, s, pop_y, f_sm, f_md, f_lg, hover, state);
            }
        }
    }

    // ========================================================================
    // 4. Reconnect / Network Status Banner (Bottom-Center, Clean Light Amber)
    // ========================================================================
    if let Some(ref banner) = state.reconnect_banner {
        let bw = (w.saturating_sub(sc(40, s))).min(sc(640, s));
        let bh = sc(38, s);
        let bx = w.saturating_sub(bw) / 2;
        let by = h.saturating_sub(bh + sc(22, s));
        let rad = sc(10, s);
        draw_soft_shadow(buf, w, h, bx, by, bw, bh, rad, s, 40);
        blend_rounded_rect(buf, w, h, bx, by, bw, bh, rad, [255, 251, 235, 252]);
        stroke_rounded_rect(buf, w, h, bx, by, bw, bh, rad, [245, 158, 11, 250]);
        let (_, th) = measure_text(te, banner, f_md, true);
        draw_label(
            buf,
            te,
            w,
            h,
            bx + sc(16, s),
            by + (bh.saturating_sub(th)) / 2,
            bw.saturating_sub(sc(28, s)),
            banner,
            f_md,
            true,
            [180, 83, 9, 255],
        );
    }

    // ========================================================================
    // 5. Right-Side Slide-Over File Transfer Drawer
    // ========================================================================
    if state.show_files {
        draw_files_drawer(buf, te, w, h, s, drawer_top_y, f_sm, f_md, f_lg, hover, state);
    }

    // ========================================================================
    // 6. Centered Disconnect Confirmation Modal (Topmost Layer, Blocks Clicks)
    // ========================================================================
    if state.confirm_disconnect_open {
        draw_disconnect_modal(buf, te, w, h, s, f_sm, f_md, f_lg, state);
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_soft_shadow(
    buf: &mut [u8],
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    rw: u32,
    rh: u32,
    radius: u32,
    s: f32,
    base_alpha: u8,
) {
    if rw == 0 || rh == 0 || base_alpha == 0 {
        return;
    }
    let layers = [
        (sc(6, s), sc(4, s), (u32::from(base_alpha) * 28 / 100) as u8),
        (sc(3, s), sc(2, s), (u32::from(base_alpha) * 48 / 100) as u8),
        (sc(1, s), sc(1, s), (u32::from(base_alpha) * 75 / 100) as u8),
    ];
    for (spread, dy, a) in layers {
        if a == 0 {
            continue;
        }
        let sx = x.saturating_sub(spread);
        let sy = y + dy;
        let sw = rw + spread * 2;
        let sh = rh + spread;
        blend_rounded_rect(buf, w, h, sx, sy, sw, sh, radius + spread, [15, 23, 42, a]);
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_section_header(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    x: u32,
    y: u32,
    max_w: u32,
    title: &str,
    font_px: u16,
) {
    let bar_w = sc(3, s).max(2);
    let bar_h = sc(12, s);
    let (_, th) = measure_text(te, title, font_px, true);
    let row_h = th.max(bar_h);
    blend_rounded_rect(
        buf,
        w,
        h,
        x,
        y + (row_h.saturating_sub(bar_h)) / 2,
        bar_w,
        bar_h,
        bar_w / 2,
        [37, 99, 235, 255],
    );
    draw_label(
        buf,
        te,
        w,
        h,
        x + bar_w + sc(6, s),
        y + (row_h.saturating_sub(th)) / 2,
        max_w.saturating_sub(bar_w + sc(6, s)),
        title,
        font_px,
        true,
        [30, 41, 59, 255],
    );
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_choice_btn(
    buf: &mut [u8],
    te: &mut TextEngine,
    hits: &mut Vec<HitTarget>,
    w: u32,
    h: u32,
    s: f32,
    x: u32,
    y: u32,
    bw: u32,
    bh: u32,
    label: &str,
    font_px: u16,
    active: bool,
    hover: Option<(u32, u32)>,
    action: OverlayClick,
) {
    let rad = sc(8, s);
    let hovered = !active && rect_hovered(hover, x, y, bw, bh);
    let (bg, border, fg, use_bold) = if active {
        ([37, 99, 235, 255], [29, 78, 216, 255], [255, 255, 255, 255], true)
    } else if hovered {
        ([239, 246, 255, 255], [96, 165, 250, 255], [29, 78, 216, 255], true)
    } else {
        ([241, 245, 249, 255], [203, 213, 225, 255], [30, 41, 59, 255], false)
    };
    blend_rounded_rect(buf, w, h, x, y, bw, bh, rad, bg);
    stroke_rounded_rect(buf, w, h, x, y, bw, bh, rad, border);
    let (tw, th) = measure_text(te, label, font_px, use_bold);
    let tx = x + bw.saturating_sub(tw) / 2;
    let ty = y + bh.saturating_sub(th) / 2;
    draw_label(
        buf,
        te,
        w,
        h,
        tx,
        ty,
        bw.saturating_sub(sc(4, s)),
        label,
        font_px,
        use_bold,
        fg,
    );
    hits.push(HitTarget {
        x,
        y,
        w: bw,
        h: bh,
        action,
    });
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_status_details_popover(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    pop_y: u32,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    hover: Option<(u32, u32)>,
    state: &mut OverlayState,
) {
    let d = state.status_details.clone();
    let rows: [(&str, &str); 11] = [
        ("网络延迟", &d.rtt_text),
        ("画面延迟", &d.frame_latency_text),
        ("实时帧率", &d.fps_text),
        ("带宽占用", &d.bitrate_text),
        ("丢包率", &d.loss_text),
        ("传输通道", &d.channel_text),
        ("对端地址", &d.remote_addr_text),
        ("客户端版本", &d.app_version_text),
        ("画面规格", &d.resolution_text),
        ("编解码器", &d.codec_text),
        ("采集方式", &d.capture_text),
    ];

    let pw = sc(368, s).min(w.saturating_sub(sc(16, s)));
    let row_h = sc(24, s);
    let has_note = d.active_note.as_deref().is_some_and(|n| !n.is_empty());
    let ph = sc(48, s)
        + (rows.len() as u32) * row_h
        + if has_note { sc(28, s) } else { 0 }
        + sc(12, s);
    let px = if state.is_fullscreen {
        state
            .status_pill_x
            .saturating_sub(pw)
            .min(w.saturating_sub(pw + sc(8, s)))
            .max(sc(8, s))
    } else {
        state
            .status_pill_x
            .min(w.saturating_sub(pw + sc(8, s)))
            .max(sc(8, s))
    };
    let rad = sc(14, s);

    draw_soft_shadow(buf, w, h, px, pop_y, pw, ph, rad, s, 48);
    blend_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [255, 255, 255, 254]);
    stroke_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [203, 213, 225, 255]);
    state.hits.push(HitTarget {
        x: px,
        y: pop_y,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let pad = sc(16, s);
    let inner_w = pw.saturating_sub(pad * 2);
    let mut cy = pop_y + sc(13, s);

    // Header row: bold title + signal quality badge (+ "← 控制" shortcut when in fullscreen)
    let (_, title_h) = measure_text(te, "连接状态详情", f_lg, true);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w.saturating_sub(sc(140, s)),
        "连接状态详情",
        f_lg,
        true,
        [15, 23, 42, 255],
    );
    let mut hdr_rx = px + pw - pad;
    if state.is_fullscreen {
        let back_lbl = "← 控制";
        let (btw, _) = measure_text(te, back_lbl, f_sm, true);
        let back_w = btw + sc(14, s);
        let back_h = sc(24, s);
        let back_x = hdr_rx.saturating_sub(back_w);
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            back_x,
            cy.saturating_sub(sc(1, s)),
            back_w,
            back_h,
            back_lbl,
            f_sm,
            false,
            hover,
            OverlayClick::TogglePopover(OverlayPopover::Control),
        );
        hdr_rx = back_x.saturating_sub(sc(6, s));
    }
    let (badge_txt, badge_bg, badge_fg) = if d.signal_level <= 1 {
        ("连接波动", [255, 228, 230, 255], [190, 18, 60, 255])
    } else if d.signal_level == 2 || state.hud_warn {
        ("网络一般", [254, 243, 199, 255], [180, 83, 9, 255])
    } else if d.signal_level == 3 {
        ("连接良好", [220, 252, 231, 255], [21, 128, 61, 255])
    } else {
        ("极速稳定", [209, 250, 229, 255], [4, 120, 87, 255])
    };
    let (btw, bth) = measure_text(te, badge_txt, f_sm, true);
    let bw = btw + sc(14, s);
    let bh = bth + sc(6, s);
    let bx = hdr_rx.saturating_sub(bw);
    blend_rounded_rect(buf, w, h, bx, cy, bw, bh, sc(7, s), badge_bg);
    draw_label(
        buf,
        te,
        w,
        h,
        bx + sc(7, s),
        cy + sc(3, s),
        btw + sc(2, s),
        badge_txt,
        f_sm,
        true,
        badge_fg,
    );
    cy += title_h.max(bh) + sc(9, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, [226, 232, 240, 255]);
    cy += sc(8, s);

    let key_w = sc(84, s);
    let val_x = px + pad + key_w;
    let val_max_w = inner_w.saturating_sub(key_w);

    for (i, &(k, v)) in rows.iter().enumerate() {
        if i % 2 == 1 {
            blend_rounded_rect(
                buf,
                w,
                h,
                px + sc(10, s),
                cy,
                pw.saturating_sub(sc(20, s)),
                row_h,
                sc(6, s),
                [248, 250, 252, 255],
            );
        }
        let (_, kh) = measure_text(te, k, f_sm, false);
        let is_emphasis = i == 0 || i == 1 || i == 2 || i == 5;
        let (_, vh) = measure_text(te, v, f_md, is_emphasis);
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad,
            cy + (row_h.saturating_sub(kh)) / 2,
            key_w.saturating_sub(sc(6, s)),
            k,
            f_sm,
            false,
            [71, 85, 105, 255],
        );
        let v_col = if i == 0 || i == 1 || i == 2 {
            [15, 23, 42, 255]
        } else if i == 5 {
            [37, 99, 235, 255]
        } else {
            [30, 41, 59, 255]
        };
        draw_label(
            buf,
            te,
            w,
            h,
            val_x,
            cy + (row_h.saturating_sub(vh)) / 2,
            val_max_w,
            v,
            f_md,
            is_emphasis,
            v_col,
        );
        cy += row_h;
    }

    if let Some(ref note) = d.active_note {
        if !note.is_empty() {
            cy += sc(5, s);
            let note_h = sc(22, s);
            blend_rounded_rect(
                buf,
                w,
                h,
                px + pad,
                cy,
                inner_w,
                note_h,
                sc(6, s),
                [239, 246, 255, 255],
            );
            let (_, nh) = measure_text(te, note, f_sm, true);
            draw_label(
                buf,
                te,
                w,
                h,
                px + pad + sc(8, s),
                cy + (note_h.saturating_sub(nh)) / 2,
                inner_w.saturating_sub(sc(16, s)),
                note,
                f_sm,
                true,
                [29, 78, 216, 255],
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_control_popover(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    pop_y: u32,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    hover: Option<(u32, u32)>,
    state: &mut OverlayState,
) {
    let pw = sc(380, s).min(w.saturating_sub(sc(16, s)));
    let pad = sc(16, s);
    let inner_w = pw.saturating_sub(pad * 2);
    let gap = sc(6, s);
    let rh = sc(28, s);
    let sec_h = sc(19, s);

    // Exact dynamic popover height matching all rendered rows cleanly
    let fs_extra = if state.is_fullscreen {
        rh + sc(10, s) + sec_h + rh + sc(10, s) + sc(10, s)
    } else {
        0
    };
    let vdd_extra = if state.vdd_enabled {
        rh + sc(6, s) + rh + sc(10, s)
    } else {
        rh + sc(10, s)
    };
    let raw_ph = sc(14, s)
        + sc(38, s)
        + fs_extra
        + (sec_h + rh + sc(10, s)) // Quality
        + (sec_h + rh * 2 + sc(5, s) + sc(10, s)) // Resolution
        + (sec_h + rh + sc(10, s)) // Scale + Fullscreen
        + (rh + sc(10, s)) // FPS
        + vdd_extra // VDD
        + sc(10, s) // Divider
        + (sec_h + rh * 2 + sc(5, s) + sc(6, s) + rh) // Shortcuts + input
        + sc(14, s);
    let ph = raw_ph.min(h.saturating_sub(pop_y + sc(8, s)).max(sc(260, s)));

    let px = if state.control_btn_right_x > 0 {
        state
            .control_btn_right_x
            .saturating_sub(pw)
            .min(w.saturating_sub(pw + sc(8, s)))
            .max(sc(8, s))
    } else {
        w.saturating_sub(pw + sc(8, s)).max(sc(8, s))
    };
    let rad = sc(14, s);
    draw_soft_shadow(buf, w, h, px, pop_y, pw, ph, rad, s, 50);
    blend_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [255, 255, 255, 254]);
    stroke_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [203, 213, 225, 255]);
    state.hits.push(HitTarget {
        x: px,
        y: pop_y,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let mut cy = pop_y + sc(14, s);

    // Header row: Bold "远程控制中心" + Live telemetry status pill -> StatusDetails
    let (_, title_h) = measure_text(te, "远程控制中心", f_lg, true);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy + sc(2, s),
        inner_w.saturating_sub(sc(156, s)),
        "远程控制中心",
        f_lg,
        true,
        [15, 23, 42, 255],
    );
    let stat_lbl = format!("{} · 详情", state.hud_pill_text);
    let (stw, sth) = measure_text(te, &stat_lbl, f_sm, true);
    let pill_w = (stw + sc(20, s)).min(sc(168, s));
    let pill_h = sc(24, s);
    let pill_x = px + pw - pad - pill_w;
    let pill_hov = rect_hovered(hover, pill_x, cy, pill_w, pill_h);
    let (p_bg, p_bd, p_fg) = if pill_hov {
        ([219, 234, 254, 255], [59, 130, 246, 255], [29, 78, 216, 255])
    } else {
        ([239, 246, 255, 255], [191, 219, 254, 255], [37, 99, 235, 255])
    };
    blend_rounded_rect(buf, w, h, pill_x, cy, pill_w, pill_h, pill_h / 2, p_bg);
    stroke_rounded_rect(buf, w, h, pill_x, cy, pill_w, pill_h, pill_h / 2, p_bd);
    draw_label(
        buf,
        te,
        w,
        h,
        pill_x + sc(10, s),
        cy + (pill_h.saturating_sub(sth)) / 2,
        pill_w.saturating_sub(sc(16, s)),
        &stat_lbl,
        f_sm,
        true,
        p_fg,
    );
    state.hits.push(HitTarget {
        x: pill_x,
        y: cy,
        w: pill_w,
        h: pill_h,
        action: OverlayClick::TogglePopover(OverlayPopover::StatusDetails),
    });

    cy += title_h.max(pill_h) + sc(8, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, [226, 232, 240, 255]);
    cy += sc(10, s);

    // Fullscreen-Only Quick Actions & Screen Switcher (since top bar is hidden in fullscreen!)
    if state.is_fullscreen {
        let q_gap = sc(6, s);
        let qw = (inner_w.saturating_sub(q_gap * 3)) / 4;
        let aud_lbl = if state.audio_muted { "已静音" } else { "声音 开" };
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad,
            cy,
            qw,
            rh,
            aud_lbl,
            f_sm,
            !state.audio_muted,
            hover,
            OverlayClick::ToggleAudio,
        );
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + (qw + q_gap),
            cy,
            qw,
            rh,
            "文件快传",
            f_sm,
            state.show_files,
            hover,
            OverlayClick::ToggleFiles,
        );
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + (qw + q_gap) * 2,
            cy,
            qw,
            rh,
            "退出全屏",
            f_sm,
            false,
            hover,
            OverlayClick::ToggleFullscreen,
        );
        // Crimson-accented Disconnect button
        let disc_x = px + pad + (qw + q_gap) * 3;
        let disc_w = (px + pad + inner_w).saturating_sub(disc_x);
        let disc_hov = rect_hovered(hover, disc_x, cy, disc_w, rh);
        let disc_rad = sc(8, s);
        blend_rounded_rect(
            buf,
            w,
            h,
            disc_x,
            cy,
            disc_w,
            rh,
            disc_rad,
            if disc_hov {
                [225, 29, 72, 255]
            } else {
                [255, 241, 242, 255]
            },
        );
        stroke_rounded_rect(
            buf,
            w,
            h,
            disc_x,
            cy,
            disc_w,
            rh,
            disc_rad,
            if disc_hov {
                [190, 18, 60, 255]
            } else {
                [253, 164, 175, 255]
            },
        );
        let (dtw, dth) = measure_text(te, "断开连接", f_sm, true);
        draw_label(
            buf,
            te,
            w,
            h,
            disc_x + disc_w.saturating_sub(dtw) / 2,
            cy + rh.saturating_sub(dth) / 2,
            disc_w.saturating_sub(sc(4, s)),
            "断开连接",
            f_sm,
            true,
            if disc_hov {
                [255, 255, 255, 255]
            } else {
                [225, 29, 72, 255]
            },
        );
        state.hits.push(HitTarget {
            x: disc_x,
            y: cy,
            w: disc_w,
            h: rh,
            action: OverlayClick::RequestDisconnect,
        });
        cy += rh + sc(10, s);

        // Monitor switcher row inside fullscreen Control Menu
        draw_section_header(buf, te, w, h, s, px + pad, cy, inner_w, "切换远端屏幕", f_sm);
        cy += sec_h;
        let total_mons = state.monitor_count.max(1);
        let mut mx = px + pad;
        let m_limit = px + pad + inner_w;
        for idx in 0..total_mons {
            let is_cur = state.active_monitor == idx;
            let is_vdd_tab = (state.active_is_vdd && is_cur)
                || (state.vdd_enabled && state.known_vdd_monitor == Some(idx));
            let mlbl = if is_vdd_tab {
                "虚拟屏".to_string()
            } else {
                format!("屏幕 {}", idx + 1)
            };
            let (tw, _) = measure_text(te, &mlbl, f_sm, true);
            let mw = (tw + sc(20, s)).max(sc(66, s));
            if mx + mw > m_limit {
                break;
            }
            draw_choice_btn(
                buf,
                te,
                &mut state.hits,
                w,
                h,
                s,
                mx,
                cy,
                mw,
                rh,
                &mlbl,
                f_sm,
                is_cur,
                hover,
                OverlayClick::SelectMonitor(idx),
            );
            mx += mw + gap;
        }
        if !state.vdd_enabled {
            let v_lbl = "+ 虚拟屏";
            let (tw, _) = measure_text(te, v_lbl, f_sm, true);
            let vw = (tw + sc(18, s)).max(sc(72, s));
            if mx + vw <= m_limit {
                draw_choice_btn(
                    buf,
                    te,
                    &mut state.hits,
                    w,
                    h,
                    s,
                    mx,
                    cy,
                    vw,
                    rh,
                    v_lbl,
                    f_sm,
                    false,
                    hover,
                    OverlayClick::ToggleVdd,
                );
            }
        }
        cy += rh + sc(10, s);
        blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, [226, 232, 240, 255]);
        cy += sc(10, s);
    }

    // 1. Quality strategy
    draw_section_header(buf, te, w, h, s, px + pad, cy, inner_w, "画质策略", f_sm);
    cy += sec_h;
    let sw = (inner_w.saturating_sub(gap * 2)) / 3;
    for (idx, &(mode, lbl)) in
        std::hint::black_box(&[(0u8, "办公锐利"), (1, "极致跟手"), (2, "4:4:4 原画")][..])
            .iter()
            .enumerate()
    {
        let bx = px + pad + (idx as u32) * (sw + gap);
        if mode == 2 && !state.yuv444_supported {
            let r_btn = sc(8, s);
            blend_rounded_rect(buf, w, h, bx, cy, sw, rh, r_btn, [241, 245, 249, 255]);
            stroke_rounded_rect(buf, w, h, bx, cy, sw, rh, r_btn, [226, 232, 240, 255]);
            let dis_lbl = "4:4:4(不支持)";
            let (tw, th) = measure_text(te, dis_lbl, f_sm, false);
            let tx = bx + sw.saturating_sub(tw) / 2;
            let ty = cy + rh.saturating_sub(th) / 2;
            draw_label(
                buf,
                te,
                w,
                h,
                tx,
                ty,
                sw.saturating_sub(sc(4, s)),
                dis_lbl,
                f_sm,
                false,
                [148, 163, 184, 255],
            );
            state.hits.push(HitTarget {
                x: bx,
                y: cy,
                w: sw,
                h: rh,
                action: OverlayClick::SetDegradeMode(mode),
            });
        } else {
            draw_choice_btn(
                buf,
                te,
                &mut state.hits,
                w,
                h,
                s,
                bx,
                cy,
                sw,
                rh,
                lbl,
                f_sm,
                state.degrade_mode == mode,
                hover,
                OverlayClick::SetDegradeMode(mode),
            );
        }
    }
    cy += rh + sc(10, s);

    // 2. Resolution cap
    draw_section_header(
        buf,
        te,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        "编码分辨率上限 (Ctrl+Alt+R)",
        f_sm,
    );
    cy += sec_h;
    let res_items = [
        (StreamResolution::Native, "原生"),
        (StreamResolution::Auto, "匹配窗口"),
        (StreamResolution::Fixed2160p, "4K"),
        (StreamResolution::Fixed1440p, "2K"),
        (StreamResolution::Fixed1080p, "1080p"),
        (StreamResolution::Fixed720p, "720p"),
    ];
    let rw = (inner_w.saturating_sub(gap * 2)) / 3;
    for (i, &(r, lbl)) in std::hint::black_box(&res_items[..]).iter().enumerate() {
        let col = (i % 3) as u32;
        let row = (i / 3) as u32;
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + col * (rw + gap),
            cy + row * (rh + sc(5, s)),
            rw,
            rh,
            lbl,
            f_sm,
            state.resolution == r,
            hover,
            OverlayClick::SetResolution(r),
        );
    }
    cy += rh * 2 + sc(5, s) + sc(10, s);

    // 3. Scale mode + Fullscreen toggle
    draw_section_header(
        buf,
        te,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        "画面缩放与全屏 (Ctrl+Alt+S / Ctrl+Alt+F)",
        f_sm,
    );
    cy += sec_h;
    let fs_lbl = if state.is_fullscreen { "退出全屏" } else { "全屏" };
    let sc_gap = sc(5, s);
    let sc_w = (inner_w.saturating_sub(sc_gap * 4)) / 5;
    let scale_items = [
        (DisplayScaleMode::Fit, "适应"),
        (DisplayScaleMode::Original100, "1:1"),
        (DisplayScaleMode::Zoom150, "150%"),
        (DisplayScaleMode::Stretch, "铺满"),
    ];
    for (i, &(m, lbl)) in std::hint::black_box(&scale_items[..]).iter().enumerate() {
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + (i as u32) * (sc_w + sc_gap),
            cy,
            sc_w,
            rh,
            lbl,
            f_sm,
            state.scale_mode == m,
            hover,
            OverlayClick::SetScale(m),
        );
    }
    let fs_x = px + pad + 4 * (sc_w + sc_gap);
    let fs_w = (px + pad + inner_w).saturating_sub(fs_x);
    draw_choice_btn(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        fs_x,
        cy,
        fs_w,
        rh,
        fs_lbl,
        f_sm,
        state.is_fullscreen,
        hover,
        OverlayClick::ToggleFullscreen,
    );
    cy += rh + sc(10, s);

    // 4. Max FPS row
    draw_section_header(buf, te, w, h, s, px + pad, cy + sc(6, s), sc(84, s), "最高帧率", f_sm);
    let fw = sc(58, s);
    let fps_opts = [(0u8, "Auto"), (30, "30fps"), (60, "60fps"), (120, "120fps")];
    let mut fx = px + pad + inner_w.saturating_sub(fw * 4 + sc(5, s) * 3);
    for &(f, lbl) in std::hint::black_box(&fps_opts[..]).iter() {
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            fx,
            cy,
            fw,
            rh,
            lbl,
            f_sm,
            state.fps_cap == f,
            hover,
            OverlayClick::SetFpsCap(f),
        );
        fx += fw + sc(5, s);
    }
    cy += rh + sc(10, s);

    // 5. Virtual Display (MttVDD) controls
    if state.vdd_enabled {
        draw_section_header(buf, te, w, h, s, px + pad, cy + sc(6, s), sc(84, s), "虚拟屏超分", f_sm);
        let vbw = sc(58, s);
        let res_opts = [
            ("4K", 3840u32, 2160u32),
            ("2K", 2560, 1440),
            ("1080P", 1920, 1080),
        ];
        let mut vx = px + pad + inner_w.saturating_sub(vbw * 4 + sc(5, s) * 3);
        for &(lbl, rw_v, rh_v) in std::hint::black_box(&res_opts[..]).iter() {
            draw_choice_btn(
                buf,
                te,
                &mut state.hits,
                w,
                h,
                s,
                vx,
                cy,
                vbw,
                rh,
                lbl,
                f_sm,
                state.vdd_dims == (rw_v, rh_v),
                hover,
                OverlayClick::SetVddRes(rw_v, rh_v),
            );
            vx += vbw + sc(5, s);
        }
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            vx,
            cy,
            vbw,
            rh,
            "关闭",
            f_sm,
            false,
            hover,
            OverlayClick::ToggleVdd,
        );
        cy += rh + sc(6, s);

        draw_section_header(buf, te, w, h, s, px + pad, cy + sc(6, s), sc(84, s), "虚拟屏 DPI", f_sm);
        let dpi_opts = [100u16, 150, 200, 250];
        let mut dx = px + pad + inner_w.saturating_sub(vbw * 4 + sc(5, s) * 3);
        for &d in std::hint::black_box(&dpi_opts[..]).iter() {
            let dlbl = format!("{d}%");
            draw_choice_btn(
                buf,
                te,
                &mut state.hits,
                w,
                h,
                s,
                dx,
                cy,
                vbw,
                rh,
                &dlbl,
                f_sm,
                state.vdd_dpi == d,
                hover,
                OverlayClick::SetVddDpi(d),
            );
            dx += vbw + sc(5, s);
        }
        cy += rh + sc(10, s);
    } else {
        draw_section_header(
            buf,
            te,
            w,
            h,
            s,
            px + pad,
            cy + sc(6, s),
            sc(210, s),
            "MttVDD 虚拟第二屏 (Ctrl+Alt+V)",
            f_sm,
        );
        let on_w = sc(118, s);
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + inner_w.saturating_sub(on_w),
            cy,
            on_w,
            rh,
            "开启 4K 虚拟屏",
            f_sm,
            false,
            hover,
            OverlayClick::ToggleVdd,
        );
        cy += rh + sc(10, s);
    }

    // Divider
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, [226, 232, 240, 255]);
    cy += sc(10, s);

    // 6. System shortcuts + input control toggles
    draw_section_header(
        buf,
        te,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        "系统快捷键与输入控制",
        f_sm,
    );
    cy += sec_h;

    let cw = (inner_w.saturating_sub(gap)) / 2;
    let combos = [
        ("Ctrl+Alt+Del", OverlayClick::SendCtrlAltDel),
        ("Win 开始菜单", OverlayClick::SendCombo("win")),
        ("任务管理器", OverlayClick::SendCombo("taskmgr")),
        ("锁定电脑 (Win+L)", OverlayClick::SendCombo("lock")),
    ];
    for (i, &(lbl, ref act)) in std::hint::black_box(&combos[..]).iter().enumerate() {
        let col = (i % 2) as u32;
        let row = (i / 2) as u32;
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + col * (cw + gap),
            cy + row * (rh + sc(5, s)),
            cw,
            rh,
            lbl,
            f_sm,
            false,
            hover,
            act.clone(),
        );
    }
    cy += rh * 2 + sc(5, s) + sc(6, s);

    let rel_lbl = if state.relative_mouse {
        "相对鼠标: 已开启"
    } else {
        "相对鼠标: 关闭"
    };
    draw_choice_btn(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        cw,
        rh,
        rel_lbl,
        f_sm,
        state.relative_mouse,
        hover,
        OverlayClick::ToggleRelativeMouse,
    );
    let grab_lbl = if state.sys_key_grab {
        "系统键拦截: 开启"
    } else {
        "系统键拦截: 暂停"
    };
    draw_choice_btn(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad + cw + gap,
        cy,
        cw,
        rh,
        grab_lbl,
        f_sm,
        state.sys_key_grab,
        hover,
        OverlayClick::ToggleSysKeyGrab,
    );
    let _ = f_md;
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_disconnect_modal(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    state: &mut OverlayState,
) {
    // Subtle light-frosted scrim that blocks clicks to video or top bar while open
    blend_rounded_rect(buf, w, h, 0, 0, w, h, 0, [15, 23, 42, 72]);
    state.hits.push(HitTarget {
        x: 0,
        y: 0,
        w,
        h,
        action: OverlayClick::Swallow,
    });

    let mw = sc(372, s).min(w.saturating_sub(sc(24, s)));
    let mh = sc(164, s);
    let mx = w.saturating_sub(mw) / 2;
    let my = h.saturating_sub(mh) / 2;
    let rad = sc(14, s);

    draw_soft_shadow(buf, w, h, mx, my, mw, mh, rad, s, 60);
    blend_rounded_rect(buf, w, h, mx, my, mw, mh, rad, [255, 255, 255, 255]);
    stroke_rounded_rect(buf, w, h, mx, my, mw, mh, rad, [203, 213, 225, 255]);

    let pad = sc(20, s);
    let inner_w = mw.saturating_sub(pad * 2);

    // Accent exit-doorway badge + title
    let badge_sz = sc(28, s);
    blend_rounded_rect(
        buf,
        w,
        h,
        mx + pad,
        my + sc(18, s),
        badge_sz,
        badge_sz,
        sc(8, s),
        [255, 241, 242, 255],
    );
    stroke_rounded_rect(
        buf,
        w,
        h,
        mx + pad,
        my + sc(18, s),
        badge_sz,
        badge_sz,
        sc(8, s),
        [253, 164, 175, 255],
    );
    draw_icon_disconnect_exit(
        buf,
        w,
        h,
        (mx + pad) as f32 + badge_sz as f32 * 0.5,
        (my + sc(18, s)) as f32 + badge_sz as f32 * 0.5,
        s,
        [225, 29, 72, 255],
    );

    let title = "确认断开远程连接？";
    let (_, t_h) = measure_text(te, title, f_lg, true);
    draw_label(
        buf,
        te,
        w,
        h,
        mx + pad + badge_sz + sc(10, s),
        my + sc(18, s) + (badge_sz.saturating_sub(t_h)) / 2,
        inner_w.saturating_sub(badge_sz + sc(10, s)),
        title,
        f_lg,
        true,
        [15, 23, 42, 255],
    );

    draw_label(
        buf,
        te,
        w,
        h,
        mx + pad,
        my + sc(58, s),
        inner_w,
        "断开后将立即结束本次远控会话，双方自动关闭远控窗口。",
        f_md,
        false,
        [71, 85, 105, 250],
    );
    draw_label(
        buf,
        te,
        w,
        h,
        mx + pad,
        my + sc(79, s),
        inner_w,
        "按 Esc 取消，按 Enter 确认断开",
        f_sm,
        false,
        [100, 116, 139, 245],
    );

    let btn_w = sc(96, s);
    let btn_h = sc(32, s);
    let btn_y = my + mh - sc(18, s) - btn_h;
    let confirm_x = mx + mw - pad - btn_w;
    let cancel_x = confirm_x.saturating_sub(btn_w + sc(10, s));
    let btn_rad = sc(8, s);

    // [取消]
    let modal_hov = state.hover_pos;
    let cancel_hov = rect_hovered(modal_hov, cancel_x, btn_y, btn_w, btn_h);
    blend_rounded_rect(
        buf,
        w,
        h,
        cancel_x,
        btn_y,
        btn_w,
        btn_h,
        btn_rad,
        if cancel_hov {
            [226, 232, 240, 255]
        } else {
            [241, 245, 249, 255]
        },
    );
    stroke_rounded_rect(buf, w, h, cancel_x, btn_y, btn_w, btn_h, btn_rad, [203, 213, 225, 255]);
    let (ctw, cth) = measure_text(te, "取消", f_md, true);
    draw_label(
        buf,
        te,
        w,
        h,
        cancel_x + btn_w.saturating_sub(ctw) / 2,
        btn_y + btn_h.saturating_sub(cth) / 2,
        btn_w.saturating_sub(sc(6, s)),
        "取消",
        f_md,
        true,
        [30, 41, 59, 255],
    );
    state.hits.push(HitTarget {
        x: cancel_x,
        y: btn_y,
        w: btn_w,
        h: btn_h,
        action: OverlayClick::CancelDisconnect,
    });

    // [确认断开]
    let ok_hov = rect_hovered(modal_hov, confirm_x, btn_y, btn_w, btn_h);
    blend_rounded_rect(
        buf,
        w,
        h,
        confirm_x,
        btn_y,
        btn_w,
        btn_h,
        btn_rad,
        if ok_hov {
            [190, 18, 60, 255]
        } else {
            [225, 29, 72, 255]
        },
    );
    stroke_rounded_rect(
        buf,
        w,
        h,
        confirm_x,
        btn_y,
        btn_w,
        btn_h,
        btn_rad,
        [190, 18, 60, 255],
    );
    let (okw, okh) = measure_text(te, "确认断开", f_md, true);
    draw_label(
        buf,
        te,
        w,
        h,
        confirm_x + btn_w.saturating_sub(okw) / 2,
        btn_y + btn_h.saturating_sub(okh) / 2,
        btn_w.saturating_sub(sc(6, s)),
        "确认断开",
        f_md,
        true,
        [255, 255, 255, 255],
    );
    state.hits.push(HitTarget {
        x: confirm_x,
        y: btn_y,
        w: btn_w,
        h: btn_h,
        action: OverlayClick::ConfirmDisconnect,
    });
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_files_drawer(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    top_y: u32,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    hover: Option<(u32, u32)>,
    state: &mut OverlayState,
) {
    let pw = sc(372, s).min(w.saturating_sub(sc(20, s)));
    let py = top_y + sc(6, s);
    let ph = h.saturating_sub(py + sc(12, s)).max(sc(180, s));
    let px = w.saturating_sub(pw + sc(8, s));
    let rad = sc(14, s);

    draw_soft_shadow(buf, w, h, px, py, pw, ph, rad, s, 48);
    blend_rounded_rect(buf, w, h, px, py, pw, ph, rad, [255, 255, 255, 254]);
    stroke_rounded_rect(buf, w, h, px, py, pw, ph, rad, [203, 213, 225, 255]);
    state.hits.push(HitTarget {
        x: px,
        y: py,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let pad = sc(14, s);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        py + sc(11, s),
        pw.saturating_sub(sc(188, s)),
        "远程文件快传",
        f_lg,
        true,
        [15, 23, 42, 255],
    );

    let nav_btns = [
        ("上级", sc(46, s), OverlayClick::FileUp),
        ("盘符", sc(46, s), OverlayClick::FileRoots),
        ("刷新", sc(46, s), OverlayClick::FileRefresh),
        ("X", sc(28, s), OverlayClick::FileClose),
    ];
    let mut nx = px + pw - pad;
    let btn_h = sc(26, s);
    for &(lbl, bw, ref act) in std::hint::black_box(&nav_btns[..]).iter().rev() {
        nx = nx.saturating_sub(bw);
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            nx,
            py + sc(8, s),
            bw,
            btn_h,
            lbl,
            f_sm,
            false,
            hover,
            act.clone(),
        );
        nx = nx.saturating_sub(sc(5, s));
    }

    let cwd_label = if state.file_cwd.is_empty() {
        "正在读取远端目录...".to_string()
    } else {
        state.file_cwd.clone()
    };
    let bar_y = py + sc(38, s);
    blend_rounded_rect(
        buf,
        w,
        h,
        px + pad,
        bar_y,
        pw - pad * 2,
        sc(24, s),
        sc(6, s),
        [241, 245, 249, 255],
    );
    stroke_rounded_rect(
        buf,
        w,
        h,
        px + pad,
        bar_y,
        pw - pad * 2,
        sc(24, s),
        sc(6, s),
        [203, 213, 225, 255],
    );
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad + sc(8, s),
        bar_y + sc(4, s),
        pw - pad * 2 - sc(16, s),
        &cwd_label,
        f_sm,
        false,
        [51, 65, 85, 250],
    );

    let mut row_y = bar_y + sc(30, s);
    if let Some(ref err) = state.file_error {
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad,
            row_y,
            pw - pad * 2,
            err,
            f_sm,
            false,
            [220, 38, 38, 255],
        );
        row_y += sc(20, s);
    }

    let footer_h = sc(44, s);
    let max_y = py + ph - footer_h;
    let row_h = sc(26, s);

    for entry in state.file_entries.iter().take(24) {
        if row_y + row_h > max_y {
            break;
        }
        let (bg, bd) = if entry.is_dir {
            ([239, 246, 255, 255], [191, 219, 254, 255])
        } else {
            ([248, 250, 252, 255], [226, 232, 240, 255])
        };
        blend_rounded_rect(
            buf,
            w,
            h,
            px + pad,
            row_y,
            pw - pad * 2,
            row_h,
            sc(7, s),
            bg,
        );
        stroke_rounded_rect(
            buf,
            w,
            h,
            px + pad,
            row_y,
            pw - pad * 2,
            row_h,
            sc(7, s),
            bd,
        );
        let prefix = if entry.is_dir { "[目录] " } else { "[下载] " };
        let color = if entry.is_dir {
            [29, 78, 216, 255]
        } else {
            [30, 41, 59, 255]
        };
        let size_str = if entry.is_dir {
            String::new()
        } else if entry.size >= 1024 * 1024 {
            format!(" ({:.1} MB)", entry.size as f64 / (1024.0 * 1024.0))
        } else {
            format!(" ({} KB)", (entry.size + 1023) / 1024)
        };
        let line = format!("{prefix}{}{size_str}", entry.name);
        let (_, th) = measure_text(te, &line, f_md, false);
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad + sc(8, s),
            row_y + (row_h.saturating_sub(th)) / 2,
            pw - pad * 2 - sc(16, s),
            &line,
            f_md,
            false,
            color,
        );
        state.hits.push(HitTarget {
            x: px + pad,
            y: row_y,
            w: pw - pad * 2,
            h: row_h,
            action: if entry.is_dir {
                OverlayClick::FileOpenDir(entry.path.clone())
            } else {
                OverlayClick::FilePull(entry.path.clone())
            },
        });
        row_y += row_h + sc(4, s);
    }

    let foot_y = py + ph - sc(36, s);
    let hint = state
        .file_status
        .as_deref()
        .unwrap_or("拖拽本地文件到窗口即可极速发送至被控端 (BLAKE3 校验)");
    let foot_col = if state.file_status.is_some() {
        [5, 150, 105, 255]
    } else {
        [100, 116, 139, 245]
    };
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        foot_y + sc(6, s),
        pw - pad * 2,
        hint,
        f_sm,
        false,
        foot_col,
    );
}

// ============================================================================
// Anti-Aliased SDF Geometric Primitives & Vector Icons (Zero Emoji Font Issues)
// ============================================================================

#[inline]
fn blend_pixel(dst: &mut [u8], src: [u8; 4]) {
    let sa = u32::from(src[3]);
    if sa == 0 {
        return;
    }
    if sa == 255 || dst[3] == 0 {
        dst.copy_from_slice(&src);
        return;
    }
    let da = u32::from(dst[3]);
    let inv_sa = 255 - sa;
    let out_a = sa + (da * inv_sa + 127) / 255;
    if out_a == 0 {
        return;
    }
    for c in 0..3 {
        let pm = u32::from(src[c]) * sa + ((u32::from(dst[c]) * da * inv_sa + 127) / 255);
        dst[c] = ((pm + out_a / 2) / out_a).min(255) as u8;
    }
    dst[3] = out_a.min(255) as u8;
}

#[inline]
fn rounded_rect_sdf_alpha(px: f32, py: f32, x: f32, y: f32, rw: f32, rh: f32, r: f32) -> f32 {
    let cx = x + rw * 0.5;
    let cy = y + rh * 0.5;
    let hx = rw * 0.5 - r;
    let hy = rh * 0.5 - r;
    let dx = (px - cx).abs() - hx;
    let dy = (py - cy).abs() - hy;
    let outside = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt();
    let inside = dx.max(dy).min(0.0);
    let dist = outside + inside - r;
    (0.5 - dist).clamp(0.0, 1.0)
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn blend_rounded_rect(
    buf: &mut [u8],
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    rw: u32,
    rh: u32,
    radius: u32,
    c: [u8; 4],
) {
    if rw == 0 || rh == 0 || c[3] == 0 {
        return;
    }
    let r = (radius.min(rw / 2).min(rh / 2)) as f32;
    let x1 = (x + rw).min(w);
    let y1 = (y + rh).min(h);
    let xf = x as f32;
    let yf = y as f32;
    let rwf = rw as f32;
    let rhf = rh as f32;

    for py in y.min(h)..y1 {
        let row = (py * w) as usize;
        let in_y_mid = (py >= y + radius) && (py + radius < y + rh);
        for px in x.min(w)..x1 {
            let idx = (row + px as usize) * 4;
            if in_y_mid || ((px >= x + radius) && (px + radius < x + rw)) {
                blend_pixel(&mut buf[idx..idx + 4], c);
            } else {
                let cov =
                    rounded_rect_sdf_alpha(px as f32 + 0.5, py as f32 + 0.5, xf, yf, rwf, rhf, r);
                if cov > 0.01 {
                    let sa = ((c[3] as f32) * cov).round() as u8;
                    blend_pixel(&mut buf[idx..idx + 4], [c[0], c[1], c[2], sa]);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn stroke_rounded_rect(
    buf: &mut [u8],
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    rw: u32,
    rh: u32,
    radius: u32,
    c: [u8; 4],
) {
    if rw < 2 || rh < 2 || c[3] == 0 {
        return;
    }
    let r = (radius.min(rw / 2).min(rh / 2)) as f32;
    let x1 = (x + rw).min(w);
    let y1 = (y + rh).min(h);
    let xf = x as f32;
    let yf = y as f32;
    let rwf = rw as f32;
    let rhf = rh as f32;
    let ri = (r - 1.0).max(0.0);

    for py in y.min(h)..y1 {
        let row = (py * w) as usize;
        let y_edge = py <= y + radius + 1 || py + radius + 2 >= y + rh;
        for px in x.min(w)..x1 {
            let x_edge = px <= x + radius + 1 || px + radius + 2 >= x + rw;
            if !y_edge && !x_edge {
                continue;
            }
            let pxf = px as f32 + 0.5;
            let pyf = py as f32 + 0.5;
            let outer = rounded_rect_sdf_alpha(pxf, pyf, xf, yf, rwf, rhf, r);
            let inner =
                rounded_rect_sdf_alpha(pxf, pyf, xf + 1.0, yf + 1.0, rwf - 2.0, rhf - 2.0, ri);
            let ring = (outer - inner).clamp(0.0, 1.0);
            if ring > 0.02 {
                let idx = (row + px as usize) * 4;
                let sa = ((c[3] as f32) * ring).round() as u8;
                blend_pixel(&mut buf[idx..idx + 4], [c[0], c[1], c[2], sa]);
            }
        }
    }
}

#[inline(never)]
fn fill_circle_f(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, r: f32, c: [u8; 4]) {
    let min_x = (cx - r - 1.5).floor().max(0.0) as u32;
    let max_x = ((cx + r + 1.5).ceil().max(0.0) as u32).min(w.saturating_sub(1));
    let min_y = (cy - r - 1.5).floor().max(0.0) as u32;
    let max_y = ((cy + r + 1.5).ceil().max(0.0) as u32).min(h.saturating_sub(1));
    for py in min_y..=max_y {
        for px in min_x..=max_x {
            let dx = (px as f32 + 0.5) - cx;
            let dy = (py as f32 + 0.5) - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let cov = (r + 0.5 - dist).clamp(0.0, 1.0);
            if cov > 0.02 {
                let idx = ((py * w + px) as usize) * 4;
                let sa = ((c[3] as f32) * cov).round() as u8;
                blend_pixel(&mut buf[idx..idx + 4], [c[0], c[1], c[2], sa]);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_segment_aa(
    buf: &mut [u8],
    w: u32,
    h: u32,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    half_thick: f32,
    c: [u8; 4],
) {
    if c[3] == 0 || w == 0 || h == 0 {
        return;
    }
    let pad = half_thick + 1.5;
    let min_x = (x0.min(x1) - pad).floor().max(0.0) as u32;
    let max_x = ((x0.max(x1) + pad).ceil().max(0.0) as u32).min(w.saturating_sub(1));
    let min_y = (y0.min(y1) - pad).floor().max(0.0) as u32;
    let max_y = ((y0.max(y1) + pad).ceil().max(0.0) as u32).min(h.saturating_sub(1));
    let vx = x1 - x0;
    let vy = y1 - y0;
    let len2 = vx * vx + vy * vy;
    for py in min_y..=max_y {
        let pyf = py as f32 + 0.5;
        let row = (py * w) as usize;
        for px in min_x..=max_x {
            let pxf = px as f32 + 0.5;
            let t = if len2 > 1e-5 {
                (((pxf - x0) * vx + (pyf - y0) * vy) / len2).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let dx = pxf - (x0 + t * vx);
            let dy = pyf - (y0 + t * vy);
            let dist = (dx * dx + dy * dy).sqrt();
            let cov = (half_thick + 0.5 - dist).clamp(0.0, 1.0);
            if cov > 0.02 {
                let idx = (row + px as usize) * 4;
                let sa = ((c[3] as f32) * cov).round() as u8;
                blend_pixel(&mut buf[idx..idx + 4], [c[0], c[1], c[2], sa]);
            }
        }
    }
}

#[inline(never)]
fn draw_icon_monitor(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let rw = sc(14, s);
    let rh = sc(10, s);
    let rx = (cx - rw as f32 * 0.5).round().max(0.0) as u32;
    let ry = (cy - rh as f32 * 0.5 - 1.5 * s).round().max(0.0) as u32;
    stroke_rounded_rect(buf, w, h, rx, ry, rw, rh, sc(2, s), c);
    let t = (0.9 * s).max(0.9);
    draw_segment_aa(buf, w, h, cx, cy + 3.2 * s, cx, cy + 5.6 * s, t, c);
    draw_segment_aa(buf, w, h, cx - 3.6 * s, cy + 5.8 * s, cx + 3.6 * s, cy + 5.8 * s, t, c);
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_icon_signal_bars(
    buf: &mut [u8],
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    s: f32,
    level: u8,
    active_col: [u8; 4],
) {
    let max_h = sc(13, s);
    let bar_w = sc(2, s).max(2);
    let bar_gap = sc(2, s).max(1);
    let heights = [sc(4, s), sc(7, s), sc(10, s), max_h];
    let dim_col = [203, 213, 225, 235];
    for (i, &bh) in heights.iter().enumerate() {
        let bx = x + (i as u32) * (bar_w + bar_gap);
        let by = y + max_h.saturating_sub(bh);
        let col = if (i as u8) < level { active_col } else { dim_col };
        blend_rounded_rect(buf, w, h, bx, by, bar_w, bh, 1, col);
    }
}

#[inline(never)]
fn draw_icon_sliders(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let t = (0.85 * s).max(0.8);
    let half_w = 5.8 * s;
    let rows = [(-3.8 * s, -2.1 * s), (0.0, 2.3 * s), (3.8 * s, -0.9 * s)];
    for (dy, kx) in rows {
        let y = cy + dy;
        draw_segment_aa(buf, w, h, cx - half_w, y, cx + half_w, y, t, [c[0], c[1], c[2], 210]);
        fill_circle_f(buf, w, h, cx + kx, y, 1.8 * s, c);
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_icon_speaker(
    buf: &mut [u8],
    w: u32,
    h: u32,
    cx: f32,
    cy: f32,
    s: f32,
    muted: bool,
    c: [u8; 4],
) {
    // Speaker body (left rect) + flared cone
    let bx = (cx - 6.2 * s).round().max(0.0) as u32;
    let by = (cy - 2.2 * s).round().max(0.0) as u32;
    let bw = sc(3, s);
    let bh = sc(5, s);
    blend_rounded_rect(buf, w, h, bx, by, bw, bh, 1, c);

    // Fill cone trapezoid smoothly using vertical columns
    let x_start = cx - 3.4 * s;
    let x_end = cx + 0.2 * s;
    let min_x = x_start.floor().max(0.0) as u32;
    let max_x = (x_end.ceil().max(0.0) as u32).min(w.saturating_sub(1));
    let span = (x_end - x_start).max(0.5);
    for px in min_x..=max_x {
        let frac = ((px as f32 + 0.5 - x_start) / span).clamp(0.0, 1.0);
        let half_h = (2.1 + 3.0 * frac) * s;
        draw_segment_aa(
            buf,
            w,
            h,
            px as f32 + 0.5,
            cy - half_h,
            px as f32 + 0.5,
            cy + half_h,
            0.55,
            c,
        );
    }

    let t = (0.78 * s).max(0.75);
    if muted {
        // Crisp X cross to the right of the speaker cone
        draw_segment_aa(buf, w, h, cx + 2.1 * s, cy - 2.4 * s, cx + 6.1 * s, cy + 2.4 * s, t, c);
        draw_segment_aa(buf, w, h, cx + 6.1 * s, cy - 2.4 * s, cx + 2.1 * s, cy + 2.4 * s, t, c);
    } else {
        // Two anti-aliased sound-wave arcs radiating rightwards
        let ox = cx + 0.4 * s;
        for &rad in &[3.2 * s, 5.5 * s] {
            let min_ax = (ox + 1.0 * s).floor().max(0.0) as u32;
            let max_ax = ((ox + rad + t + 1.5).ceil().max(0.0) as u32).min(w.saturating_sub(1));
            let min_ay = (cy - rad - t - 1.5).floor().max(0.0) as u32;
            let max_ay = ((cy + rad + t + 1.5).ceil().max(0.0) as u32).min(h.saturating_sub(1));
            for py in min_ay..=max_ay {
                let dy = (py as f32 + 0.5) - cy;
                let row = (py * w) as usize;
                for px in min_ax..=max_ax {
                    let dx = (px as f32 + 0.5) - ox;
                    if dx <= 0.0 || dy.abs() > dx * 1.1 {
                        continue;
                    }
                    let dist = ((dx * dx + dy * dy).sqrt() - rad).abs();
                    let cov = (t + 0.45 - dist).clamp(0.0, 1.0);
                    if cov > 0.02 {
                        let idx = (row + px as usize) * 4;
                        let sa = ((c[3] as f32) * cov).round() as u8;
                        blend_pixel(&mut buf[idx..idx + 4], [c[0], c[1], c[2], sa]);
                    }
                }
            }
        }
    }
}

#[inline(never)]
fn draw_icon_folder(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let fw = sc(13, s);
    let fh = sc(9, s);
    let fx = (cx - fw as f32 * 0.5).round().max(0.0) as u32;
    let fy = (cy - fh as f32 * 0.5 + 1.0 * s).round().max(0.0) as u32;
    let tab_w = sc(6, s);
    let tab_h = sc(3, s);
    blend_rounded_rect(
        buf,
        w,
        h,
        fx,
        fy.saturating_sub(sc(2, s)),
        tab_w,
        tab_h,
        1,
        c,
    );
    blend_rounded_rect(buf, w, h, fx, fy, fw, fh, sc(2, s), [c[0], c[1], c[2], 58]);
    stroke_rounded_rect(buf, w, h, fx, fy, fw, fh, sc(2, s), c);
}

/// Crisp anti-aliased Leave / Exit Session doorway-and-arrow icon (`[→`), replacing the legacy
/// power/shutdown circle symbol so users never mistake disconnect for remote PC shutdown.
#[inline(never)]
fn draw_icon_disconnect_exit(
    buf: &mut [u8],
    w: u32,
    h: u32,
    cx: f32,
    cy: f32,
    s: f32,
    c: [u8; 4],
) {
    let t = (0.98 * s).max(0.92);
    // Left open doorway bracket `[`
    let xl = cx - 5.2 * s;
    let xr = cx - 0.5 * s;
    let yt = cy - 4.9 * s;
    let yb = cy + 4.9 * s;
    draw_segment_aa(buf, w, h, xl, yt, xr, yt, t, c);
    draw_segment_aa(buf, w, h, xl, yt, xl, yb, t, c);
    draw_segment_aa(buf, w, h, xl, yb, xr, yb, t, c);
    // Outward right-pointing exit arrow `→`
    let ax0 = cx - 1.6 * s;
    let ax1 = cx + 5.2 * s;
    draw_segment_aa(buf, w, h, ax0, cy, ax1, cy, t, c);
    draw_segment_aa(buf, w, h, cx + 2.1 * s, cy - 2.9 * s, ax1, cy, t, c);
    draw_segment_aa(buf, w, h, cx + 2.1 * s, cy + 2.9 * s, ax1, cy, t, c);
}

#[inline(never)]
fn draw_icon_close_x(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let d = 2.8 * s;
    let t = (0.85 * s).max(0.8);
    draw_segment_aa(buf, w, h, cx - d, cy - d, cx + d, cy + d, t, c);
    draw_segment_aa(buf, w, h, cx + d, cy - d, cx - d, cy + d, t, c);
}

#[inline(never)]
fn draw_icon_caption_minimize(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let hw = 5.2 * s;
    let t = (0.82 * s).max(0.75);
    draw_segment_aa(buf, w, h, cx - hw, cy, cx + hw, cy, t, c);
}

#[inline(never)]
fn draw_icon_caption_maximize(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let side = sc(10, s);
    let rx = (cx - side as f32 * 0.5).round().max(0.0) as u32;
    let ry = (cy - side as f32 * 0.5).round().max(0.0) as u32;
    stroke_rounded_rect(buf, w, h, rx, ry, side, side, 1, c);
}

#[inline(never)]
fn draw_icon_caption_restore(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let side = sc(8, s);
    let off = sc(2, s);
    let fx = (cx - side as f32 * 0.5 - off as f32 * 0.5).round().max(0.0) as u32;
    let fy = (cy - side as f32 * 0.5 + off as f32 * 0.5).round().max(0.0) as u32;
    stroke_rounded_rect(buf, w, h, fx, fy, side, side, 1, c);
    // Back overlapping top-right L corner
    let t = (0.75 * s).max(0.7);
    let bx0 = (fx + off) as f32;
    let by0 = (fy.saturating_sub(off)) as f32;
    let bx1 = (fx + off + side).saturating_sub(1) as f32;
    let by1 = (fy + side.saturating_sub(off)).saturating_sub(1) as f32;
    draw_segment_aa(buf, w, h, bx0, by0, bx1, by0, t, c);
    draw_segment_aa(buf, w, h, bx1, by0, bx1, by1, t, c);
}

#[inline(never)]
fn draw_icon_caption_close(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let d = 4.8 * s;
    let t = (0.85 * s).max(0.8);
    draw_segment_aa(buf, w, h, cx - d, cy - d, cx + d, cy + d, t, c);
    draw_segment_aa(buf, w, h, cx + d, cy - d, cx - d, cy + d, t, c);
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_icon_chevron_down(
    buf: &mut [u8],
    w: u32,
    h: u32,
    cx: f32,
    cy: f32,
    s: f32,
    flipped: bool,
    c: [u8; 4],
) {
    let hw = 3.0 * s;
    let hh = 1.8 * s;
    let t = (0.88 * s).max(0.82);
    let (y_edge, y_tip) = if flipped {
        (cy + hh, cy - hh)
    } else {
        (cy - hh, cy + hh)
    };
    draw_segment_aa(buf, w, h, cx - hw, y_edge, cx, y_tip, t, c);
    draw_segment_aa(buf, w, h, cx, y_tip, cx + hw, y_edge, t, c);
}

const OVERLAY_WGSL: &str = r#"
struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};
@vertex
fn vs_main(@builtin(vertex_index) vid: u32) -> VsOut {
    var out: VsOut;
    let x = f32((vid << 1u) & 2u);
    let y = f32(vid & 2u);
    out.pos = vec4<f32>(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    out.uv = vec2<f32>(x, y);
    return out;
}
@group(0) @binding(0) var overlay_tex: texture_2d<f32>;
@group(0) @binding(1) var overlay_samp: sampler;
@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    return textureSample(overlay_tex, overlay_samp, in.uv);
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn find_target_center(st: &OverlayState, pred: impl Fn(&OverlayClick) -> bool) -> Option<(f64, f64)> {
        st.hits.iter().rev().find(|h| pred(&h.action)).map(|h| {
            (
                f64::from(h.x) + f64::from(h.w) * 0.5,
                f64::from(h.y) + f64::from(h.h) * 0.5,
            )
        })
    }

    #[test]
    fn docked_top_bar_controls_and_video_area_click_through() {
        assert_eq!(top_bar_height_px(1.0), 40);
        assert_eq!(effective_top_bar_height_px(1.0, false), 40);
        assert_eq!(effective_top_bar_height_px(1.0, true), 0);
        let mut st = OverlayState {
            peer_label: "814 209 531".into(),
            hud_pill_text: "19 ms · 60 FPS".into(),
            monitor_count: 2,
            active_monitor: 0,
            vdd_enabled: false,
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 720);

        // Video canvas strictly below `y = 40` must have ZERO hit targets (100% click-through)
        for x in [20.0, 200.0, 640.0, 1200.0] {
            for y in [44.0, 120.0, 360.0, 700.0] {
                assert!(
                    st.hit_test(x, y).is_none(),
                    "video canvas blocked click at ({x}, {y})"
                );
            }
        }

        // Top-bar screen tabs, + virtual screen, status details, control menu, audio, files, disconnect
        let (m0x, m0y) =
            find_target_center(&st, |a| matches!(a, OverlayClick::SelectMonitor(0))).unwrap();
        assert!(matches!(st.hit_test(m0x, m0y), Some(OverlayClick::SelectMonitor(0))));

        let (m1x, m1y) =
            find_target_center(&st, |a| matches!(a, OverlayClick::SelectMonitor(1))).unwrap();
        assert!(matches!(st.hit_test(m1x, m1y), Some(OverlayClick::SelectMonitor(1))));

        let (vx, vy) = find_target_center(&st, |a| matches!(a, OverlayClick::ToggleVdd)).unwrap();
        assert!(matches!(st.hit_test(vx, vy), Some(OverlayClick::ToggleVdd)));

        let (sx, sy) = find_target_center(&st, |a| {
            matches!(a, OverlayClick::TogglePopover(OverlayPopover::StatusDetails))
        })
        .unwrap();
        assert!(matches!(
            st.hit_test(sx, sy),
            Some(OverlayClick::TogglePopover(OverlayPopover::StatusDetails))
        ));

        let (cx, cy) = find_target_center(&st, |a| {
            matches!(a, OverlayClick::TogglePopover(OverlayPopover::Control))
        })
        .unwrap();
        assert!(matches!(
            st.hit_test(cx, cy),
            Some(OverlayClick::TogglePopover(OverlayPopover::Control))
        ));

        let (ax, ay) = find_target_center(&st, |a| matches!(a, OverlayClick::ToggleAudio)).unwrap();
        assert!(matches!(st.hit_test(ax, ay), Some(OverlayClick::ToggleAudio)));

        let (fx, fy) = find_target_center(&st, |a| matches!(a, OverlayClick::ToggleFiles)).unwrap();
        assert!(matches!(st.hit_test(fx, fy), Some(OverlayClick::ToggleFiles)));

        let (dx, dy) =
            find_target_center(&st, |a| matches!(a, OverlayClick::RequestDisconnect)).unwrap();
        assert!(matches!(st.hit_test(dx, dy), Some(OverlayClick::RequestDisconnect)));

        // Unified window caption buttons on the same row: Minimize, Maximize/Restore, Close
        let (minx, miny) =
            find_target_center(&st, |a| matches!(a, OverlayClick::MinimizeWindow)).unwrap();
        assert!(matches!(st.hit_test(minx, miny), Some(OverlayClick::MinimizeWindow)));

        let (maxx, maxy) =
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleMaximizeWindow)).unwrap();
        assert!(matches!(
            st.hit_test(maxx, maxy),
            Some(OverlayClick::ToggleMaximizeWindow)
        ));
        assert!(matches!(st.hit_test(1265.0, 18.0), Some(OverlayClick::RequestDisconnect)));

        // Empty center space on the fused top bar acts as draggable window titlebar
        assert!(matches!(st.hit_test(520.0, 18.0), Some(OverlayClick::DragTitleBar)));
    }

    #[test]
    fn disconnect_modal_blocks_background_clicks_and_exposes_cancel_confirm() {
        let mut st = OverlayState {
            confirm_disconnect_open: true,
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 720);

        // Background clicks anywhere on the video canvas or top bar must be swallowed by the modal
        assert!(matches!(st.hit_test(100.0, 100.0), Some(OverlayClick::Swallow)));
        assert!(matches!(st.hit_test(1260.0, 18.0), Some(OverlayClick::Swallow)));

        let (cx, cy) =
            find_target_center(&st, |a| matches!(a, OverlayClick::CancelDisconnect)).unwrap();
        assert!(matches!(st.hit_test(cx, cy), Some(OverlayClick::CancelDisconnect)));

        let (okx, oky) =
            find_target_center(&st, |a| matches!(a, OverlayClick::ConfirmDisconnect)).unwrap();
        assert!(matches!(st.hit_test(okx, oky), Some(OverlayClick::ConfirmDisconnect)));
    }

    #[test]
    fn fullscreen_hides_top_bar_and_exposes_top_right_floating_control_menu() {
        assert_eq!(effective_top_bar_height_px(1.0, true), 0);
        let mut st = OverlayState {
            is_fullscreen: true,
            peer_label: "814 209 531".into(),
            hud_pill_text: "12 ms · 60 FPS".into(),
            monitor_count: 2,
            active_monitor: 0,
            vdd_enabled: false,
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 720);

        // Top bar must be completely absent in fullscreen: top-left, top-center, and canvas are 100% click-through
        for (x, y) in [
            (20.0, 12.0),
            (200.0, 18.0),
            (640.0, 18.0),
            (960.0, 18.0),
            (640.0, 360.0),
        ] {
            assert!(
                st.hit_test(x, y).is_none(),
                "fullscreen unexpectedly blocked click at ({x}, {y})"
            );
        }

        // Only the top-right floating control button exists
        let (fx, fy) = find_target_center(&st, |a| {
            matches!(a, OverlayClick::TogglePopover(OverlayPopover::Control))
        })
        .expect("top-right floating control button must exist in fullscreen");
        assert!(fx > 1100.0 && fy < 55.0, "floating button out of top-right: ({fx}, {fy})");
        assert!(matches!(
            st.hit_test(fx, fy),
            Some(OverlayClick::TogglePopover(OverlayPopover::Control))
        ));

        // Expanding the floating control menu exposes screens, status details, audio, files, exit fullscreen & disconnect
        st.open_popover = Some(OverlayPopover::Control);
        rasterize_overlay_for_test(&mut st, 1280, 720);
        for check in [
            find_target_center(&st, |a| matches!(a, OverlayClick::SelectMonitor(0))),
            find_target_center(&st, |a| matches!(a, OverlayClick::SelectMonitor(1))),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleAudio)),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleFiles)),
            find_target_center(&st, |a| {
                matches!(a, OverlayClick::TogglePopover(OverlayPopover::StatusDetails))
            }),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleFullscreen)),
            find_target_center(&st, |a| matches!(a, OverlayClick::RequestDisconnect)),
        ] {
            assert!(check.is_some(), "fullscreen control popover missing expected action");
        }
    }
}
