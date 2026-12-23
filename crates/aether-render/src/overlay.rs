//! Permanently docked top header bar (macOS / Linear light vibrancy aesthetic with anti-aliased SDF
//! vector icons, GPU frosted-glass backdrop blur, segmented controls, switches, and `<kbd>` badges),
//! interactive Status Details and unified Control popovers, right-side file transfer drawer, and
//! bidirectional disconnect confirmation modal rendered natively onto the wgpu swapchain.

pub use crate::overlay_types::*;

use crate::DisplayScaleMode;
use aether_codec::StreamResolution;
#[cfg(test)]
use aether_proto::RemoteDirEntry;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TextWeight {
    Regular,
    Medium,
    Semibold,
    Bold,
}

// ============================================================================
// Linear / macOS Light Vibrancy Design Tokens
// ============================================================================
const ACCENT_INDIGO: [u8; 4] = [79, 70, 229, 255]; // #4F46E5 (Indigo-600)
const ACCENT_INDIGO_HOVER: [u8; 4] = [67, 56, 202, 255]; // #4338CA (Indigo-700)
const ACCENT_INDIGO_SOFT: [u8; 4] = [238, 242, 255, 242]; // #EEF2FF (Indigo-50)
const ACCENT_INDIGO_BORDER: [u8; 4] = [79, 70, 229, 48];
const HAIRLINE_BORDER: [u8; 4] = [15, 23, 42, 16]; // 1px solid rgba(15,23,42,0.06)
const HAIRLINE_SUBTLE: [u8; 4] = [15, 23, 42, 12];
const HAIRLINE_DIVIDER: [u8; 4] = [15, 23, 42, 14];
const CARD_SPECULAR_TOP: [u8; 4] = [255, 255, 255, 210];
const GLASS_PANEL_BG: [u8; 4] = [255, 255, 255, 206]; // ~81% frosted white over GPU blur(16px)
const TOP_BAR_BG: [u8; 4] = [250, 251, 253, 255]; // #FAFBFC
const TRACK_BG: [u8; 4] = [241, 245, 249, 230]; // #F1F5F9
const TEXT_PRIMARY: [u8; 4] = [15, 23, 42, 255]; // #0F172A
const TEXT_SECONDARY: [u8; 4] = [51, 65, 85, 255]; // #334155
const TEXT_MUTED: [u8; 4] = [100, 116, 139, 255]; // #64748B
const TEXT_DISABLED: [u8; 4] = [148, 163, 184, 255]; // #94A3B8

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
    use super::{GlyphRun, TextWeight};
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

    /// Clean sRGB coverage LUT (`powf(0.86)`) applied after 2x2 box downsampling so `Regular`,
    /// `Medium`, `Semibold`, and `Bold` weights stay crisp and well-differentiated on `Rgba8Unorm`.
    fn gamma_lut() -> &'static [u8; 1021] {
        GAMMA_LUT.get_or_init(|| {
            let mut lut = [0u8; 1021];
            for (i, slot) in lut.iter_mut().enumerate().skip(1) {
                let norm = (i as f32) / 1020.0;
                *slot = (norm.powf(0.86) * 255.0).round().clamp(1.0, 255.0) as u8;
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
        fonts: HashMap<(u16, TextWeight, bool), isize>,
        cache: HashMap<(String, u16, TextWeight, bool), (u64, GlyphRun)>,
        cache_tick: u64,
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
                cache_tick: 0,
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
        fn ensure_font(&mut self, ss_px_height: u16, weight: TextWeight, mono: bool) -> isize {
            let key = (ss_px_height.max(16), weight, mono);
            if let Some(&hf) = self.fonts.get(&key) {
                return hf;
            }
            // Tabular monospace (`Consolas`) for numeric telemetry, timers, codes, and `<kbd>`
            // keycaps; `Microsoft YaHei UI` with genuine 400/500/600/700 hierarchy for UI text.
            let face: Vec<u16> = if mono {
                "Consolas\0".encode_utf16().collect()
            } else {
                "Microsoft YaHei UI\0".encode_utf16().collect()
            };
            let c_weight = match weight {
                TextWeight::Regular => 400,
                TextWeight::Medium => 500,
                TextWeight::Semibold => 600,
                TextWeight::Bold => 700,
            };
            let hf = unsafe {
                CreateFontW(
                    -(i32::from(key.0)),
                    0,
                    0,
                    0,
                    c_weight,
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
            let alloc_w = need_w.max(self.dib_w).max(512).next_power_of_two().min(2048);
            let alloc_h = need_h.max(self.dib_h).max(64).next_power_of_two().min(128);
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
        pub fn shape_and_rasterize(
            &mut self,
            text: &str,
            px_height: u16,
            weight: TextWeight,
            mono: bool,
        ) -> &GlyphRun {
            const MAX_CACHE_ENTRIES: usize = 256;
            self.cache_tick = self.cache_tick.wrapping_add(1);
            let tick = self.cache_tick;
            let key = (text.to_string(), px_height.max(10), weight, mono);
            if let Some(entry) = self.cache.get_mut(&key) {
                entry.0 = tick;
            } else {
                if self.cache.len() >= MAX_CACHE_ENTRIES {
                    // True LRU single-entry eviction (avoids wiping all 256 cached UI labels).
                    if let Some(oldest_key) = self
                        .cache
                        .iter()
                        .min_by_key(|(_, (t, _))| *t)
                        .map(|(k, _)| k.clone())
                    {
                        self.cache.remove(&oldest_key);
                    }
                }
                let run = self.rasterize_uncached(text, key.1, weight, mono);
                self.cache.insert(key.clone(), (tick, run));
            }
            &self.cache.get(&key).expect("cached glyph run").1
        }

        pub fn clear_cache(&mut self) {
            self.cache.clear();
            self.cache.shrink_to_fit();
        }

        #[inline(never)]
        fn rasterize_uncached(
            &mut self,
            text: &str,
            px_height: u16,
            weight: TextWeight,
            mono: bool,
        ) -> GlyphRun {
            if text.is_empty() || self.hdc == 0 {
                return GlyphRun {
                    width: 0,
                    height: px_height as u32,
                    alpha: Vec::new(),
                };
            }
            let wide: Vec<u16> = text.encode_utf16().collect();
            let ss_px = px_height.saturating_mul(2).clamp(20, 160);
            let hf = self.ensure_font(ss_px, weight, mono);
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
    use super::{GlyphRun, TextWeight};
    use ab_glyph::{point, Font, FontRef, FontVec, PxScale, ScaleFont};
    use std::collections::HashMap;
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
    pub struct TextEngine {
        cache: HashMap<(String, u16, TextWeight, bool), (u64, GlyphRun)>,
        cache_tick: u64,
    }

    impl TextEngine {
        #[inline(never)]
        pub fn shape_and_rasterize(
            &mut self,
            text: &str,
            px_height: u16,
            weight: TextWeight,
            mono: bool,
        ) -> &GlyphRun {
            const MAX_CACHE_ENTRIES: usize = 256;
            self.cache_tick = self.cache_tick.wrapping_add(1);
            let tick = self.cache_tick;
            let key = (text.to_string(), px_height.max(10), weight, mono);
            if let Some(entry) = self.cache.get_mut(&key) {
                entry.0 = tick;
            } else {
                if self.cache.len() >= MAX_CACHE_ENTRIES {
                    if let Some(oldest_key) = self
                        .cache
                        .iter()
                        .min_by_key(|(_, (t, _))| *t)
                        .map(|(k, _)| k.clone())
                    {
                        self.cache.remove(&oldest_key);
                    }
                }
                let fonts = init_system_fonts();
                let run = if let Some(ref primary) = fonts.primary {
                    rasterize_truetype(
                        primary,
                        fonts.fallback.as_ref(),
                        text,
                        key.1,
                        weight,
                        mono,
                    )
                } else {
                    rasterize_ascii_fallback(text, key.1)
                };
                self.cache.insert(key.clone(), (tick, run));
            }
            &self.cache.get(&key).expect("cached glyph run").1
        }

        pub fn clear_cache(&mut self) {
            self.cache.clear();
            self.cache.shrink_to_fit();
        }
    }

    fn rasterize_truetype(
        primary: &FontVec,
        fallback: Option<&FontVec>,
        text: &str,
        px_height: u16,
        weight: TextWeight,
        mono: bool,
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
        let baseline_y =
            ((out_h as f32 - line_span) * 0.5 + ascent).clamp(ascent * 0.72, out_h as f32 - 1.0);

        let extra_adv = match weight {
            TextWeight::Regular => 0.0,
            TextWeight::Medium => 0.15,
            TextWeight::Semibold => 0.35,
            TextWeight::Bold => 0.50,
        };
        // Precompute fixed tabular advance across ASCII digits `'0'..='9'` so numeric telemetry,
        // timers, and `<kbd>` badges align with zero jitter (`tabular-nums`).
        let mut digit_adv: f32 = 0.0;
        for d in '0'..='9' {
            let g = primary.glyph_id(d);
            let a = if g.0 != 0 {
                p_scaled.h_advance(g)
            } else if let Some(fb) = fallback {
                fb.as_scaled(scale).h_advance(fb.glyph_id(d))
            } else {
                p_scaled.h_advance(g)
            };
            if a > digit_adv {
                digit_adv = a;
            }
        }
        digit_adv = (digit_adv + extra_adv).max(px_height as f32 * 0.52);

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

            let tabular_cell = ch.is_ascii_digit() || (mono && ch.is_ascii() && !ch.is_whitespace());
            if !use_fb {
                let raw_adv = p_scaled.h_advance(gid) + extra_adv;
                if tabular_cell {
                    let cell = digit_adv.max(raw_adv);
                    let gx = pen_x + (cell - raw_adv) * 0.5;
                    positioned.push(Positioned {
                        use_fallback: false,
                        glyph: gid.with_scale_and_position(scale, point(gx, baseline_y)),
                    });
                    pen_x += cell;
                    prev_primary_gid = None;
                } else {
                    if let Some(prev) = prev_primary_gid {
                        pen_x += p_scaled.kern(prev, gid);
                    }
                    positioned.push(Positioned {
                        use_fallback: false,
                        glyph: gid.with_scale_and_position(scale, point(pen_x, baseline_y)),
                    });
                    pen_x += raw_adv;
                    prev_primary_gid = Some(gid);
                }
            } else if let Some(fb) = fallback {
                let fb_scaled = fb.as_scaled(scale);
                let raw_adv = fb_scaled.h_advance(gid) + extra_adv;
                let (gx, step) = if tabular_cell {
                    let cell = digit_adv.max(raw_adv);
                    (pen_x + (cell - raw_adv) * 0.5, cell)
                } else {
                    (pen_x, raw_adv)
                };
                positioned.push(Positioned {
                    use_fallback: true,
                    glyph: gid.with_scale_and_position(scale, point(gx, baseline_y)),
                });
                pen_x += step;
                prev_primary_gid = None;
            }
        }

        let out_w = (pen_x.ceil() as u32 + 2).max(1);
        let mut alpha = vec![0u8; (out_w * out_h) as usize];
        let cov_gamma = match weight {
            TextWeight::Regular => 0.94,
            TextWeight::Medium => 0.85,
            TextWeight::Semibold => 0.78,
            TextWeight::Bold => 0.72,
        };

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
                        let boosted = c.powf(cov_gamma);
                        let a = (boosted * 255.0).round().clamp(0.0, 255.0) as u8;
                        let idx = (py as u32 * out_w + px as u32) as usize;
                        if a > alpha[idx] {
                            alpha[idx] = a;
                        }
                    }
                });
            }
        }

        let stem_boost: u16 = match weight {
            TextWeight::Regular | TextWeight::Medium => 0,
            TextWeight::Semibold => 120,
            TextWeight::Bold => 168,
        };
        if stem_boost > 0 && out_w >= 2 {
            for y in 0..out_h {
                let row = (y * out_w) as usize;
                for x in (1..out_w as usize).rev() {
                    let left = ((alpha[row + x - 1] as u16) * stem_boost / 255) as u8;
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

/// Returns `true` when the viewport is in fullscreen with ONLY the draggable floating `"控制"`
/// capsule visible (no open popover, file drawer, disconnect modal, reconnect banner, or toast).
/// In this steady-state fullscreen mode, `OverlayRenderer` allocates a tiny local ~160x64 quad
/// (~40 KB vs 33.2 MB at 4K) and skips the 1/4-res `Glass Backdrop Pass` (3 GPU passes -> 1).
pub fn overlay_is_fullscreen_fab_only(state: &OverlayState) -> bool {
    state.is_fullscreen
        && state.open_popover.is_none()
        && !state.show_files
        && !state.confirm_disconnect_open
        && state.reconnect_banner.is_none()
        && !state
            .status_details
            .active_note
            .as_deref()
            .is_some_and(|n| !n.is_empty())
}

/// Returns `true` when any UI element requires a full-surface canvas (popovers, file transfer
/// drawer, disconnect confirmation modal, reconnect banner, or active action toast). Steady
/// docked mode uses a thin top strip (~0.6 MB at 4K), while steady fullscreen uses a tiny local
/// FAB quad (~40 KB at 4K).
pub fn overlay_needs_full_canvas(state: &OverlayState) -> bool {
    state.open_popover.is_some()
        || state.show_files
        || state.confirm_disconnect_open
        || state.reconnect_banner.is_some()
        || state
            .status_details
            .active_note
            .as_deref()
            .is_some_and(|n| !n.is_empty())
}

/// Computes the overlay texture height in physical pixels: full surface height when modals/popovers
/// are active, or a compact top-bar strip (with a 4px shadow margin) in steady docked viewing.
pub fn overlay_target_height_px(surf_h: u32, ui_scale: f32, full_canvas: bool) -> u32 {
    let h = surf_h.max(1);
    if full_canvas {
        h
    } else {
        (top_bar_height_px(ui_scale) + sc(4, ui_scale)).min(h).max(1)
    }
}

pub struct OverlayRenderer {
    surface_format: wgpu::TextureFormat,
    pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    backdrop_sampler: wgpu::Sampler,
    texture: wgpu::Texture,
    backdrop_texture: wgpu::Texture,
    backdrop_view: wgpu::TextureView,
    glass_uniform_buf: wgpu::Buffer,
    bind_group: wgpu::BindGroup,
    pixels: Vec<u8>,
    tex_w: u32,
    tex_h: u32,
    draw_x: u32,
    draw_y: u32,
    fab_only_mode: bool,
    backdrop_w: u32,
    backdrop_h: u32,
    text_engine: TextEngine,
}

impl OverlayRenderer {
    pub fn new(device: &wgpu::Device, surface_format: wgpu::TextureFormat) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("Overlay Glass Quad Shader"),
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
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 4,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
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
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            ..Default::default()
        });
        let backdrop_sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("Overlay Glass Backdrop Linear Sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            ..Default::default()
        });
        let glass_uniform_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("Overlay Glass Uniforms"),
            size: 96,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let (texture, backdrop_texture, backdrop_view, bind_group) = Self::alloc_textures(
            device,
            surface_format,
            &bind_group_layout,
            &sampler,
            &backdrop_sampler,
            &glass_uniform_buf,
            16,
            16,
            4,
            4,
        );
        Self {
            surface_format,
            pipeline,
            bind_group_layout,
            sampler,
            backdrop_sampler,
            texture,
            backdrop_texture,
            backdrop_view,
            glass_uniform_buf,
            bind_group,
            pixels: vec![0; 16 * 16 * 4],
            tex_w: 16,
            tex_h: 16,
            draw_x: 0,
            draw_y: 0,
            fab_only_mode: false,
            backdrop_w: 4,
            backdrop_h: 4,
            text_engine: TextEngine::default(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn alloc_textures(
        device: &wgpu::Device,
        surface_format: wgpu::TextureFormat,
        layout: &wgpu::BindGroupLayout,
        sampler: &wgpu::Sampler,
        backdrop_sampler: &wgpu::Sampler,
        glass_uniform_buf: &wgpu::Buffer,
        w: u32,
        h: u32,
        bw: u32,
        bh: u32,
    ) -> (wgpu::Texture, wgpu::Texture, wgpu::TextureView, wgpu::BindGroup) {
        // CRITICAL: Match swapchain sRGB transfer semantics! `GpuVideoState` uses non-sRGB
        // `Bgra8Unorm`; using `Rgba8UnormSrgb` here previously applied hardware `c^2.2` decoding
        // without re-encoding, distorting `#2563EB` into glaring `#001AE6` and darkening borders.
        let overlay_format = if surface_format.is_srgb() {
            wgpu::TextureFormat::Rgba8UnormSrgb
        } else {
            wgpu::TextureFormat::Rgba8Unorm
        };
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
            format: overlay_format,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let bd_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("Overlay Glass Backdrop Texture"),
            size: wgpu::Extent3d {
                width: bw.max(1),
                height: bh.max(1),
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: surface_format,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
            view_formats: &[],
        });
        let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
        let bd_view = bd_tex.create_view(&wgpu::TextureViewDescriptor::default());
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
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::TextureView(&bd_view),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: wgpu::BindingResource::Sampler(backdrop_sampler),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: glass_uniform_buf.as_entire_binding(),
                },
            ],
        });
        (tex, bd_tex, bd_view, bg)
    }

    /// Updates the CPU-rasterized overlay texture and frosted-glass uniform buffer when dirty.
    /// Returns `Some((backdrop_view, backdrop_w, backdrop_h))` iff at least one frosted-glass panel
    /// is currently visible so the caller renders the 1/4-scale video backdrop pass on demand.
    pub fn prepare(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        surf_w: u32,
        surf_h: u32,
        ui_scale: f32,
        state: &mut OverlayState,
    ) -> Option<(&wgpu::TextureView, u32, u32)> {
        let w = surf_w.max(1);
        let h = surf_h.max(1);
        let clamped_s = ui_scale.clamp(1.0, 2.25);
        let scale_q = (clamped_s * 100.0).round() as u32;

        if overlay_is_fullscreen_fab_only(state) {
            let (fab_x, fab_y, fab_w, fab_h, _, _) =
                compute_fullscreen_fab_layout(&mut self.text_engine, w, h, clamped_s, state);
            let pad = sc(14, clamped_s);
            let box_x = fab_x.saturating_sub(pad);
            let box_y = fab_y.saturating_sub(pad);
            let box_r = (fab_x + fab_w + pad).min(w);
            let box_b = (fab_y + fab_h + pad).min(h);
            let target_w = box_r.saturating_sub(box_x).max(1);
            let target_h = box_b.saturating_sub(box_y).max(1);
            let (target_bw, target_bh) = (4u32, 4u32);

            if self.tex_w != target_w
                || self.tex_h != target_h
                || self.backdrop_w != target_bw
                || self.backdrop_h != target_bh
            {
                self.tex_w = target_w;
                self.tex_h = target_h;
                self.backdrop_w = target_bw;
                self.backdrop_h = target_bh;
                let need_bytes = (target_w * target_h * 4) as usize;
                self.pixels.resize(need_bytes, 0);
                if self.pixels.capacity() > need_bytes.saturating_mul(2).max(262_144) {
                    self.pixels.shrink_to_fit();
                }
                let (t, bdt, bdv, bg) = Self::alloc_textures(
                    device,
                    self.surface_format,
                    &self.bind_group_layout,
                    &self.sampler,
                    &self.backdrop_sampler,
                    &self.glass_uniform_buf,
                    target_w,
                    target_h,
                    target_bw,
                    target_bh,
                );
                self.texture = t;
                self.backdrop_texture = bdt;
                self.backdrop_view = bdv;
                self.bind_group = bg;
                state.dirty = true;
            }
            if state.dirty
                || !self.fab_only_mode
                || self.draw_x != box_x
                || self.draw_y != box_y
                || state.tex_w != w
                || state.tex_h != h
                || state.ui_scale_q != scale_q
            {
                self.draw_x = box_x;
                self.draw_y = box_y;
                self.fab_only_mode = true;
                state.tex_w = w;
                state.tex_h = h;
                state.ui_scale_q = scale_q;
                state.dirty = false;
                rasterize_fullscreen_fab_local(
                    &mut self.pixels,
                    &mut self.text_engine,
                    target_w,
                    target_h,
                    box_x,
                    box_y,
                    w,
                    h,
                    clamped_s,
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
                        bytes_per_row: Some(target_w * 4),
                        rows_per_image: Some(target_h),
                    },
                    wgpu::Extent3d {
                        width: target_w,
                        height: target_h,
                        depth_or_array_layers: 1,
                    },
                );
                let mut words = [0.0f32; 24];
                words[0] = target_w as f32;
                words[1] = target_h as f32;
                words[2] = 16.0 * clamped_s;
                words[3] = 0.0;
                let mut ubytes = [0u8; 96];
                for (i, f) in words.iter().enumerate() {
                    ubytes[i * 4..i * 4 + 4].copy_from_slice(&f.to_ne_bytes());
                }
                queue.write_buffer(&self.glass_uniform_buf, 0, &ubytes);
            }
            return None;
        }

        if self.fab_only_mode {
            self.fab_only_mode = false;
            self.draw_x = 0;
            self.draw_y = 0;
            state.dirty = true;
        }
        let full_canvas = overlay_needs_full_canvas(state);
        let target_h = overlay_target_height_px(h, clamped_s, full_canvas);
        let (target_bw, target_bh) = if full_canvas {
            ((w / 4).max(1), (h / 4).max(1))
        } else {
            (4, 4)
        };
        if self.tex_w != w
            || self.tex_h != target_h
            || self.backdrop_w != target_bw
            || self.backdrop_h != target_bh
        {
            self.tex_w = w;
            self.tex_h = target_h;
            self.backdrop_w = target_bw;
            self.backdrop_h = target_bh;
            let need_bytes = (w * target_h * 4) as usize;
            self.pixels.resize(need_bytes, 0);
            if self.pixels.capacity() > need_bytes.saturating_mul(2).max(262_144) {
                self.pixels.shrink_to_fit();
            }
            let (t, bdt, bdv, bg) = Self::alloc_textures(
                device,
                self.surface_format,
                &self.bind_group_layout,
                &self.sampler,
                &self.backdrop_sampler,
                &self.glass_uniform_buf,
                w,
                target_h,
                target_bw,
                target_bh,
            );
            self.texture = t;
            self.backdrop_texture = bdt;
            self.backdrop_view = bdv;
            self.bind_group = bg;
            state.dirty = true;
        }
        if state.dirty || state.tex_w != w || state.tex_h != target_h || state.ui_scale_q != scale_q
        {
            state.tex_w = w;
            state.tex_h = target_h;
            state.ui_scale_q = scale_q;
            state.dirty = false;
            rasterize_scene(
                &mut self.pixels,
                &mut self.text_engine,
                w,
                target_h,
                clamped_s,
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
                    rows_per_image: Some(target_h),
                },
                wgpu::Extent3d {
                    width: w,
                    height: target_h,
                    depth_or_array_layers: 1,
                },
            );
            let count = state.glass_rects.len().min(4);
            let mut words = [0.0f32; 24];
            words[0] = w as f32;
            words[1] = h as f32;
            words[2] = 16.0 * clamped_s;
            words[3] = count as f32;
            for (i, gr) in state.glass_rects.iter().take(4).enumerate() {
                let base = 4 + i * 4;
                words[base] = gr.x as f32;
                words[base + 1] = gr.y as f32;
                words[base + 2] = gr.w as f32;
                words[base + 3] = gr.h as f32;
                words[20 + i] = gr.radius as f32;
            }
            let mut ubytes = [0u8; 96];
            for (i, f) in words.iter().enumerate() {
                ubytes[i * 4..i * 4 + 4].copy_from_slice(&f.to_ne_bytes());
            }
            queue.write_buffer(&self.glass_uniform_buf, 0, &ubytes);
        }
        if state.glass_rects.is_empty() {
            None
        } else {
            Some((&self.backdrop_view, self.backdrop_w, self.backdrop_h))
        }
    }

    /// Shrinks CPU pixel canvas, GPU overlay/backdrop textures, and cached glyph runs while the
    /// viewport window is minimized so memory returns to the OS immediately.
    pub fn shrink_for_minimize(&mut self, device: &wgpu::Device) {
        self.text_engine.clear_cache();
        if self.tex_w <= 16 && self.tex_h <= 16 && self.backdrop_w <= 4 && self.backdrop_h <= 4 {
            return;
        }
        self.tex_w = 16;
        self.tex_h = 16;
        self.draw_x = 0;
        self.draw_y = 0;
        self.fab_only_mode = false;
        self.backdrop_w = 4;
        self.backdrop_h = 4;
        self.pixels = vec![0u8; 16 * 16 * 4];
        self.pixels.shrink_to_fit();
        let (t, bdt, bdv, bg) = Self::alloc_textures(
            device,
            self.surface_format,
            &self.bind_group_layout,
            &self.sampler,
            &self.backdrop_sampler,
            &self.glass_uniform_buf,
            16,
            16,
            4,
            4,
        );
        self.texture = t;
        self.backdrop_texture = bdt;
        self.backdrop_view = bdv;
        self.bind_group = bg;
    }

    pub fn draw<'a>(&'a self, rpass: &mut wgpu::RenderPass<'a>, surf_w: u32, surf_h: u32) {
        let _ = &self.backdrop_texture;
        let dx = self.draw_x.min(surf_w.saturating_sub(1));
        let dy = self.draw_y.min(surf_h.saturating_sub(1));
        let draw_w = self.tex_w.min(surf_w.saturating_sub(dx)).max(1);
        let draw_h = self.tex_h.min(surf_h.saturating_sub(dy)).max(1);
        rpass.set_viewport(dx as f32, dy as f32, draw_w as f32, draw_h as f32, 0.0, 1.0);
        rpass.set_scissor_rect(dx, dy, draw_w, draw_h);
        rpass.set_pipeline(&self.pipeline);
        rpass.set_bind_group(0, &self.bind_group, &[]);
        rpass.draw(0..3, 0..1);
    }
}

/// Metadata emitted by [`OverlayCpuSurface::prepare`] for native GPU backends (e.g. Windows D3D11)
/// that upload the shared CPU-rasterized overlay pixels directly without a wgpu device.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
pub struct OverlayCpuFrame {
    pub uploaded: bool,
    pub resized: bool,
    pub tex_w: u32,
    pub tex_h: u32,
    pub draw_x: u32,
    pub draw_y: u32,
    pub needs_backdrop: bool,
    pub backdrop_w: u32,
    pub backdrop_h: u32,
}

/// Pure-CPU overlay layout + text rasterizer + frosted-glass uniform generator shared with native
/// swapchain backends (Windows D3D11), reusing 100% of [`OverlayRenderer`]'s UI geometry and text
/// cache with zero code duplication.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub struct OverlayCpuSurface {
    pixels: Vec<u8>,
    tex_w: u32,
    tex_h: u32,
    draw_x: u32,
    draw_y: u32,
    fab_only_mode: bool,
    backdrop_w: u32,
    backdrop_h: u32,
    glass_words: [f32; 24],
    text_engine: TextEngine,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl OverlayCpuSurface {
    pub fn new() -> Self {
        Self {
            pixels: vec![0u8; 16 * 16 * 4],
            tex_w: 16,
            tex_h: 16,
            draw_x: 0,
            draw_y: 0,
            fab_only_mode: false,
            backdrop_w: 4,
            backdrop_h: 4,
            glass_words: [0.0; 24],
            text_engine: TextEngine::default(),
        }
    }

    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    pub fn glass_words(&self) -> &[f32; 24] {
        &self.glass_words
    }

    pub fn prepare(
        &mut self,
        surf_w: u32,
        surf_h: u32,
        ui_scale: f32,
        state: &mut OverlayState,
    ) -> OverlayCpuFrame {
        let w = surf_w.max(1);
        let h = surf_h.max(1);
        let clamped_s = ui_scale.clamp(1.0, 2.25);
        let scale_q = (clamped_s * 100.0).round() as u32;
        let mut resized = false;
        let mut uploaded = false;

        if overlay_is_fullscreen_fab_only(state) {
            let (fab_x, fab_y, fab_w, fab_h, _, _) =
                compute_fullscreen_fab_layout(&mut self.text_engine, w, h, clamped_s, state);
            let pad = sc(14, clamped_s);
            let box_x = fab_x.saturating_sub(pad);
            let box_y = fab_y.saturating_sub(pad);
            let box_r = (fab_x + fab_w + pad).min(w);
            let box_b = (fab_y + fab_h + pad).min(h);
            let target_w = box_r.saturating_sub(box_x).max(1);
            let target_h = box_b.saturating_sub(box_y).max(1);
            let (target_bw, target_bh) = (4u32, 4u32);

            if self.tex_w != target_w
                || self.tex_h != target_h
                || self.backdrop_w != target_bw
                || self.backdrop_h != target_bh
            {
                self.tex_w = target_w;
                self.tex_h = target_h;
                self.backdrop_w = target_bw;
                self.backdrop_h = target_bh;
                let need_bytes = (target_w * target_h * 4) as usize;
                self.pixels.resize(need_bytes, 0);
                if self.pixels.capacity() > need_bytes.saturating_mul(2).max(262_144) {
                    self.pixels.shrink_to_fit();
                }
                resized = true;
                state.dirty = true;
            }
            if state.dirty
                || !self.fab_only_mode
                || self.draw_x != box_x
                || self.draw_y != box_y
                || state.tex_w != w
                || state.tex_h != h
                || state.ui_scale_q != scale_q
            {
                self.draw_x = box_x;
                self.draw_y = box_y;
                self.fab_only_mode = true;
                state.tex_w = w;
                state.tex_h = h;
                state.ui_scale_q = scale_q;
                state.dirty = false;
                rasterize_fullscreen_fab_local(
                    &mut self.pixels,
                    &mut self.text_engine,
                    target_w,
                    target_h,
                    box_x,
                    box_y,
                    w,
                    h,
                    clamped_s,
                    state,
                );
                self.glass_words = [0.0; 24];
                self.glass_words[0] = target_w as f32;
                self.glass_words[1] = target_h as f32;
                self.glass_words[2] = 16.0 * clamped_s;
                self.glass_words[3] = 0.0;
                uploaded = true;
            }
            return OverlayCpuFrame {
                uploaded,
                resized,
                tex_w: self.tex_w,
                tex_h: self.tex_h,
                draw_x: self.draw_x,
                draw_y: self.draw_y,
                needs_backdrop: false,
                backdrop_w: self.backdrop_w,
                backdrop_h: self.backdrop_h,
            };
        }

        if self.fab_only_mode {
            self.fab_only_mode = false;
            self.draw_x = 0;
            self.draw_y = 0;
            state.dirty = true;
        }
        let full_canvas = overlay_needs_full_canvas(state);
        let target_h = overlay_target_height_px(h, clamped_s, full_canvas);
        let (target_bw, target_bh) = if full_canvas {
            ((w / 4).max(1), (h / 4).max(1))
        } else {
            (4, 4)
        };
        if self.tex_w != w
            || self.tex_h != target_h
            || self.backdrop_w != target_bw
            || self.backdrop_h != target_bh
        {
            self.tex_w = w;
            self.tex_h = target_h;
            self.backdrop_w = target_bw;
            self.backdrop_h = target_bh;
            let need_bytes = (w * target_h * 4) as usize;
            self.pixels.resize(need_bytes, 0);
            if self.pixels.capacity() > need_bytes.saturating_mul(2).max(262_144) {
                self.pixels.shrink_to_fit();
            }
            resized = true;
            state.dirty = true;
        }
        if state.dirty || state.tex_w != w || state.tex_h != target_h || state.ui_scale_q != scale_q
        {
            state.tex_w = w;
            state.tex_h = target_h;
            state.ui_scale_q = scale_q;
            state.dirty = false;
            rasterize_scene(
                &mut self.pixels,
                &mut self.text_engine,
                w,
                target_h,
                clamped_s,
                state,
            );
            let count = state.glass_rects.len().min(4);
            self.glass_words = [0.0; 24];
            self.glass_words[0] = w as f32;
            self.glass_words[1] = h as f32;
            self.glass_words[2] = 16.0 * clamped_s;
            self.glass_words[3] = count as f32;
            for (i, gr) in state.glass_rects.iter().take(4).enumerate() {
                let base = 4 + i * 4;
                self.glass_words[base] = gr.x as f32;
                self.glass_words[base + 1] = gr.y as f32;
                self.glass_words[base + 2] = gr.w as f32;
                self.glass_words[base + 3] = gr.h as f32;
                self.glass_words[20 + i] = gr.radius as f32;
            }
            uploaded = true;
        }
        OverlayCpuFrame {
            uploaded,
            resized,
            tex_w: self.tex_w,
            tex_h: self.tex_h,
            draw_x: self.draw_x,
            draw_y: self.draw_y,
            needs_backdrop: !state.glass_rects.is_empty(),
            backdrop_w: self.backdrop_w,
            backdrop_h: self.backdrop_h,
        }
    }

    pub fn shrink_for_minimize(&mut self) {
        self.text_engine.clear_cache();
        if self.tex_w <= 16 && self.tex_h <= 16 && self.backdrop_w <= 4 && self.backdrop_h <= 4 {
            return;
        }
        self.tex_w = 16;
        self.tex_h = 16;
        self.draw_x = 0;
        self.draw_y = 0;
        self.fab_only_mode = false;
        self.backdrop_w = 4;
        self.backdrop_h = 4;
        self.pixels = vec![0u8; 16 * 16 * 4];
        self.pixels.shrink_to_fit();
    }
}

#[inline(never)]
fn measure_text(
    te: &mut TextEngine,
    text: &str,
    px: u16,
    weight: TextWeight,
    mono: bool,
) -> (u32, u32) {
    let run = te.shape_and_rasterize(text, px, weight, mono);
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
    weight: TextWeight,
    mono: bool,
    color: [u8; 4],
) -> u32 {
    if max_w == 0 || text.is_empty() {
        return 0;
    }
    let run = te.shape_and_rasterize(text, px, weight, mono);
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
    state.tex_w = w;
    state.tex_h = h;
    state.ui_scale_q = 100;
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

fn compute_fullscreen_fab_layout(
    te: &mut TextEngine,
    surf_w: u32,
    surf_h: u32,
    s: f32,
    state: &OverlayState,
) -> (u32, u32, u32, u32, u32, u32) {
    let f_md = sc(13, s) as u16;
    let (ctrl_tw, ctrl_th) = measure_text(te, "控制", f_md, TextWeight::Medium, false);
    let pad_x = sc(10, s);
    let grip_w = sc(7, s);
    let sig_w = sc(15, s);
    let sliders_w = sc(14, s);
    let chev_w = sc(8, s);
    let fab_h = sc(32, s).min(surf_h.saturating_sub(4)).max(1);
    let fab_w = (pad_x
        + grip_w
        + sc(7, s)
        + sig_w
        + sc(8, s)
        + sliders_w
        + sc(6, s)
        + ctrl_tw
        + sc(6, s)
        + chev_w
        + pad_x)
        .min(surf_w.saturating_sub(sc(16, s)));
    let margin = sc(8, s);
    let max_x = surf_w.saturating_sub(fab_w + margin).max(margin);
    let max_y = surf_h.saturating_sub(fab_h + margin).max(margin);
    let default_x = surf_w.saturating_sub(fab_w + sc(185, s)).clamp(margin, max_x);
    let default_y = sc(10, s).clamp(margin, max_y);
    let (fab_x, fab_y) = match state.fullscreen_fab_pos {
        Some((ux, uy)) => (ux.clamp(margin, max_x), uy.clamp(margin, max_y)),
        None => (default_x, default_y),
    };
    (fab_x, fab_y, fab_w, fab_h, ctrl_tw, ctrl_th)
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_fullscreen_fab_into(
    buf: &mut [u8],
    te: &mut TextEngine,
    buf_w: u32,
    buf_h: u32,
    origin_x: u32,
    origin_y: u32,
    surf_w: u32,
    surf_h: u32,
    s: f32,
    hover: Option<(u32, u32)>,
    register_glass: bool,
    state: &mut OverlayState,
) -> (u32, u32, u32, u32) {
    let f_md = sc(13, s) as u16;
    let ctrl_open = state.open_popover == Some(OverlayPopover::Control);
    let (fab_x, fab_y, fab_w, fab_h, ctrl_tw, ctrl_th) =
        compute_fullscreen_fab_layout(te, surf_w, surf_h, s, state);
    let pad_x = sc(10, s);
    let grip_w = sc(7, s);
    let sig_w = sc(15, s);
    let sliders_w = sc(14, s);
    let chev_w = sc(8, s);
    let fab_rad = fab_h / 2;

    state.fullscreen_fab_rect = (fab_x, fab_y, fab_w, fab_h);
    state.control_btn_right_x = fab_x + fab_w;
    state.status_pill_x = fab_x + fab_w;

    let fab_hov =
        state.fullscreen_fab_dragging || rect_hovered(hover, fab_x, fab_y, fab_w, fab_h);
    let (fab_bg, fab_bd, fab_fg, icon_col) = if ctrl_open || state.fullscreen_fab_dragging {
        (
            [238, 242, 255, if register_glass { 226 } else { 242 }],
            ACCENT_INDIGO_BORDER,
            ACCENT_INDIGO,
            ACCENT_INDIGO,
        )
    } else if fab_hov {
        (
            [255, 255, 255, if register_glass { 232 } else { 244 }],
            HAIRLINE_BORDER,
            TEXT_PRIMARY,
            ACCENT_INDIGO,
        )
    } else {
        (
            [255, 255, 255, if register_glass { 198 } else { 232 }],
            HAIRLINE_BORDER,
            TEXT_PRIMARY,
            ACCENT_INDIGO,
        )
    };

    let lx = fab_x.saturating_sub(origin_x);
    let ly = fab_y.saturating_sub(origin_y);
    if register_glass {
        draw_glass_card(
            buf,
            &mut state.glass_rects,
            buf_w,
            buf_h,
            lx,
            ly,
            fab_w,
            fab_h,
            fab_rad,
            s,
            fab_bg,
            fab_bd,
        );
    } else {
        draw_soft_shadow(buf, buf_w, buf_h, lx, ly, fab_w, fab_h, fab_rad, s, 40);
        blend_rounded_rect(buf, buf_w, buf_h, lx, ly, fab_w, fab_h, fab_rad, fab_bg);
        if fab_w > fab_rad * 2 + 2 && fab_h >= 3 {
            blend_rounded_rect(
                buf,
                buf_w,
                buf_h,
                lx + fab_rad,
                ly + 1,
                fab_w.saturating_sub(fab_rad * 2),
                1,
                0,
                CARD_SPECULAR_TOP,
            );
        }
        stroke_rounded_rect(buf, buf_w, buf_h, lx, ly, fab_w, fab_h, fab_rad, fab_bd);
    }

    let fab_cy = ly as f32 + fab_h as f32 * 0.5;
    let grip_col = if state.fullscreen_fab_dragging || ctrl_open {
        ACCENT_INDIGO
    } else if fab_hov {
        TEXT_MUTED
    } else {
        TEXT_DISABLED
    };
    let grip_cx = (lx + pad_x) as f32 + grip_w as f32 * 0.5;
    draw_icon_drag_grip(buf, buf_w, buf_h, grip_cx, fab_cy, s, grip_col);

    let sig_x = lx + pad_x + grip_w + sc(7, s);
    let sig_col = signal_color(state.status_details.signal_level, state.hud_warn);
    draw_icon_signal_bars(
        buf,
        buf_w,
        buf_h,
        sig_x,
        ly + (fab_h.saturating_sub(sc(13, s))) / 2,
        s,
        state.status_details.signal_level,
        sig_col,
    );
    let sliders_x = sig_x + sig_w + sc(8, s);
    let sliders_cx = sliders_x as f32 + sliders_w as f32 * 0.5;
    draw_icon_sliders(buf, buf_w, buf_h, sliders_cx, fab_cy, s, icon_col);
    draw_label(
        buf,
        te,
        buf_w,
        buf_h,
        sliders_x + sliders_w + sc(6, s),
        ly + (fab_h.saturating_sub(ctrl_th)) / 2,
        ctrl_tw + sc(2, s),
        "控制",
        f_md,
        if ctrl_open || state.fullscreen_fab_dragging {
            TextWeight::Semibold
        } else {
            TextWeight::Medium
        },
        false,
        fab_fg,
    );
    draw_icon_chevron_down(
        buf,
        buf_w,
        buf_h,
        (lx + fab_w - pad_x) as f32 - chev_w as f32 * 0.5,
        fab_cy,
        s,
        ctrl_open,
        if ctrl_open { ACCENT_INDIGO } else { TEXT_MUTED },
    );
    state.hits.push(HitTarget {
        x: fab_x,
        y: fab_y,
        w: fab_w,
        h: fab_h,
        action: OverlayClick::FullscreenFab,
    });
    (fab_x, fab_y, fab_w, fab_h)
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn rasterize_fullscreen_fab_local(
    buf: &mut [u8],
    te: &mut TextEngine,
    buf_w: u32,
    buf_h: u32,
    origin_x: u32,
    origin_y: u32,
    surf_w: u32,
    surf_h: u32,
    s: f32,
    state: &mut OverlayState,
) {
    buf.fill(0);
    state.hits.clear();
    state.glass_rects.clear();
    state.file_drawer_rect = (0, 0, 0, 0);
    let hover = if state.confirm_disconnect_open {
        None
    } else {
        state.hover_pos
    };
    let _ = draw_fullscreen_fab_into(
        buf, te, buf_w, buf_h, origin_x, origin_y, surf_w, surf_h, s, hover, false, state,
    );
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
    state.glass_rects.clear();
    state.file_drawer_rect = (0, 0, 0, 0);

    let f_kbd = sc(11, s) as u16;
    let f_sm = sc(12, s) as u16;
    let f_md = sc(13, s) as u16;
    let f_lg = sc(15, s) as u16;
    let hover = if state.confirm_disconnect_open {
        None
    } else {
        state.hover_pos
    };

    // ========================================================================
    // 1. Fullscreen Top-Right Floating Frosted Pill  OR  Windowed Top Bar
    // ========================================================================
    let (pop_y, toast_y, drawer_top_y) = if state.is_fullscreen {
        let (_, fab_y, _, fab_h) = draw_fullscreen_fab_into(
            buf,
            te,
            w,
            h,
            0,
            0,
            w,
            h,
            s,
            hover,
            !overlay_is_fullscreen_fab_only(state),
            state,
        );

        (fab_y + fab_h + sc(8, s), sc(12, s), sc(12, s))
    } else {
        // Windowed / Maximized Unified Single-Row Custom Titlebar & Control Bar (`40px` Linear Light)
        let top_bar_h = top_bar_height_px(s).min(h);
        blend_rounded_rect(buf, w, h, 0, 0, w, top_bar_h, 0, TOP_BAR_BG);
        if top_bar_h >= 2 {
            blend_rounded_rect(buf, w, h, 0, top_bar_h - 1, w, 1, 0, HAIRLINE_BORDER);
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
        let icon_btn_w = sc(30, s);

        // ---- 1a. Far-Right Window Caption Controls (Minimize ─, Maximize/Restore □/❐, Close ✕) ----
        let cap_w = sc(42, s);
        let cap_h = top_bar_h.saturating_sub(1).max(1);
        let cap_cy = cap_h as f32 * 0.5;

        let close_x = w.saturating_sub(cap_w);
        let close_hov = rect_hovered(hover, close_x, 0, cap_w, cap_h);
        if close_hov {
            blend_rounded_rect(buf, w, h, close_x, 0, cap_w, cap_h, 0, [225, 29, 72, 245]);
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
                TEXT_SECONDARY
            },
        );
        state.hits.push(HitTarget {
            x: close_x,
            y: 0,
            w: cap_w,
            h: cap_h,
            action: OverlayClick::RequestDisconnect,
        });

        let max_x = close_x.saturating_sub(cap_w);
        let max_hov = rect_hovered(hover, max_x, 0, cap_w, cap_h);
        if max_hov {
            blend_rounded_rect(buf, w, h, max_x, 0, cap_w, cap_h, 0, [15, 23, 42, 14]);
        }
        let max_col = if max_hov { TEXT_PRIMARY } else { TEXT_SECONDARY };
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

        let min_x = max_x.saturating_sub(cap_w);
        let min_hov = rect_hovered(hover, min_x, 0, cap_w, cap_h);
        if min_hov {
            blend_rounded_rect(buf, w, h, min_x, 0, cap_w, cap_h, 0, [15, 23, 42, 14]);
        }
        draw_icon_caption_minimize(
            buf,
            w,
            h,
            min_x as f32 + cap_w as f32 * 0.5,
            cap_cy,
            s,
            if min_hov { TEXT_PRIMARY } else { TEXT_SECONDARY },
        );
        state.hits.push(HitTarget {
            x: min_x,
            y: 0,
            w: cap_w,
            h: cap_h,
            action: OverlayClick::MinimizeWindow,
        });

        // Subtle vertical hairline between session controls and OS window caption buttons
        let div_x = min_x.saturating_sub(sc(6, s));
        blend_rounded_rect(
            buf,
            w,
            h,
            div_x,
            btn_y + sc(6, s),
            1,
            btn_h.saturating_sub(sc(12, s)),
            0,
            HAIRLINE_DIVIDER,
        );

        // ---- 1b. Right Session Controls (lightweight hairline surfaces + micro-shadows) ----
        let mut rx = div_x.saturating_sub(sc(8, s));

        // (1) Disconnect Icon Button (exit-doorway `[→`)
        let disc_x = rx.saturating_sub(icon_btn_w);
        let disc_hov = rect_hovered(hover, disc_x, btn_y, icon_btn_w, btn_h);
        if disc_hov {
            blend_rounded_rect(buf, w, h, disc_x, btn_y, icon_btn_w, btn_h, btn_rad, [255, 228, 230, 255]);
            stroke_rounded_rect(buf, w, h, disc_x, btn_y, icon_btn_w, btn_h, btn_rad, [244, 63, 94, 70]);
        } else {
            blend_rounded_rect(buf, w, h, disc_x, btn_y, icon_btn_w, btn_h, btn_rad, [255, 241, 242, 210]);
            stroke_rounded_rect(buf, w, h, disc_x, btn_y, icon_btn_w, btn_h, btn_rad, [244, 63, 94, 34]);
        }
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
            action: if state.sessions.len() > 1 {
                OverlayClick::RequestDisconnectCurrent
            } else {
                OverlayClick::RequestDisconnect
            },
        });
        rx = disc_x.saturating_sub(gap);

        // (2) File Transfer Icon Button
        let file_x = rx.saturating_sub(icon_btn_w);
        let file_hov = rect_hovered(hover, file_x, btn_y, icon_btn_w, btn_h);
        let (file_bg, file_bd, file_fg) = if state.show_files {
            (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
        } else if file_hov {
            ([255, 255, 255, 255], HAIRLINE_BORDER, ACCENT_INDIGO)
        } else {
            ([255, 255, 255, 220], HAIRLINE_BORDER, TEXT_SECONDARY)
        };
        if file_hov || state.show_files {
            draw_micro_shadow(buf, w, h, file_x, btn_y, icon_btn_w, btn_h, btn_rad, s);
        }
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

        // (3) Audio Mute Icon Button
        let aud_x = rx.saturating_sub(icon_btn_w);
        let aud_hov = rect_hovered(hover, aud_x, btn_y, icon_btn_w, btn_h);
        let (aud_bg, aud_bd, aud_fg) = if state.audio_muted {
            if aud_hov {
                ([255, 228, 230, 255], [244, 63, 94, 70], [190, 18, 60, 255])
            } else {
                ([255, 241, 242, 230], [244, 63, 94, 38], [225, 29, 72, 255])
            }
        } else if aud_hov {
            ([255, 255, 255, 255], HAIRLINE_BORDER, ACCENT_INDIGO)
        } else {
            ([255, 255, 255, 220], HAIRLINE_BORDER, TEXT_SECONDARY)
        };
        if aud_hov {
            draw_micro_shadow(buf, w, h, aud_x, btn_y, icon_btn_w, btn_h, btn_rad, s);
        }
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

        // (3b) Fullscreen Icon Button — right between Control and Audio for one-click fullscreen
        let fs_x = rx.saturating_sub(icon_btn_w);
        let fs_hov = rect_hovered(hover, fs_x, btn_y, icon_btn_w, btn_h);
        let (fs_bg, fs_bd, fs_fg) = if fs_hov {
            ([255, 255, 255, 255], ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
        } else {
            ([255, 255, 255, 220], HAIRLINE_BORDER, TEXT_SECONDARY)
        };
        if fs_hov {
            draw_micro_shadow(buf, w, h, fs_x, btn_y, icon_btn_w, btn_h, btn_rad, s);
        }
        blend_rounded_rect(buf, w, h, fs_x, btn_y, icon_btn_w, btn_h, btn_rad, fs_bg);
        stroke_rounded_rect(buf, w, h, fs_x, btn_y, icon_btn_w, btn_h, btn_rad, fs_bd);
        draw_icon_fullscreen(
            buf,
            w,
            h,
            fs_x as f32 + icon_btn_w as f32 * 0.5,
            btn_y as f32 + btn_h as f32 * 0.5,
            s,
            fs_fg,
        );
        state.hits.push(HitTarget {
            x: fs_x,
            y: btn_y,
            w: icon_btn_w,
            h: btn_h,
            action: OverlayClick::ToggleFullscreen,
        });
        rx = fs_x.saturating_sub(gap);

        // (4) Control Menu Button — soft Indigo tint when open (zero heavy solid blue block!)
        let (ctrl_tw, ctrl_th) = measure_text(te, "控制", f_md, TextWeight::Medium, false);
        let ctrl_pad = sc(10, s);
        let sliders_w = sc(14, s);
        let chev_w = sc(8, s);
        let ctrl_w = ctrl_pad + sliders_w + sc(6, s) + ctrl_tw + sc(5, s) + chev_w + ctrl_pad;
        let ctrl_x = rx.saturating_sub(ctrl_w);
        state.control_btn_right_x = ctrl_x + ctrl_w;
        let ctrl_open = state.open_popover == Some(OverlayPopover::Control);
        let ctrl_hov = rect_hovered(hover, ctrl_x, btn_y, ctrl_w, btn_h);
        let (ctrl_bg, ctrl_bd, ctrl_fg, ctrl_icon_fg) = if ctrl_open {
            (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO, ACCENT_INDIGO)
        } else if ctrl_hov {
            ([255, 255, 255, 255], ACCENT_INDIGO_BORDER, TEXT_PRIMARY, ACCENT_INDIGO)
        } else {
            ([255, 255, 255, 245], HAIRLINE_BORDER, TEXT_PRIMARY, ACCENT_INDIGO)
        };
        draw_micro_shadow(buf, w, h, ctrl_x, btn_y, ctrl_w, btn_h, btn_rad, s);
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
            if ctrl_open {
                TextWeight::Semibold
            } else {
                TextWeight::Medium
            },
            false,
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
            if ctrl_open { ACCENT_INDIGO } else { TEXT_MUTED },
        );
        state.hits.push(HitTarget {
            x: ctrl_x,
            y: btn_y,
            w: ctrl_w,
            h: btn_h,
            action: OverlayClick::TogglePopover(OverlayPopover::Control),
        });
        rx = ctrl_x.saturating_sub(sc(8, s));

        // (5) Clickable Status Pill (4-bar signal + tabular monospace RTT/FPS + muted timer)
        let (hud_tw, hud_th) = measure_text(te, &state.hud_pill_text, f_sm, TextWeight::Medium, true);
        let timer_txt = &state.status_details.session_timer_text;
        let (tm_tw, tm_th) = measure_text(te, timer_txt, f_sm, TextWeight::Regular, true);
        let st_pad = sc(10, s);
        let sig_w = sc(15, s);
        let inner_sep_w = sc(10, s);
        let st_w = (st_pad + sig_w + sc(7, s) + hud_tw + inner_sep_w + tm_tw + sc(6, s) + chev_w + st_pad)
            .min(rx.saturating_sub(sc(120, s)).max(sc(104, s)));
        let st_x = rx.saturating_sub(st_w);
        state.status_pill_x = st_x;
        let st_open = state.open_popover == Some(OverlayPopover::StatusDetails);
        let st_hov = rect_hovered(hover, st_x, btn_y, st_w, btn_h);
        let (st_bg, st_bd, st_fg) = if st_open {
            (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
        } else if state.hud_warn {
            ([255, 251, 235, 250], [245, 158, 11, 88], [180, 83, 9, 255])
        } else if st_hov {
            ([255, 255, 255, 255], ACCENT_INDIGO_BORDER, TEXT_PRIMARY)
        } else {
            ([255, 255, 255, 245], HAIRLINE_BORDER, TEXT_PRIMARY)
        };
        draw_micro_shadow(buf, w, h, st_x, btn_y, st_w, btn_h, btn_rad, s);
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
        let text_start_x = st_x + st_pad + sig_w + sc(7, s);
        let st_text_max_w = st_w.saturating_sub(st_pad * 2 + sig_w + sc(13, s) + chev_w);
        let drawn_hud = draw_label(
            buf,
            te,
            w,
            h,
            text_start_x,
            btn_y + (btn_h.saturating_sub(hud_th)) / 2,
            st_text_max_w,
            &state.hud_pill_text,
            f_sm,
            TextWeight::Medium,
            true,
            st_fg,
        );
        let rem_for_timer = st_text_max_w.saturating_sub(drawn_hud + inner_sep_w);
        if rem_for_timer >= sc(24, s) {
            let sep_x = text_start_x + drawn_hud + sc(5, s);
            blend_rounded_rect(
                buf,
                w,
                h,
                sep_x,
                btn_y + sc(8, s),
                1,
                btn_h.saturating_sub(sc(16, s)),
                0,
                HAIRLINE_DIVIDER,
            );
            draw_label(
                buf,
                te,
                w,
                h,
                text_start_x + drawn_hud + inner_sep_w,
                btn_y + (btn_h.saturating_sub(tm_th)) / 2,
                rem_for_timer,
                timer_txt,
                f_sm,
                TextWeight::Regular,
                true,
                TEXT_MUTED,
            );
        }
        draw_icon_chevron_down(
            buf,
            w,
            h,
            (st_x + st_w - st_pad) as f32 - chev_w as f32 * 0.5,
            btn_y as f32 + btn_h as f32 * 0.5,
            s,
            st_open,
            if st_open { ACCENT_INDIGO } else { TEXT_MUTED },
        );
        state.hits.push(HitTarget {
            x: st_x,
            y: btn_y,
            w: st_w,
            h: btn_h,
            action: OverlayClick::TogglePopover(OverlayPopover::StatusDetails),
        });

        let mut right_edge_x = st_x;
        if state.view_only || state.privacy_screen || state.block_local_input {
            let mode_badge = match (state.view_only, state.privacy_screen, state.block_local_input)
            {
                (true, true, _) => "仅观看 · 隐私屏",
                (true, false, true) => "仅观看 · 锁输入",
                (true, false, false) => "仅观看",
                (false, true, true) => "隐私屏 · 锁输入",
                (false, true, false) => "隐私防窥",
                (false, false, true) => "已锁输入",
                (false, false, false) => "",
            };
            if !mode_badge.is_empty() && right_edge_x > sc(240, s) {
                let (mb_tw, mb_th) =
                    measure_text(te, mode_badge, f_sm, TextWeight::Semibold, false);
                let mb_w = (mb_tw + sc(16, s)).min(sc(132, s));
                let mb_x = right_edge_x.saturating_sub(mb_w + sc(6, s));
                let (mb_bg, mb_bd, mb_fg) = if state.view_only {
                    ([255, 251, 235, 252], [245, 158, 11, 120], [180, 83, 9, 255])
                } else {
                    (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
                };
                blend_rounded_rect(buf, w, h, mb_x, btn_y, mb_w, btn_h, btn_rad, mb_bg);
                stroke_rounded_rect(buf, w, h, mb_x, btn_y, mb_w, btn_h, btn_rad, mb_bd);
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    mb_x + (mb_w.saturating_sub(mb_tw)) / 2,
                    btn_y + (btn_h.saturating_sub(mb_th)) / 2,
                    mb_w.saturating_sub(sc(8, s)),
                    mode_badge,
                    f_sm,
                    TextWeight::Semibold,
                    false,
                    mb_fg,
                );
                state.hits.push(HitTarget {
                    x: mb_x,
                    y: btn_y,
                    w: mb_w,
                    h: btn_h,
                    action: OverlayClick::TogglePopover(OverlayPopover::Control),
                });
                right_edge_x = mb_x;
            }
        }

        // ---- 1c. Left Section: Clickable Device Switcher (`HOME(000-111-111)`) + Screen Tabs ----
        let left_limit = right_edge_x.saturating_sub(sc(10, s));
        let mut lx = sc(10, s);

        if !state.peer_label.is_empty() && left_limit > sc(220, s) {
            let multi_sessions = state.sessions.len() > 1;
            let sw_open = state.open_popover == Some(OverlayPopover::SessionSwitcher);
            let peer_mono = state.peer_label.is_ascii() && !state.peer_label.contains('(');
            let mon_icon_w = sc(15, s);
            let pad_l = sc(8, s);
            let pad_r = sc(8, s);
            let (peer_tw, peer_th) =
                measure_text(te, &state.peer_label, f_md, TextWeight::Semibold, peer_mono);
            let count_txt = if multi_sessions {
                format!("{}", state.sessions.len())
            } else {
                String::new()
            };
            let (cnt_tw, cnt_th) = if multi_sessions {
                measure_text(te, &count_txt, f_kbd, TextWeight::Semibold, true)
            } else {
                (0, 0)
            };
            let badge_w = if multi_sessions {
                (cnt_tw + sc(10, s)).max(sc(18, s))
            } else {
                0
            };
            let badge_gap = if multi_sessions { sc(6, s) } else { 0 };
            let sw_chev_w = if multi_sessions { sc(8, s) } else { 0 };
            let sw_chev_gap = if multi_sessions { sc(5, s) } else { 0 };
            let chrome_w =
                pad_l + mon_icon_w + sc(6, s) + badge_gap + badge_w + sw_chev_gap + sw_chev_w + pad_r;
            // Reserve space for at least `屏幕 1` (~96px) while letting remarks like
            // `HOME(000-111-111)` expand comfortably up to `248px` on standard windows.
            let avail_for_text = left_limit
                .saturating_sub(lx + chrome_w + sc(118, s))
                .max(sc(86, s));
            let max_peer_tw = peer_tw.min(sc(248, s)).min(avail_for_text);
            let pill_w = chrome_w + max_peer_tw;
            let pill_x = lx;
            state.peer_pill_x = pill_x;

            let sw_hov = rect_hovered(hover, pill_x, btn_y, pill_w, btn_h);
            if sw_open || sw_hov || multi_sessions {
                let (bg, bd) = if sw_open {
                    (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER)
                } else if sw_hov {
                    ([255, 255, 255, 255], ACCENT_INDIGO_BORDER)
                } else {
                    ([255, 255, 255, 240], HAIRLINE_BORDER)
                };
                if sw_hov || sw_open || multi_sessions {
                    draw_micro_shadow(buf, w, h, pill_x, btn_y, pill_w, btn_h, btn_rad, s);
                }
                blend_rounded_rect(buf, w, h, pill_x, btn_y, pill_w, btn_h, btn_rad, bg);
                stroke_rounded_rect(buf, w, h, pill_x, btn_y, pill_w, btn_h, btn_rad, bd);
            }

            let mut ix = pill_x + pad_l;
            draw_icon_monitor(
                buf,
                w,
                h,
                ix as f32 + mon_icon_w as f32 * 0.5,
                btn_y as f32 + btn_h as f32 * 0.5,
                s,
                ACCENT_INDIGO,
            );
            ix += mon_icon_w + sc(6, s);
            let peer_fg = if sw_open { ACCENT_INDIGO } else { TEXT_PRIMARY };
            draw_label(
                buf,
                te,
                w,
                h,
                ix,
                btn_y + (btn_h.saturating_sub(peer_th)) / 2,
                max_peer_tw + sc(2, s),
                &state.peer_label,
                f_md,
                TextWeight::Semibold,
                peer_mono,
                peer_fg,
            );
            ix += max_peer_tw;
            if multi_sessions {
                ix += badge_gap;
                let badge_h = sc(17, s);
                let badge_y = btn_y + (btn_h.saturating_sub(badge_h)) / 2;
                let (b_bg, b_fg) = if sw_open {
                    (ACCENT_INDIGO, [255, 255, 255, 255])
                } else {
                    (ACCENT_INDIGO_SOFT, ACCENT_INDIGO)
                };
                blend_rounded_rect(buf, w, h, ix, badge_y, badge_w, badge_h, badge_h / 2, b_bg);
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    ix + (badge_w.saturating_sub(cnt_tw)) / 2,
                    badge_y + (badge_h.saturating_sub(cnt_th)) / 2,
                    badge_w,
                    &count_txt,
                    f_kbd,
                    TextWeight::Semibold,
                    true,
                    b_fg,
                );
                ix += badge_w + sw_chev_gap;
                draw_icon_chevron_down(
                    buf,
                    w,
                    h,
                    ix as f32 + sw_chev_w as f32 * 0.5,
                    btn_y as f32 + btn_h as f32 * 0.5,
                    s,
                    sw_open,
                    if sw_open { ACCENT_INDIGO } else { TEXT_MUTED },
                );
            }
            state.hits.push(HitTarget {
                x: pill_x,
                y: btn_y,
                w: pill_w,
                h: btn_h,
                action: OverlayClick::TogglePopover(OverlayPopover::SessionSwitcher),
            });

            lx = pill_x + pill_w + sc(8, s);
            blend_rounded_rect(
                buf,
                w,
                h,
                lx,
                btn_y + sc(6, s),
                1,
                btn_h.saturating_sub(sc(12, s)),
                0,
                HAIRLINE_DIVIDER,
            );
            lx += sc(10, s);
        }

        let total_mons = state.monitor_count.max(1);
        let tab_gap = sc(8, s);
        let dot_slot = sc(12, s);
        let mut mon_tabs: Vec<(u8, String, bool, bool, u32, u32, u32, u32)> = Vec::new();
        let mut tabs_total_w = 0u32;
        for idx in 0..total_mons {
            let is_active_mon = state.active_monitor == idx;
            let is_cur = state.active_terminal_id.is_none() && is_active_mon;
            let is_vdd_tab = (state.active_is_vdd && is_active_mon)
                || (state.vdd_enabled && state.known_vdd_monitor == Some(idx));
            let lbl = if is_vdd_tab {
                let tag = if state.vdd_dims.0 >= 3800 {
                    "4K".to_string()
                } else if state.vdd_dims.0 >= 2500 {
                    "2K".to_string()
                } else if state.vdd_dims.0 >= 1900 {
                    "1080P".to_string()
                } else if state.vdd_dims.1 >= 480 {
                    format!("{}P", state.vdd_dims.1)
                } else {
                    "4K".to_string()
                };
                if idx > 0 {
                    format!("屏幕 {} · {tag}", idx + 1)
                } else {
                    format!("虚拟屏 {tag}")
                }
            } else {
                format!("屏幕 {}", idx + 1)
            };
            let show_close_x = is_vdd_tab && state.vdd_enabled;
            let weight = if is_cur {
                TextWeight::Semibold
            } else {
                TextWeight::Medium
            };
            let (tw, th) = measure_text(te, &lbl, f_sm, weight, false);
            let pad_l = sc(11, s) + if is_cur { dot_slot } else { 0 };
            let pad_r = if show_close_x { sc(4, s) } else { sc(12, s) };
            let close_w = if show_close_x { sc(24, s) } else { 0 };
            let tab_w = pad_l + tw + pad_r + close_w;
            let next_w = tabs_total_w + if mon_tabs.is_empty() { 0 } else { tab_gap } + tab_w;
            if lx + next_w > left_limit {
                break;
            }
            if !mon_tabs.is_empty() {
                tabs_total_w += tab_gap;
            }
            tabs_total_w += tab_w;
            mon_tabs.push((idx, lbl, is_cur, is_vdd_tab, tab_w, tw, th, close_w));
        }

        if !mon_tabs.is_empty() {
            let mut tx = lx;
            for (idx, lbl, is_cur, is_vdd_tab, tab_w, tw, th, close_w) in mon_tabs {
                let show_close_x = close_w > 0;
                let tab_hov = rect_hovered(hover, tx, btn_y, tab_w, btn_h);
                if is_cur {
                    // Distinct, unmistakable active screen pill (Indigo for Screen 1 / standard
                    // displays, Violet for virtual Screen 2) with crisp white Semibold label +
                    // luminous status dot so the active display stands out at a 0.1s glance!
                    let active_bg = if is_vdd_tab {
                        [124, 58, 237, 255] // Violet-600 #7C3AED
                    } else {
                        ACCENT_INDIGO // Indigo-600 #4F46E5
                    };
                    let active_border = if is_vdd_tab {
                        [109, 40, 217, 235] // Violet-700
                    } else {
                        ACCENT_INDIGO_HOVER // Indigo-700
                    };
                    draw_micro_shadow(buf, w, h, tx, btn_y, tab_w, btn_h, btn_rad, s);
                    blend_rounded_rect(buf, w, h, tx, btn_y, tab_w, btn_h, btn_rad, active_bg);
                    stroke_rounded_rect(
                        buf,
                        w,
                        h,
                        tx,
                        btn_y,
                        tab_w,
                        btn_h,
                        btn_rad,
                        active_border,
                    );
                    let dot_cx = (tx + sc(10, s)) as f32 + 2.4 * s;
                    let dot_cy = btn_y as f32 + btn_h as f32 * 0.5;
                    fill_circle_f(buf, w, h, dot_cx, dot_cy, 4.5 * s, [255, 255, 255, 62]);
                    fill_circle_f(buf, w, h, dot_cx, dot_cy, 2.6 * s, [255, 255, 255, 250]);
                } else {
                    let inactive_bg = if tab_hov {
                        [226, 232, 240, 255] // Slate-200 hover
                    } else {
                        [241, 245, 249, 248] // Slate-100 recessed pill
                    };
                    let inactive_border = if tab_hov {
                        [79, 70, 229, 96]
                    } else {
                        [15, 23, 42, 34]
                    };
                    blend_rounded_rect(buf, w, h, tx, btn_y, tab_w, btn_h, btn_rad, inactive_bg);
                    stroke_rounded_rect(
                        buf,
                        w,
                        h,
                        tx,
                        btn_y,
                        tab_w,
                        btn_h,
                        btn_rad,
                        inactive_border,
                    );
                }
                let text_x = tx + sc(11, s) + if is_cur { dot_slot } else { 0 };
                let (tab_fg, tab_wt) = if is_cur {
                    ([255, 255, 255, 255], TextWeight::Semibold)
                } else if tab_hov {
                    (TEXT_PRIMARY, TextWeight::Medium)
                } else {
                    (TEXT_SECONDARY, TextWeight::Medium)
                };
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    text_x,
                    btn_y + (btn_h.saturating_sub(th)) / 2,
                    tw + sc(2, s),
                    &lbl,
                    f_sm,
                    tab_wt,
                    false,
                    tab_fg,
                );
                let select_w = tab_w.saturating_sub(close_w);
                state.hits.push(HitTarget {
                    x: tx,
                    y: btn_y,
                    w: select_w,
                    h: btn_h,
                    action: OverlayClick::SelectMonitor(idx),
                });
                if show_close_x {
                    let cx_box = tx + select_w;
                    let close_hov = rect_hovered(hover, cx_box, btn_y, close_w, btn_h);
                    if close_hov {
                        let pad_y = sc(4, s);
                        blend_rounded_rect(
                            buf,
                            w,
                            h,
                            cx_box,
                            btn_y + pad_y,
                            close_w.saturating_sub(sc(3, s)),
                            btn_h.saturating_sub(pad_y * 2),
                            sc(6, s),
                            if is_cur {
                                [239, 68, 68, 240]
                            } else {
                                [254, 226, 226, 245]
                            },
                        );
                    }
                    draw_icon_close_x(
                        buf,
                        w,
                        h,
                        cx_box as f32 + close_w as f32 * 0.44,
                        btn_y as f32 + btn_h as f32 * 0.5,
                        s,
                        if close_hov {
                            if is_cur {
                                [255, 255, 255, 255]
                            } else {
                                [220, 38, 38, 255]
                            }
                        } else if is_cur {
                            [238, 242, 255, 225]
                        } else {
                            TEXT_MUTED
                        },
                    );
                    state.hits.push(HitTarget {
                        x: cx_box,
                        y: btn_y,
                        w: close_w,
                        h: btn_h,
                        action: OverlayClick::RemoveVdd,
                    });
                }
                tx += tab_w + tab_gap;
            }
            lx = tx;
        }

        if !state.vdd_enabled {
            let add_lbl = "+ 虚拟屏";
            let (aw, ah) = measure_text(te, add_lbl, f_sm, TextWeight::Medium, false);
            let add_w = aw + sc(18, s);
            if lx + add_w <= left_limit {
                let add_hov = rect_hovered(hover, lx, btn_y, add_w, btn_h);
                if add_hov {
                    draw_micro_shadow(buf, w, h, lx, btn_y, add_w, btn_h, btn_rad, s);
                }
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
                        ACCENT_INDIGO_SOFT
                    } else {
                        [255, 255, 255, 235]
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
                        ACCENT_INDIGO_BORDER
                    } else {
                        HAIRLINE_BORDER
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
                    TextWeight::Medium,
                    false,
                    if add_hov { ACCENT_INDIGO } else { TEXT_SECONDARY },
                );
                state.hits.push(HitTarget {
                    x: lx,
                    y: btn_y,
                    w: add_w,
                    h: btn_h,
                    action: OverlayClick::ToggleVdd,
                });
                lx += add_w + tab_gap;
            }
        }

        // Embedded Remote Terminal tab / switcher right next to `+ 虚拟屏` / Virtual Display tab
        {
            let term_count = state.terminals.len();
            let in_term = state.active_terminal_id.is_some();
            let term_sw_open = state.open_popover == Some(OverlayPopover::TerminalSwitcher);
            let active_tab = state
                .active_terminal_id
                .and_then(|tid| state.terminals.iter().find(|t| t.terminal_id == tid));
            let term_lbl = if term_count == 0 {
                "远程终端".to_string()
            } else if let Some(tab) = active_tab {
                if term_count > 1 {
                    format!("{} ({})", tab.title, term_count)
                } else {
                    tab.title.clone()
                }
            } else {
                format!("远程终端 ({})", term_count)
            };
            let lbl_wt = if in_term {
                TextWeight::Semibold
            } else {
                TextWeight::Medium
            };
            let (tw, th) = measure_text(te, &term_lbl, f_sm, lbl_wt, false);
            let icon_w = sc(14, s);
            let drop_w = sc(18, s);
            let full_w = sc(8, s) + icon_w + sc(5, s) + tw + sc(4, s) + drop_w;
            let compact_w = icon_btn_w;
            let (draw_full, term_w) = if lx + full_w <= left_limit {
                (true, full_w)
            } else if lx + compact_w <= left_limit {
                (false, compact_w)
            } else {
                (false, 0)
            };
            if term_w > 0 {
                state.terminal_btn_x = lx;
                let term_hov = rect_hovered(hover, lx, btn_y, term_w, btn_h);
                if in_term || term_hov || term_sw_open {
                    draw_micro_shadow(buf, w, h, lx, btn_y, term_w, btn_h, btn_rad, s);
                }
                let (bg, bd, fg) = if in_term {
                    (ACCENT_INDIGO, ACCENT_INDIGO_HOVER, [255, 255, 255, 255])
                } else if term_hov || term_sw_open {
                    (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
                } else if term_count > 0 {
                    ([238, 242, 255, 210], ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
                } else {
                    ([255, 255, 255, 235], HAIRLINE_BORDER, TEXT_SECONDARY)
                };
                blend_rounded_rect(buf, w, h, lx, btn_y, term_w, btn_h, btn_rad, bg);
                stroke_rounded_rect(buf, w, h, lx, btn_y, term_w, btn_h, btn_rad, bd);
                if draw_full {
                    draw_icon_terminal(
                        buf,
                        w,
                        h,
                        (lx + sc(8, s)) as f32 + icon_w as f32 * 0.5,
                        btn_y as f32 + btn_h as f32 * 0.5,
                        s,
                        fg,
                    );
                    draw_label(
                        buf,
                        te,
                        w,
                        h,
                        lx + sc(8, s) + icon_w + sc(5, s),
                        btn_y + (btn_h.saturating_sub(th)) / 2,
                        tw + sc(2, s),
                        &term_lbl,
                        f_sm,
                        lbl_wt,
                        false,
                        fg,
                    );
                    let chev_x = lx + term_w - drop_w;
                    draw_icon_chevron_down(
                        buf,
                        w,
                        h,
                        chev_x as f32 + drop_w as f32 * 0.45,
                        btn_y as f32 + btn_h as f32 * 0.5,
                        s,
                        term_sw_open,
                        fg,
                    );
                } else {
                    draw_icon_terminal(
                        buf,
                        w,
                        h,
                        lx as f32 + term_w as f32 * 0.5,
                        btn_y as f32 + btn_h as f32 * 0.5,
                        s,
                        fg,
                    );
                }
                // Clicking `远程终端` always opens the Host shell-picker & terminal switcher popover
                // so the user can directly pick any shell supported by the connected Host (or
                // switch between already-opened terminals on this Host).
                state.hits.push(HitTarget {
                    x: lx,
                    y: btn_y,
                    w: term_w,
                    h: btn_h,
                    action: OverlayClick::TogglePopover(OverlayPopover::TerminalSwitcher),
                });
            }
        }

        (top_bar_h + sc(6, s), top_bar_h + sc(8, s), top_bar_h)
    };

    // ========================================================================
    // 2. Short-Lived Action Toast (100% Click-Through, Frosted Light Glass)
    // ========================================================================
    let show_toast = !state.confirm_disconnect_open
        && match state.open_popover {
            None => true,
            Some(OverlayPopover::Control) => state
                .status_details
                .active_note
                .as_deref()
                .is_some_and(|n| n.starts_with("告警:")),
            Some(OverlayPopover::StatusDetails)
            | Some(OverlayPopover::SessionSwitcher)
            | Some(OverlayPopover::TerminalSwitcher)
            | Some(OverlayPopover::TerminalFont) => false,
        };
    if show_toast {
        if let Some(ref note) = state.status_details.active_note {
            if !note.is_empty() {
                let (nw, nh) = measure_text(te, note, f_sm, TextWeight::Medium, false);
                let pad_x = sc(12, s);
                let pad_y = sc(7, s);
                let dot_space = sc(12, s);
                let box_w = (nw + pad_x * 2 + dot_space).min(w.saturating_sub(sc(28, s)));
                let box_h = nh + pad_y * 2;
                let tx = sc(14, s);
                let ty = toast_y;
                let is_alert = note.starts_with("告警:") || note.contains("失败");
                let (bg, bd, dot_col, fg) = if is_alert {
                    (
                        [255, 251, 235, 224],
                        [245, 158, 11, 70],
                        [245, 158, 11, 255],
                        [180, 83, 9, 255],
                    )
                } else {
                    (
                        GLASS_PANEL_BG,
                        HAIRLINE_BORDER,
                        ACCENT_INDIGO,
                        TEXT_PRIMARY,
                    )
                };
                draw_glass_card(
                    buf,
                    &mut state.glass_rects,
                    w,
                    h,
                    tx,
                    ty,
                    box_w,
                    box_h,
                    sc(10, s),
                    s,
                    bg,
                    bd,
                );
                fill_circle_f(
                    buf,
                    w,
                    h,
                    (tx + pad_x) as f32 + 2.5 * s,
                    ty as f32 + box_h as f32 * 0.5,
                    2.8 * s,
                    dot_col,
                );
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    tx + pad_x + dot_space,
                    ty + pad_y,
                    box_w.saturating_sub(pad_x * 2 + dot_space),
                    note,
                    f_sm,
                    TextWeight::Medium,
                    false,
                    fg,
                );
            }
        }
    }

    // ========================================================================
    // 3. Interactive Frosted-Glass Popovers (Session Switcher / Status / Control)
    // ========================================================================
    state.terminal_font_popover_rect = (0, 0, 0, 0);
    if let Some(pop) = state.open_popover {
        match pop {
            OverlayPopover::SessionSwitcher => {
                draw_session_switcher_popover(
                    buf, te, w, h, s, pop_y, f_kbd, f_sm, f_md, f_lg, hover, state,
                );
            }
            OverlayPopover::TerminalSwitcher => {
                draw_terminal_switcher_popover(
                    buf, te, w, h, s, pop_y, f_kbd, f_sm, f_md, f_lg, hover, state,
                );
            }
            OverlayPopover::TerminalFont => {
                draw_terminal_font_popover(
                    buf, te, w, h, s, pop_y, f_kbd, f_sm, f_md, f_lg, hover, state,
                );
            }
            OverlayPopover::StatusDetails => {
                draw_status_details_popover(buf, te, w, h, s, pop_y, f_sm, f_md, f_lg, hover, state);
            }
            OverlayPopover::Control => {
                draw_control_popover(
                    buf, te, w, h, s, pop_y, f_kbd, f_sm, f_md, f_lg, hover, state,
                );
            }
        }
    }

    // ========================================================================
    // 4. Reconnect / Network Status Banner (Bottom-Center, Frosted Amber)
    // ========================================================================
    if let Some(ref banner) = state.reconnect_banner {
        let bw = (w.saturating_sub(sc(40, s))).min(sc(640, s));
        let bh = sc(38, s);
        let bx = w.saturating_sub(bw) / 2;
        let by = h.saturating_sub(bh + sc(22, s));
        let rad = sc(11, s);
        draw_glass_card(
            buf,
            &mut state.glass_rects,
            w,
            h,
            bx,
            by,
            bw,
            bh,
            rad,
            s,
            [255, 251, 235, 224],
            [245, 158, 11, 80],
        );
        let (_, th) = measure_text(te, banner, f_md, TextWeight::Medium, false);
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
            TextWeight::Medium,
            false,
            [180, 83, 9, 255],
        );
    }

    // ========================================================================
    // 5. Right-Side Frosted Slide-Over File Transfer Drawer
    // ========================================================================
    if state.show_files {
        draw_files_drawer(buf, te, w, h, s, drawer_top_y, f_sm, f_md, f_lg, hover, state);
    }

    // ========================================================================
    // 6. Centered Frosted Disconnect Confirmation Modal (Topmost Layer)
    // ========================================================================
    if state.confirm_disconnect_open {
        draw_disconnect_modal(buf, te, w, h, s, f_kbd, f_sm, f_md, f_lg, state);
    }
}

/// 5-layer diffused ambient + key shadow matching macOS / Linear floating panels.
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
        (sc(14, s), sc(8, s), (u32::from(base_alpha) * 10 / 100) as u8),
        (sc(9, s), sc(5, s), (u32::from(base_alpha) * 16 / 100) as u8),
        (sc(5, s), sc(3, s), (u32::from(base_alpha) * 24 / 100) as u8),
        (sc(2, s), sc(2, s), (u32::from(base_alpha) * 32 / 100) as u8),
        (sc(1, s), sc(1, s), (u32::from(base_alpha) * 40 / 100) as u8),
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

/// Delicate 2-layer elevation micro-shadow for active segmented thumbs, switches, and top-bar pills.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_micro_shadow(
    buf: &mut [u8],
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    rw: u32,
    rh: u32,
    radius: u32,
    s: f32,
) {
    if rw == 0 || rh == 0 {
        return;
    }
    let sp2 = sc(2, s);
    let dy1 = sc(1, s);
    blend_rounded_rect(
        buf,
        w,
        h,
        x.saturating_sub(sp2),
        y + dy1,
        rw + sp2 * 2,
        rh + sp2,
        radius + sp2,
        [15, 23, 42, 8],
    );
    blend_rounded_rect(
        buf,
        w,
        h,
        x.saturating_sub(1),
        y + dy1,
        rw + 2,
        rh + 1,
        radius + 1,
        [15, 23, 42, 13],
    );
}

/// Draws a frosted-glass floating card with diffused shadow, GPU `backdrop-filter: blur(16px)`
/// region registration, subtle inner top highlight, and `1px solid rgba(15,23,42,0.06)` border.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_glass_card(
    buf: &mut [u8],
    glass_rects: &mut Vec<GlassRect>,
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    rw: u32,
    rh: u32,
    radius: u32,
    s: f32,
    bg: [u8; 4],
    border: [u8; 4],
) {
    if glass_rects.len() < 4 {
        glass_rects.push(GlassRect {
            x,
            y,
            w: rw,
            h: rh,
            radius,
        });
    }
    draw_soft_shadow(buf, w, h, x, y, rw, rh, radius, s, 40);
    blend_rounded_rect(buf, w, h, x, y, rw, rh, radius, bg);
    // Subtle top-edge inner specular highlight (macOS vibrancy glass rim)
    if rw > radius * 2 + 2 && rh >= 3 {
        blend_rounded_rect(
            buf,
            w,
            h,
            x + radius,
            y + 1,
            rw.saturating_sub(radius * 2),
            1,
            0,
            CARD_SPECULAR_TOP,
        );
    }
    stroke_rounded_rect(buf, w, h, x, y, rw, rh, radius, border);
}

/// Renders a lightweight `<kbd>` keyboard shortcut badge right-aligned against `right_x` and
/// returns the new available left X edge (`badge_x - gap`).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_kbd_badge(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    right_x: u32,
    center_y: u32,
    key_text: &str,
    f_kbd: u16,
) -> u32 {
    let (tw, th) = measure_text(te, key_text, f_kbd, TextWeight::Regular, true);
    let pad_x = sc(6, s);
    let bw = tw + pad_x * 2;
    let bh = (th + sc(4, s)).max(sc(18, s));
    let bx = right_x.saturating_sub(bw);
    let by = center_y.saturating_sub(bh / 2);
    let rad = sc(5, s);

    // Subtle 1px lower keycap lip + soft cool-gray surface + hairline border
    blend_rounded_rect(buf, w, h, bx, by + 1, bw, bh, rad, [15, 23, 42, 22]);
    blend_rounded_rect(buf, w, h, bx, by, bw, bh, rad, [241, 245, 249, 242]);
    stroke_rounded_rect(buf, w, h, bx, by, bw, bh, rad, [15, 23, 42, 20]);
    draw_label(
        buf,
        te,
        w,
        h,
        bx + pad_x,
        by + (bh.saturating_sub(th)) / 2,
        tw + 2,
        key_text,
        f_kbd,
        TextWeight::Regular,
        true,
        TEXT_MUTED,
    );
    bx
}

/// Draws a clean section heading (`Medium` slate) on the left and zero or more `<kbd>` shortcut
/// badges right-aligned on the far right — keeping titles uncluttered and scannable.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_section_header_with_kbd(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    x: u32,
    y: u32,
    row_w: u32,
    row_h: u32,
    title: &str,
    shortcuts: &[&str],
    font_px: u16,
    f_kbd: u16,
) {
    let mut right_edge = x + row_w;
    let cy = y + row_h / 2;
    for &kbd in shortcuts.iter().rev() {
        let bx = draw_kbd_badge(buf, te, w, h, s, right_edge, cy, kbd, f_kbd);
        right_edge = bx.saturating_sub(sc(4, s));
    }
    let (_, th) = measure_text(te, title, font_px, TextWeight::Medium, false);
    draw_label(
        buf,
        te,
        w,
        h,
        x,
        y + (row_h.saturating_sub(th)) / 2,
        right_edge.saturating_sub(x + sc(4, s)),
        title,
        font_px,
        TextWeight::Medium,
        false,
        [71, 85, 105, 255],
    );
}

struct SegItem<'a> {
    label: &'a str,
    active: bool,
    enabled: bool,
    mono: bool,
    action: OverlayClick,
}

/// Modern macOS / Linear Segmented Control: recessed cool-gray track with an elevated pure-white
/// active thumb + micro-shadow (replacing heavy bordered blue capsule grids).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_segmented_control(
    buf: &mut [u8],
    te: &mut TextEngine,
    hits: &mut Vec<HitTarget>,
    w: u32,
    h: u32,
    s: f32,
    x: u32,
    y: u32,
    ctrl_w: u32,
    ctrl_h: u32,
    font_px: u16,
    items: &[SegItem<'_>],
    hover: Option<(u32, u32)>,
) {
    if items.is_empty() || ctrl_w < 8 || ctrl_h < 8 {
        return;
    }
    let rad = sc(9, s);
    let pad = sc(3, s);
    let inner_rad = rad.saturating_sub(2).max(5);
    blend_rounded_rect(buf, w, h, x, y, ctrl_w, ctrl_h, rad, TRACK_BG);
    stroke_rounded_rect(buf, w, h, x, y, ctrl_w, ctrl_h, rad, HAIRLINE_SUBTLE);

    let inner_x = x + pad;
    let inner_y = y + pad;
    let inner_w = ctrl_w.saturating_sub(pad * 2);
    let inner_h = ctrl_h.saturating_sub(pad * 2).max(1);
    let n = items.len() as u32;
    let seg_gap = sc(2, s);
    let total_gap = seg_gap * n.saturating_sub(1);
    let base_seg_w = inner_w.saturating_sub(total_gap) / n;

    let mut cx = inner_x;
    for (idx, item) in items.iter().enumerate() {
        let is_last = idx + 1 == items.len();
        let sw = if is_last {
            (inner_x + inner_w).saturating_sub(cx)
        } else {
            base_seg_w
        };
        let hovered = !item.active && item.enabled && rect_hovered(hover, cx, inner_y, sw, inner_h);
        if item.active {
            draw_micro_shadow(buf, w, h, cx, inner_y, sw, inner_h, inner_rad, s);
            blend_rounded_rect(
                buf,
                w,
                h,
                cx,
                inner_y,
                sw,
                inner_h,
                inner_rad,
                ACCENT_INDIGO_SOFT,
            );
            stroke_rounded_rect(
                buf,
                w,
                h,
                cx,
                inner_y,
                sw,
                inner_h,
                inner_rad,
                [79, 70, 229, 115],
            );
        } else if hovered {
            blend_rounded_rect(
                buf,
                w,
                h,
                cx,
                inner_y,
                sw,
                inner_h,
                inner_rad,
                [255, 255, 255, 168],
            );
        }
        let (fg, wt) = if item.active {
            (ACCENT_INDIGO_HOVER, TextWeight::Semibold)
        } else if !item.enabled {
            (TEXT_DISABLED, TextWeight::Regular)
        } else if hovered {
            (TEXT_PRIMARY, TextWeight::Medium)
        } else {
            (TEXT_MUTED, TextWeight::Regular)
        };
        let (tw, th) = measure_text(te, item.label, font_px, wt, item.mono);
        let tx = cx + sw.saturating_sub(tw) / 2;
        let ty = inner_y + inner_h.saturating_sub(th) / 2;
        draw_label(
            buf,
            te,
            w,
            h,
            tx,
            ty,
            sw.saturating_sub(sc(4, s)),
            item.label,
            font_px,
            wt,
            item.mono,
            fg,
        );
        hits.push(HitTarget {
            x: cx,
            y,
            w: sw,
            h: ctrl_h,
            action: item.action.clone(),
        });
        cx += sw + seg_gap;
    }
}

/// Modern macOS / iOS Switch Row: left title + optional right-aligned `<kbd>` badge + right pill toggle.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_toggle_row(
    buf: &mut [u8],
    te: &mut TextEngine,
    hits: &mut Vec<HitTarget>,
    w: u32,
    h: u32,
    s: f32,
    x: u32,
    y: u32,
    row_w: u32,
    row_h: u32,
    label: &str,
    shortcut: Option<&str>,
    checked: bool,
    f_md: u16,
    f_kbd: u16,
    hover: Option<(u32, u32)>,
    action: OverlayClick,
) {
    let row_rad = sc(8, s);
    let hovered = rect_hovered(hover, x, y, row_w, row_h);
    if hovered {
        blend_rounded_rect(buf, w, h, x, y, row_w, row_h, row_rad, [15, 23, 42, 10]);
    }

    let sw_w = sc(36, s);
    let sw_h = sc(20, s);
    let sw_rad = sw_h / 2;
    let sw_x = x + row_w - sc(4, s) - sw_w;
    let sw_y = y + (row_h.saturating_sub(sw_h)) / 2;

    let track_col = if checked {
        if hovered {
            ACCENT_INDIGO_HOVER
        } else {
            ACCENT_INDIGO
        }
    } else if hovered {
        [148, 163, 184, 235]
    } else {
        [203, 213, 225, 235]
    };
    blend_rounded_rect(buf, w, h, sw_x, sw_y, sw_w, sw_h, sw_rad, track_col);
    let knob_pad = sc(2, s);
    let knob_d = sw_h.saturating_sub(knob_pad * 2).max(4);
    let knob_x = if checked {
        sw_x + sw_w - knob_pad - knob_d
    } else {
        sw_x + knob_pad
    };
    let knob_y = sw_y + knob_pad;
    draw_micro_shadow(buf, w, h, knob_x, knob_y, knob_d, knob_d, knob_d / 2, s);
    blend_rounded_rect(
        buf,
        w,
        h,
        knob_x,
        knob_y,
        knob_d,
        knob_d,
        knob_d / 2,
        [255, 255, 255, 255],
    );

    let mut text_limit = sw_x.saturating_sub(sc(8, s));
    if let Some(kbd) = shortcut {
        let kbx = draw_kbd_badge(
            buf,
            te,
            w,
            h,
            s,
            text_limit,
            y + row_h / 2,
            kbd,
            f_kbd,
        );
        text_limit = kbx.saturating_sub(sc(6, s));
    }

    let (_, th) = measure_text(te, label, f_md, TextWeight::Medium, false);
    draw_label(
        buf,
        te,
        w,
        h,
        x + sc(4, s),
        y + (row_h.saturating_sub(th)) / 2,
        text_limit.saturating_sub(x + sc(4, s)),
        label,
        f_md,
        TextWeight::Medium,
        false,
        TEXT_PRIMARY,
    );

    hits.push(HitTarget {
        x,
        y,
        w: row_w,
        h: row_h,
        action,
    });
}

/// Lightweight hairline ghost action button (replaces heavy bordered gray/blue capsule buttons).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_ghost_chip(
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
    kbd: Option<&str>,
    font_px: u16,
    f_kbd: u16,
    active: bool,
    danger: bool,
    hover: Option<(u32, u32)>,
    action: OverlayClick,
) {
    let rad = sc(8, s);
    let hovered = rect_hovered(hover, x, y, bw, bh);
    let (bg, border, fg, wt) = if danger {
        if hovered {
            ([225, 29, 72, 248], [190, 18, 60, 255], [255, 255, 255, 255], TextWeight::Semibold)
        } else {
            ([255, 241, 242, 225], [244, 63, 94, 42], [225, 29, 72, 255], TextWeight::Medium)
        }
    } else if active {
        (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO, TextWeight::Semibold)
    } else if hovered {
        ([255, 255, 255, 255], ACCENT_INDIGO_BORDER, TEXT_PRIMARY, TextWeight::Medium)
    } else {
        ([255, 255, 255, 195], HAIRLINE_BORDER, TEXT_SECONDARY, TextWeight::Medium)
    };
    if hovered || active {
        draw_micro_shadow(buf, w, h, x, y, bw, bh, rad, s);
    }
    blend_rounded_rect(buf, w, h, x, y, bw, bh, rad, bg);
    stroke_rounded_rect(buf, w, h, x, y, bw, bh, rad, border);

    if let Some(k) = kbd {
        let kbx = draw_kbd_badge(buf, te, w, h, s, x + bw - sc(6, s), y + bh / 2, k, f_kbd);
        let avail_w = kbx.saturating_sub(x + sc(14, s));
        let (_, th) = measure_text(te, label, font_px, wt, false);
        draw_label(
            buf,
            te,
            w,
            h,
            x + sc(10, s),
            y + bh.saturating_sub(th) / 2,
            avail_w,
            label,
            font_px,
            wt,
            false,
            fg,
        );
    } else {
        let is_mono_label = label.starts_with("Ctrl+");
        let (tw, th) = measure_text(te, label, font_px, wt, is_mono_label);
        let tx = x + bw.saturating_sub(tw) / 2;
        let ty = y + bh.saturating_sub(th) / 2;
        draw_label(
            buf,
            te,
            w,
            h,
            tx,
            ty,
            bw.saturating_sub(sc(6, s)),
            label,
            font_px,
            wt,
            is_mono_label,
            fg,
        );
    }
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
fn draw_session_switcher_popover(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    pop_y: u32,
    f_kbd: u16,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    hover: Option<(u32, u32)>,
    state: &mut OverlayState,
) {
    let sessions: Vec<SessionTabInfo> = if state.sessions.is_empty() {
        vec![SessionTabInfo {
            session_id: 0,
            display_label: state.peer_label.clone(),
            short_code: state.peer_label.clone(),
            alias: String::new(),
            status_text: state.hud_pill_text.clone(),
            signal_level: state.status_details.signal_level,
            warn: state.hud_warn,
            is_active: true,
        }]
    } else {
        state.sessions.clone()
    };
    let can_close_individual = !state.sessions.is_empty();
    let multi = sessions.len() > 1;
    let visible_count = sessions.len().min(8);

    let pw = sc(336, s).min(w.saturating_sub(sc(16, s)));
    let pad = sc(14, s);
    let inner_w = pw.saturating_sub(pad * 2);
    let row_h = sc(46, s);
    let row_gap = sc(5, s);
    let footer_h = if multi { sc(26, s) } else { sc(8, s) };
    let rows_total_h = (visible_count as u32) * row_h
        + (visible_count.saturating_sub(1) as u32) * row_gap;
    let ph = (sc(48, s) + rows_total_h + sc(12, s) + footer_h)
        .min(h.saturating_sub(sc(16, s)).max(sc(120, s)));

    let (px, py) = if state.is_fullscreen {
        let (fx, fy, fw, _) = state.fullscreen_fab_rect;
        let max_px = w.saturating_sub(pw + sc(8, s)).max(sc(8, s));
        let aligned_x = if fx + fw / 2 < w / 2 {
            fx
        } else {
            (fx + fw).saturating_sub(pw)
        }
        .clamp(sc(8, s), max_px);
        let max_py = h.saturating_sub(ph + sc(8, s)).max(sc(8, s));
        let aligned_y = if pop_y + ph + sc(8, s) <= h {
            pop_y
        } else {
            fy.saturating_sub(ph + sc(8, s)).clamp(sc(8, s), max_py)
        };
        (aligned_x, aligned_y)
    } else {
        (
            state
                .peer_pill_x
                .min(w.saturating_sub(pw + sc(8, s)))
                .max(sc(8, s)),
            pop_y,
        )
    };
    let rad = sc(14, s);

    draw_glass_card(
        buf,
        &mut state.glass_rects,
        w,
        h,
        px,
        py,
        pw,
        ph,
        rad,
        s,
        GLASS_PANEL_BG,
        HAIRLINE_BORDER,
    );
    state.hits.push(HitTarget {
        x: px,
        y: py,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let mut cy = py + sc(13, s);
    let title = "已连接设备";
    let (_, title_h) = measure_text(te, title, f_lg, TextWeight::Bold, false);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w.saturating_sub(sc(120, s)),
        title,
        f_lg,
        TextWeight::Bold,
        false,
        TEXT_PRIMARY,
    );

    let mut hdr_rx = px + pw - pad;
    if state.is_fullscreen {
        let back_lbl = "← 控制";
        let (btw, _) = measure_text(te, back_lbl, f_sm, TextWeight::Medium, false);
        let back_w = btw + sc(16, s);
        let back_h = sc(24, s);
        let back_x = hdr_rx.saturating_sub(back_w);
        draw_ghost_chip(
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
            None,
            f_sm,
            f_sm,
            false,
            false,
            hover,
            OverlayClick::TogglePopover(OverlayPopover::Control),
        );
        hdr_rx = back_x.saturating_sub(sc(6, s));
    }

    let cnt_lbl = format!("{} 台设备", sessions.len());
    let (ctw, cth) = measure_text(te, &cnt_lbl, f_sm, TextWeight::Medium, false);
    let bw = ctw + sc(14, s);
    let bh = cth + sc(6, s);
    let bx = hdr_rx.saturating_sub(bw);
    blend_rounded_rect(buf, w, h, bx, cy, bw, bh, bh / 2, ACCENT_INDIGO_SOFT);
    draw_label(
        buf,
        te,
        w,
        h,
        bx + sc(7, s),
        cy + sc(3, s),
        ctw + 2,
        &cnt_lbl,
        f_sm,
        TextWeight::Medium,
        false,
        ACCENT_INDIGO,
    );

    cy += title_h.max(bh) + sc(9, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
    cy += sc(9, s);

    let close_btn_sz = sc(24, s);
    let row_rad = sc(10, s);
    for tab in sessions.iter().take(visible_count) {
        if cy + row_h > py + ph {
            break;
        }
        let rx = px + pad;
        let rw = inner_w;
        let close_x = rx + rw - sc(7, s) - close_btn_sz;
        let close_y = cy + (row_h.saturating_sub(close_btn_sz)) / 2;
        let close_hov = can_close_individual && rect_hovered(hover, close_x, close_y, close_btn_sz, close_btn_sz);
        let row_hov = !close_hov && rect_hovered(hover, rx, cy, rw, row_h);

        let (r_bg, r_bd) = if tab.is_active {
            (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER)
        } else if row_hov {
            ([255, 255, 255, 245], ACCENT_INDIGO_BORDER)
        } else {
            ([248, 250, 252, 210], HAIRLINE_SUBTLE)
        };
        if tab.is_active || row_hov {
            draw_micro_shadow(buf, w, h, rx, cy, rw, row_h, row_rad, s);
        }
        blend_rounded_rect(buf, w, h, rx, cy, rw, row_h, row_rad, r_bg);
        stroke_rounded_rect(buf, w, h, rx, cy, rw, row_h, row_rad, r_bd);

        // Status indicator dot
        let dot_cx = (rx + sc(12, s)) as f32 + 2.5 * s;
        let dot_cy = cy as f32 + row_h as f32 * 0.5;
        let dot_col = if tab.signal_level == 0 {
            [245, 158, 11, 255]
        } else {
            signal_color(tab.signal_level, tab.warn)
        };
        if tab.is_active {
            fill_circle_f(buf, w, h, dot_cx, dot_cy, 5.2 * s, [79, 70, 229, 44]);
        }
        fill_circle_f(buf, w, h, dot_cx, dot_cy, 3.0 * s, dot_col);

        let text_x = rx + sc(26, s);
        let right_reserved = if can_close_individual {
            close_btn_sz + sc(14, s)
        } else {
            sc(10, s)
        };
        let active_tag_w = if tab.is_active { sc(38, s) } else { 0 };
        let text_max_w = rw.saturating_sub(sc(26, s) + right_reserved + active_tag_w);

        let name_mono = tab.display_label.is_ascii() && !tab.display_label.contains('(');
        let (_, name_h) = measure_text(te, &tab.display_label, f_md, TextWeight::Semibold, name_mono);
        draw_label(
            buf,
            te,
            w,
            h,
            text_x,
            cy + sc(6, s),
            text_max_w,
            &tab.display_label,
            f_md,
            TextWeight::Semibold,
            name_mono,
            if tab.is_active { ACCENT_INDIGO } else { TEXT_PRIMARY },
        );

        let sub_txt = if tab.status_text.trim().is_empty() {
            "连接中...".to_string()
        } else {
            tab.status_text.clone()
        };
        draw_label(
            buf,
            te,
            w,
            h,
            text_x,
            cy + sc(8, s) + name_h,
            rw.saturating_sub(sc(26, s) + right_reserved),
            &sub_txt,
            f_kbd,
            TextWeight::Regular,
            true,
            if tab.warn || tab.signal_level == 0 {
                [180, 83, 9, 255]
            } else {
                TEXT_MUTED
            },
        );

        if tab.is_active {
            let cur_lbl = "当前";
            let (cw, ch) = measure_text(te, cur_lbl, f_kbd, TextWeight::Semibold, false);
            let pill_w = cw + sc(10, s);
            let pill_h = ch + sc(4, s);
            let pill_x = rx + rw - right_reserved - pill_w + sc(2, s);
            let pill_y = cy + sc(6, s);
            blend_rounded_rect(buf, w, h, pill_x, pill_y, pill_w, pill_h, pill_h / 2, ACCENT_INDIGO);
            draw_label(
                buf,
                te,
                w,
                h,
                pill_x + sc(5, s),
                pill_y + sc(2, s),
                cw + 2,
                cur_lbl,
                f_kbd,
                TextWeight::Semibold,
                false,
                [255, 255, 255, 255],
            );
        }

        let select_w = if can_close_individual {
            rw.saturating_sub(close_btn_sz + sc(10, s))
        } else {
            rw
        };
        state.hits.push(HitTarget {
            x: rx,
            y: cy,
            w: select_w,
            h: row_h,
            action: OverlayClick::SwitchSession(tab.session_id),
        });

        if can_close_individual {
            if close_hov {
                blend_rounded_rect(
                    buf,
                    w,
                    h,
                    close_x,
                    close_y,
                    close_btn_sz,
                    close_btn_sz,
                    sc(6, s),
                    [254, 226, 226, 250],
                );
            }
            draw_icon_close_x(
                buf,
                w,
                h,
                close_x as f32 + close_btn_sz as f32 * 0.5,
                close_y as f32 + close_btn_sz as f32 * 0.5,
                s,
                if close_hov {
                    [220, 38, 38, 255]
                } else {
                    TEXT_MUTED
                },
            );
            state.hits.push(HitTarget {
                x: close_x,
                y: close_y,
                w: close_btn_sz,
                h: close_btn_sz,
                action: OverlayClick::CloseSessionTab(tab.session_id),
            });
        }

        cy += row_h + row_gap;
    }

    if multi && cy + sc(18, s) <= py + ph {
        let hint_cy = cy + sc(8, s);
        let kbd_txt = "Ctrl+Alt+]";
        let kbd_w = measure_text(te, kbd_txt, f_kbd, TextWeight::Regular, true).0 + sc(12, s);
        let _ = draw_kbd_badge(buf, te, w, h, s, px + pad + kbd_w, hint_cy, kbd_txt, f_kbd);
        let hint_lbl = "快速切换下一台设备";
        let (_, hh) = measure_text(te, hint_lbl, f_kbd, TextWeight::Regular, false);
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad + kbd_w + sc(6, s),
            hint_cy.saturating_sub(hh / 2),
            inner_w.saturating_sub(kbd_w + sc(8, s)),
            hint_lbl,
            f_kbd,
            TextWeight::Regular,
            false,
            TEXT_MUTED,
        );
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_terminal_switcher_popover(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    pop_y: u32,
    f_kbd: u16,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    hover: Option<(u32, u32)>,
    state: &mut OverlayState,
) {
    let terminals = state.terminals.clone();
    let visible_terms = terminals.len().min(6);
    let shells = state.terminal_available_shells.clone();
    let visible_shells = shells.len().min(8);
    let in_term = state.active_terminal_id.is_some();
    let is_loading_shells = state.terminal_shells_loading && visible_shells == 0;
    let shells_error = state.terminal_shells_error.clone();

    let pw = sc(348, s).min(w.saturating_sub(sc(16, s)));
    let pad = sc(14, s);
    let inner_w = pw.saturating_sub(pad * 2);
    let row_h = sc(42, s);
    let row_gap = sc(5, s);
    let action_bar_h = sc(32, s);

    let title = "远程终端";
    let (_, title_h) = measure_text(te, title, f_lg, TextWeight::Bold, false);
    let badge_lbl = if !terminals.is_empty() {
        format!("{} 个终端", terminals.len())
    } else if !state.terminal_host_os.is_empty() {
        state.terminal_host_os.clone()
    } else {
        "选择 Shell".to_string()
    };
    let (ctw, cth) = measure_text(te, &badge_lbl, f_sm, TextWeight::Medium, false);
    let bh = cth + sc(6, s);
    let host_scope = if !state.terminal_host_os.is_empty() && !terminals.is_empty() {
        format!("当前主机: {} · {}", state.peer_label, state.terminal_host_os)
    } else {
        format!("当前主机: {}", state.peer_label)
    };
    let (_, sh) = measure_text(te, &host_scope, f_kbd, TextWeight::Regular, false);
    let header_total_h = sc(12, s) + title_h.max(bh) + sc(3, s) + sh + sc(7, s) + 1 + sc(8, s);

    // Opened terminals section height (only rendered when >= 1 terminal is open on this Host)
    let terms_section_h = if visible_terms == 0 {
        0
    } else {
        let rows_h = (visible_terms as u32) * row_h
            + (visible_terms.saturating_sub(1) as u32) * row_gap;
        rows_h + sc(9, s) + 1 + sc(8, s)
    };

    // Shell picker section height (always shown so clicking `远程终端` offers supported shells immediately)
    let shell_cap = if visible_terms == 0 {
        "选择当前主机支持的 Shell 打开终端"
    } else {
        "新建终端 · 选择 Shell 类型"
    };
    let (_, cap_h) = measure_text(te, shell_cap, f_kbd, TextWeight::Medium, false);
    let shell_row_h = sc(36, s);
    let shell_chip_h = sc(32, s);
    let shell_gap = sc(5, s);
    let shells_body_h = if visible_shells > 0 {
        if visible_terms == 0 {
            (visible_shells as u32) * shell_row_h
                + (visible_shells.saturating_sub(1) as u32) * shell_gap
        } else if visible_shells == 1 {
            shell_chip_h
        } else {
            let grid_rows = (visible_shells as u32).div_ceil(2);
            grid_rows * shell_chip_h + grid_rows.saturating_sub(1) * sc(6, s)
        }
    } else if is_loading_shells || shells_error.is_some() {
        sc(22, s) + sc(6, s) + action_bar_h
    } else {
        action_bar_h
    };
    let shells_section_h = cap_h + sc(7, s) + shells_body_h;

    let footer_total_h = if in_term {
        sc(10, s) + action_bar_h + pad
    } else {
        pad
    };
    let ph = (header_total_h + terms_section_h + shells_section_h + footer_total_h)
        .min(h.saturating_sub(sc(16, s)).max(sc(180, s)));

    let (px, py) = if state.is_fullscreen {
        let (fx, fy, fw, _) = state.fullscreen_fab_rect;
        let max_px = w.saturating_sub(pw + sc(8, s)).max(sc(8, s));
        let aligned_x = if fx + fw / 2 < w / 2 {
            fx
        } else {
            (fx + fw).saturating_sub(pw)
        }
        .clamp(sc(8, s), max_px);
        let max_py = h.saturating_sub(ph + sc(8, s)).max(sc(8, s));
        let aligned_y = if pop_y + ph + sc(8, s) <= h {
            pop_y
        } else {
            fy.saturating_sub(ph + sc(8, s)).clamp(sc(8, s), max_py)
        };
        (aligned_x, aligned_y)
    } else {
        let anchor_x = if state.terminal_btn_x > 0 {
            state.terminal_btn_x
        } else {
            sc(180, s)
        };
        (
            anchor_x
                .min(w.saturating_sub(pw + sc(8, s)))
                .max(sc(8, s)),
            pop_y,
        )
    };
    let rad = sc(14, s);

    draw_glass_card(
        buf,
        &mut state.glass_rects,
        w,
        h,
        px,
        py,
        pw,
        ph,
        rad,
        s,
        GLASS_PANEL_BG,
        HAIRLINE_BORDER,
    );
    state.hits.push(HitTarget {
        x: px,
        y: py,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let mut cy = py + sc(12, s);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w.saturating_sub(sc(120, s)),
        title,
        f_lg,
        TextWeight::Bold,
        false,
        TEXT_PRIMARY,
    );

    let mut hdr_rx = px + pw - pad;
    if state.is_fullscreen {
        let back_lbl = "← 控制";
        let (btw, _) = measure_text(te, back_lbl, f_sm, TextWeight::Medium, false);
        let back_w = btw + sc(16, s);
        let back_h = sc(24, s);
        let back_x = hdr_rx.saturating_sub(back_w);
        draw_ghost_chip(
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
            None,
            f_sm,
            f_sm,
            false,
            false,
            hover,
            OverlayClick::TogglePopover(OverlayPopover::Control),
        );
        hdr_rx = back_x.saturating_sub(sc(6, s));
    }

    let bw = ctw + sc(14, s);
    let bx = hdr_rx.saturating_sub(bw);
    blend_rounded_rect(buf, w, h, bx, cy, bw, bh, bh / 2, ACCENT_INDIGO_SOFT);
    draw_label(
        buf,
        te,
        w,
        h,
        bx + sc(7, s),
        cy + sc(3, s),
        ctw + 2,
        &badge_lbl,
        f_sm,
        TextWeight::Medium,
        false,
        ACCENT_INDIGO,
    );

    cy += title_h.max(bh) + sc(3, s);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w,
        &host_scope,
        f_kbd,
        TextWeight::Regular,
        false,
        TEXT_MUTED,
    );
    cy += sh + sc(7, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
    cy += sc(8, s);

    let close_btn_sz = sc(24, s);
    let row_rad = sc(10, s);
    let content_bottom_limit = py + ph - footer_total_h + sc(2, s);

    // 1. Existing opened terminals on this Host (switch / close)
    if visible_terms > 0 {
        for tab in terminals.iter().take(visible_terms) {
            if cy + row_h > content_bottom_limit {
                break;
            }
            let rx = px + pad;
            let rw = inner_w;
            let close_x = rx + rw - sc(7, s) - close_btn_sz;
            let close_y = cy + (row_h.saturating_sub(close_btn_sz)) / 2;
            let close_hov = rect_hovered(hover, close_x, close_y, close_btn_sz, close_btn_sz);
            let row_hov = !close_hov && rect_hovered(hover, rx, cy, rw, row_h);

            let (r_bg, r_bd) = if tab.is_active {
                (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER)
            } else if row_hov {
                ([255, 255, 255, 245], ACCENT_INDIGO_BORDER)
            } else {
                ([248, 250, 252, 210], HAIRLINE_SUBTLE)
            };
            if tab.is_active || row_hov {
                draw_micro_shadow(buf, w, h, rx, cy, rw, row_h, row_rad, s);
            }
            blend_rounded_rect(buf, w, h, rx, cy, rw, row_h, row_rad, r_bg);
            stroke_rounded_rect(buf, w, h, rx, cy, rw, row_h, row_rad, r_bd);

            let dot_cx = (rx + sc(12, s)) as f32 + 2.5 * s;
            let dot_cy = cy as f32 + row_h as f32 * 0.5;
            let dot_col = if tab.exited {
                [245, 158, 11, 255]
            } else {
                [16, 185, 129, 255]
            };
            if tab.is_active {
                fill_circle_f(buf, w, h, dot_cx, dot_cy, 5.2 * s, [79, 70, 229, 44]);
            }
            fill_circle_f(buf, w, h, dot_cx, dot_cy, 3.0 * s, dot_col);

            let text_x = rx + sc(26, s);
            let right_reserved = close_btn_sz + sc(14, s);
            let active_tag_w = if tab.is_active { sc(38, s) } else { 0 };
            let text_max_w = rw.saturating_sub(sc(26, s) + right_reserved + active_tag_w);

            let (_, name_h) = measure_text(te, &tab.title, f_md, TextWeight::Semibold, false);
            draw_label(
                buf,
                te,
                w,
                h,
                text_x,
                cy + sc(4, s),
                text_max_w,
                &tab.title,
                f_md,
                TextWeight::Semibold,
                false,
                if tab.is_active { ACCENT_INDIGO } else { TEXT_PRIMARY },
            );
            draw_label(
                buf,
                te,
                w,
                h,
                text_x,
                cy + sc(6, s) + name_h,
                rw.saturating_sub(sc(26, s) + right_reserved),
                &tab.subtitle,
                f_kbd,
                TextWeight::Regular,
                false,
                if tab.exited { [180, 83, 9, 255] } else { TEXT_MUTED },
            );

            if tab.is_active {
                let cur_lbl = "当前";
                let (cw, ch) = measure_text(te, cur_lbl, f_kbd, TextWeight::Semibold, false);
                let pill_w = cw + sc(10, s);
                let pill_h = ch + sc(4, s);
                let pill_x = rx + rw - right_reserved - pill_w + sc(2, s);
                let pill_y = cy + sc(5, s);
                blend_rounded_rect(buf, w, h, pill_x, pill_y, pill_w, pill_h, pill_h / 2, ACCENT_INDIGO);
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    pill_x + sc(5, s),
                    pill_y + sc(2, s),
                    cw + 2,
                    cur_lbl,
                    f_kbd,
                    TextWeight::Semibold,
                    false,
                    [255, 255, 255, 255],
                );
            }

            let select_w = rw.saturating_sub(close_btn_sz + sc(10, s));
            state.hits.push(HitTarget {
                x: rx,
                y: cy,
                w: select_w,
                h: row_h,
                action: OverlayClick::SwitchTerminal(tab.terminal_id),
            });

            if close_hov {
                blend_rounded_rect(
                    buf,
                    w,
                    h,
                    close_x,
                    close_y,
                    close_btn_sz,
                    close_btn_sz,
                    sc(6, s),
                    [254, 226, 226, 250],
                );
            }
            draw_icon_close_x(
                buf,
                w,
                h,
                close_x as f32 + close_btn_sz as f32 * 0.5,
                close_y as f32 + close_btn_sz as f32 * 0.5,
                s,
                if close_hov { [220, 38, 38, 255] } else { TEXT_MUTED },
            );
            state.hits.push(HitTarget {
                x: close_x,
                y: close_y,
                w: close_btn_sz,
                h: close_btn_sz,
                action: OverlayClick::CloseTerminal(tab.terminal_id),
            });

            cy += row_h + row_gap;
        }
        cy = cy.saturating_sub(row_gap) + sc(9, s);
        if cy + 1 < content_bottom_limit {
            blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
            cy += 1 + sc(8, s);
        }
    }

    // 2. Host-supported Shell picker (direct click opens a terminal of that exact shell type)
    if cy + cap_h <= content_bottom_limit {
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad,
            cy,
            inner_w,
            shell_cap,
            f_kbd,
            TextWeight::Medium,
            false,
            TEXT_MUTED,
        );
        cy += cap_h + sc(7, s);
    }

    let btn_rad = sc(9, s);
    if visible_shells > 0 {
        if visible_terms == 0 {
            let icon_w = sc(14, s);
            let open_hint = "打开 →";
            let (ohw, ohh) = measure_text(te, open_hint, f_kbd, TextWeight::Medium, false);
            for (shell_id, shell_lbl) in shells.iter().take(visible_shells) {
                if cy + shell_row_h > content_bottom_limit {
                    break;
                }
                let rx = px + pad;
                let rw = inner_w;
                let hov = rect_hovered(hover, rx, cy, rw, shell_row_h);
                let (bg, bd, fg, hint_col) = if hov {
                    (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO, ACCENT_INDIGO)
                } else {
                    ([248, 250, 252, 220], HAIRLINE_SUBTLE, TEXT_PRIMARY, TEXT_MUTED)
                };
                if hov {
                    draw_micro_shadow(buf, w, h, rx, cy, rw, shell_row_h, btn_rad, s);
                }
                blend_rounded_rect(buf, w, h, rx, cy, rw, shell_row_h, btn_rad, bg);
                stroke_rounded_rect(buf, w, h, rx, cy, rw, shell_row_h, btn_rad, bd);

                draw_icon_terminal(
                    buf,
                    w,
                    h,
                    (rx + sc(10, s)) as f32 + icon_w as f32 * 0.5,
                    cy as f32 + shell_row_h as f32 * 0.5,
                    s,
                    if hov { ACCENT_INDIGO } else { TEXT_SECONDARY },
                );
                let lbl_x = rx + sc(10, s) + icon_w + sc(8, s);
                let lbl_max_w = rw.saturating_sub(sc(28, s) + icon_w + ohw + sc(10, s));
                let (_, lh) = measure_text(te, shell_lbl, f_md, TextWeight::Semibold, false);
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    lbl_x,
                    cy + shell_row_h.saturating_sub(lh) / 2,
                    lbl_max_w,
                    shell_lbl,
                    f_md,
                    TextWeight::Semibold,
                    false,
                    fg,
                );
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    rx + rw - sc(10, s) - ohw,
                    cy + shell_row_h.saturating_sub(ohh) / 2,
                    ohw + 2,
                    open_hint,
                    f_kbd,
                    TextWeight::Medium,
                    false,
                    hint_col,
                );
                state.hits.push(HitTarget {
                    x: rx,
                    y: cy,
                    w: rw,
                    h: shell_row_h,
                    action: OverlayClick::OpenRemoteTerminal(Some(shell_id.clone())),
                });
                cy += shell_row_h + shell_gap;
            }
        } else {
            let col_gap = sc(6, s);
            let cols = if visible_shells == 1 { 1u32 } else { 2u32 };
            let chip_w = if cols == 1 {
                inner_w
            } else {
                inner_w.saturating_sub(col_gap) / 2
            };
            for (idx, (shell_id, shell_lbl)) in shells.iter().take(visible_shells).enumerate() {
                let row_i = (idx as u32) / cols;
                let col_i = (idx as u32) % cols;
                let chip_y = cy + row_i * (shell_chip_h + col_gap);
                if chip_y + shell_chip_h > content_bottom_limit {
                    break;
                }
                let chip_x = px + pad + col_i * (chip_w + col_gap);
                let hov = rect_hovered(hover, chip_x, chip_y, chip_w, shell_chip_h);
                let (bg, bd, fg) = if hov {
                    (ACCENT_INDIGO, ACCENT_INDIGO_HOVER, [255, 255, 255, 255])
                } else {
                    (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
                };
                if hov {
                    draw_micro_shadow(buf, w, h, chip_x, chip_y, chip_w, shell_chip_h, btn_rad, s);
                }
                blend_rounded_rect(buf, w, h, chip_x, chip_y, chip_w, shell_chip_h, btn_rad, bg);
                stroke_rounded_rect(buf, w, h, chip_x, chip_y, chip_w, shell_chip_h, btn_rad, bd);

                let chip_lbl = format!("+ {shell_lbl}");
                let (lw, lh) = measure_text(te, &chip_lbl, f_sm, TextWeight::Semibold, false);
                let text_pad = sc(8, s);
                let max_lw = chip_w.saturating_sub(text_pad * 2);
                let text_x = if lw <= max_lw {
                    chip_x + (chip_w.saturating_sub(lw)) / 2
                } else {
                    chip_x + text_pad
                };
                draw_label(
                    buf,
                    te,
                    w,
                    h,
                    text_x,
                    chip_y + shell_chip_h.saturating_sub(lh) / 2,
                    max_lw,
                    &chip_lbl,
                    f_sm,
                    TextWeight::Semibold,
                    false,
                    fg,
                );
                state.hits.push(HitTarget {
                    x: chip_x,
                    y: chip_y,
                    w: chip_w,
                    h: shell_chip_h,
                    action: OverlayClick::OpenRemoteTerminal(Some(shell_id.clone())),
                });
            }
        }
    } else {
        if is_loading_shells {
            draw_label(
                buf,
                te,
                w,
                h,
                px + pad,
                cy,
                inner_w,
                "正在获取主机支持的 Shell 列表...",
                f_sm,
                TextWeight::Regular,
                false,
                TEXT_MUTED,
            );
            cy += sc(22, s) + sc(6, s);
        } else if let Some(ref err) = shells_error {
            draw_label(
                buf,
                te,
                w,
                h,
                px + pad,
                cy,
                inner_w,
                err,
                f_kbd,
                TextWeight::Medium,
                false,
                [180, 83, 9, 255],
            );
            cy += sc(22, s) + sc(6, s);
        }
        if cy + action_bar_h <= content_bottom_limit {
            let new_x = px + pad;
            let new_hov = rect_hovered(hover, new_x, cy, inner_w, action_bar_h);
            blend_rounded_rect(
                buf,
                w,
                h,
                new_x,
                cy,
                inner_w,
                action_bar_h,
                btn_rad,
                if new_hov { ACCENT_INDIGO_HOVER } else { ACCENT_INDIGO },
            );
            let new_lbl = if is_loading_shells {
                "+ 使用默认 Shell 打开"
            } else {
                "+ 打开默认终端 (自动选择 Shell)"
            };
            let (nw, nh) = measure_text(te, new_lbl, f_sm, TextWeight::Semibold, false);
            draw_label(
                buf,
                te,
                w,
                h,
                new_x + inner_w.saturating_sub(nw) / 2,
                cy + action_bar_h.saturating_sub(nh) / 2,
                nw + 2,
                new_lbl,
                f_sm,
                TextWeight::Semibold,
                false,
                [255, 255, 255, 255],
            );
            state.hits.push(HitTarget {
                x: new_x,
                y: cy,
                w: inner_w,
                h: action_bar_h,
                action: OverlayClick::OpenRemoteTerminal(None),
            });
        }
    }

    // 3. Footer action when currently viewing an embedded terminal: `返回远程桌面`
    if in_term {
        let footer_y = py + ph - pad - action_bar_h;
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad,
            footer_y,
            inner_w,
            action_bar_h,
            "返回远程桌面",
            None,
            f_sm,
            f_kbd,
            false,
            false,
            hover,
            OverlayClick::ReturnToDesktop,
        );
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_terminal_font_popover(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    pop_y: u32,
    f_kbd: u16,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    hover: Option<(u32, u32)>,
    state: &mut OverlayState,
) {
    let pw = sc(358, s).min(w.saturating_sub(sc(16, s)));
    let pad = sc(14, s);
    let inner_w = pw.saturating_sub(pad * 2);

    let has_custom = state.terminal_custom_font_label.is_some();
    let custom_h = if has_custom { sc(34, s) } else { 0 };
    let row_h = sc(30, s);
    let row_gap = sc(3, s);
    let total_items = 1usize + state.terminal_mono_fonts.len(); // "Auto" + installed mono fonts
    let max_avail_h = h.saturating_sub(pop_y + sc(48, s)).max(sc(300, s));
    let fixed_chrome = sc(236, s) + custom_h;
    let list_budget = max_avail_h.saturating_sub(fixed_chrome);
    let vis_rows = ((list_budget / (row_h + row_gap)).clamp(3, 7)) as usize;
    state.terminal_font_visible_rows = vis_rows;
    let max_off = total_items.saturating_sub(vis_rows);
    if state.terminal_font_scroll > max_off {
        state.terminal_font_scroll = max_off;
    }
    let shown_rows = total_items.min(vis_rows);
    let list_h = (shown_rows as u32) * row_h + (shown_rows.saturating_sub(1) as u32) * row_gap;
    let ph = (fixed_chrome + list_h).min(h.saturating_sub(sc(16, s)).max(sc(260, s)));

    let px = w.saturating_sub(pw + sc(12, s)).max(sc(8, s));
    let py = (pop_y + sc(34, s))
        .min(h.saturating_sub(ph + sc(8, s)).max(sc(8, s)));
    let rad = sc(14, s);

    state.terminal_font_popover_rect = (px, py, pw, ph);
    draw_glass_card(
        buf,
        &mut state.glass_rects,
        w,
        h,
        px,
        py,
        pw,
        ph,
        rad,
        s,
        GLASS_PANEL_BG,
        HAIRLINE_BORDER,
    );
    state.hits.push(HitTarget {
        x: px,
        y: py,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    // 1. Header: `终端字体` + `恢复默认`
    let mut cy = py + sc(12, s);
    let title = "终端字体";
    let (_, title_h) = measure_text(te, title, f_lg, TextWeight::Bold, false);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w.saturating_sub(sc(90, s)),
        title,
        f_lg,
        TextWeight::Bold,
        false,
        TEXT_PRIMARY,
    );
    let reset_lbl = "恢复默认";
    let (rw_txt, _) = measure_text(te, reset_lbl, f_sm, TextWeight::Medium, false);
    let reset_w = rw_txt + sc(16, s);
    let reset_h = sc(24, s);
    let reset_x = px + pw - pad - reset_w;
    draw_ghost_chip(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        reset_x,
        cy.saturating_sub(sc(1, s)),
        reset_w,
        reset_h,
        reset_lbl,
        None,
        f_sm,
        f_kbd,
        false,
        false,
        hover,
        OverlayClick::ResetTerminalFont,
    );

    cy += title_h.max(reset_h) + sc(8, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
    cy += sc(9, s);

    // 2. Font size (`-` 15px `+`) + Line-height segmented control (`紧凑 / 标准 / 舒展`)
    let ctrl_h = sc(28, s);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy + sc(5, s),
        sc(48, s),
        "字号",
        f_sm,
        TextWeight::Medium,
        false,
        TEXT_SECONDARY,
    );
    let step_btn_w = sc(30, s);
    let val_w = sc(54, s);
    let sz_group_w = step_btn_w * 2 + val_w + sc(8, s);
    let sz_x = px + pw - pad - sz_group_w;
    draw_ghost_chip(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        sz_x,
        cy,
        step_btn_w,
        ctrl_h,
        "-",
        None,
        f_md,
        f_kbd,
        false,
        false,
        hover,
        OverlayClick::TerminalFontSizeDelta(-1),
    );
    let sz_txt = format!("{} px", state.terminal_font_size);
    let (stw, sth) = measure_text(te, &sz_txt, f_sm, TextWeight::Semibold, true);
    draw_label(
        buf,
        te,
        w,
        h,
        sz_x + step_btn_w + sc(4, s) + val_w.saturating_sub(stw) / 2,
        cy + ctrl_h.saturating_sub(sth) / 2,
        val_w,
        &sz_txt,
        f_sm,
        TextWeight::Semibold,
        true,
        TEXT_PRIMARY,
    );
    draw_ghost_chip(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        sz_x + step_btn_w + val_w + sc(8, s),
        cy,
        step_btn_w,
        ctrl_h,
        "+",
        None,
        f_md,
        f_kbd,
        false,
        false,
        hover,
        OverlayClick::TerminalFontSizeDelta(1),
    );
    cy += ctrl_h + sc(7, s);

    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy + sc(5, s),
        sc(48, s),
        "行距",
        f_sm,
        TextWeight::Medium,
        false,
        TEXT_SECONDARY,
    );
    let lh_gap = sc(5, s);
    let lh_total_w = sc(180, s);
    let lh_x = px + pw - pad - lh_total_w;
    let lh_w = lh_total_w.saturating_sub(lh_gap * 2) / 3;
    for (idx, (lbl, pct)) in [("紧凑", 105u16), ("标准", 115u16), ("舒展", 130u16)]
        .into_iter()
        .enumerate()
    {
        let bx = lh_x + (lh_w + lh_gap) * idx as u32;
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            bx,
            cy,
            lh_w,
            ctrl_h,
            lbl,
            None,
            f_sm,
            f_kbd,
            state.terminal_line_height_pct == pct,
            false,
            hover,
            OverlayClick::SetTerminalLineHeight(pct),
        );
    }
    cy += ctrl_h + sc(10, s);

    // 3. Monospace font header (`等宽字体` + count + `导入文件...` + scroll arrows)
    let hdr_h = sc(24, s);
    let sec_lbl = "等宽字体";
    let (slw, slh) = measure_text(te, sec_lbl, f_sm, TextWeight::Semibold, false);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy + hdr_h.saturating_sub(slh) / 2,
        slw + 4,
        sec_lbl,
        f_sm,
        TextWeight::Semibold,
        false,
        TEXT_PRIMARY,
    );
    let cnt_lbl = format!("{} 个", state.terminal_mono_fonts.len());
    let (cw, ch_txt) = measure_text(te, &cnt_lbl, f_kbd, TextWeight::Medium, false);
    let pill_x = px + pad + slw + sc(6, s);
    let pill_w = cw + sc(10, s);
    let pill_h = ch_txt + sc(4, s);
    blend_rounded_rect(
        buf,
        w,
        h,
        pill_x,
        cy + hdr_h.saturating_sub(pill_h) / 2,
        pill_w,
        pill_h,
        pill_h / 2,
        ACCENT_INDIGO_SOFT,
    );
    draw_label(
        buf,
        te,
        w,
        h,
        pill_x + sc(5, s),
        cy + hdr_h.saturating_sub(ch_txt) / 2,
        cw + 2,
        &cnt_lbl,
        f_kbd,
        TextWeight::Medium,
        false,
        ACCENT_INDIGO,
    );

    let mut hdr_rx = px + pw - pad;
    let imp_lbl = "导入文件...";
    let (iw, _) = measure_text(te, imp_lbl, f_kbd, TextWeight::Medium, false);
    let imp_w = iw + sc(14, s);
    let imp_x = hdr_rx.saturating_sub(imp_w);
    draw_ghost_chip(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        imp_x,
        cy,
        imp_w,
        hdr_h,
        imp_lbl,
        None,
        f_kbd,
        f_kbd,
        false,
        false,
        hover,
        OverlayClick::ImportTerminalFontFile,
    );
    hdr_rx = imp_x.saturating_sub(sc(5, s));

    if total_items > vis_rows {
        let nav_w = sc(22, s);
        let dn_x = hdr_rx.saturating_sub(nav_w);
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            dn_x,
            cy,
            nav_w,
            hdr_h,
            "▼",
            None,
            f_kbd,
            f_kbd,
            false,
            false,
            hover,
            OverlayClick::TerminalFontScrollPage(1),
        );
        let up_x = dn_x.saturating_sub(nav_w + sc(3, s));
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            up_x,
            cy,
            nav_w,
            hdr_h,
            "▲",
            None,
            f_kbd,
            f_kbd,
            false,
            false,
            hover,
            OverlayClick::TerminalFontScrollPage(-1),
        );
    }
    cy += hdr_h + sc(6, s);

    // Active custom font file banner (when user imported a local `.ttf/.otf/.ttc`)
    if let Some(ref custom_lbl) = state.terminal_custom_font_label.clone() {
        let ch = sc(28, s);
        let rx = px + pad;
        blend_rounded_rect(buf, w, h, rx, cy, inner_w, ch, sc(8, s), ACCENT_INDIGO_SOFT);
        stroke_rounded_rect(buf, w, h, rx, cy, inner_w, ch, sc(8, s), ACCENT_INDIGO_BORDER);
        let txt = format!("自定义: {custom_lbl}");
        let (_, th) = measure_text(te, &txt, f_sm, TextWeight::Semibold, false);
        draw_label(
            buf,
            te,
            w,
            h,
            rx + sc(10, s),
            cy + ch.saturating_sub(th) / 2,
            inner_w.saturating_sub(sc(38, s)),
            &txt,
            f_sm,
            TextWeight::Semibold,
            false,
            ACCENT_INDIGO,
        );
        let cx_sz = sc(22, s);
        let cx_x = rx + inner_w - cx_sz - sc(4, s);
        let cx_y = cy + ch.saturating_sub(cx_sz) / 2;
        let cx_hov = rect_hovered(hover, cx_x, cx_y, cx_sz, cx_sz);
        if cx_hov {
            blend_rounded_rect(buf, w, h, cx_x, cx_y, cx_sz, cx_sz, sc(5, s), [254, 226, 226, 240]);
        }
        draw_icon_close_x(
            buf,
            w,
            h,
            cx_x as f32 + cx_sz as f32 * 0.5,
            cx_y as f32 + cx_sz as f32 * 0.5,
            s,
            if cx_hov { [220, 38, 38, 255] } else { ACCENT_INDIGO },
        );
        state.hits.push(HitTarget {
            x: cx_x,
            y: cx_y,
            w: cx_sz,
            h: cx_sz,
            action: OverlayClick::SetTerminalFontFamily("Auto".into()),
        });
        cy += custom_h;
    }

    // 4. Scrollable Monospace Font List
    let list_start_y = cy;
    let has_sb = total_items > vis_rows;
    let sb_reserve = if has_sb { sc(9, s) } else { 0 };
    let row_w = inner_w.saturating_sub(sb_reserve);
    let row_rad = sc(8, s);
    let custom_active = state.terminal_custom_font_label.is_some();
    let cur_fam = state.terminal_font_family.clone();
    let mono_snapshot = state.terminal_mono_fonts.clone();
    let start_idx = state.terminal_font_scroll;

    for offset in 0..shown_rows {
        let item_idx = start_idx + offset;
        if item_idx >= total_items {
            break;
        }
        let (val, label) = if item_idx == 0 {
            ("Auto".to_string(), "自动推荐（系统最佳等宽字体）".to_string())
        } else {
            let fam = mono_snapshot[item_idx - 1].clone();
            (fam.clone(), fam)
        };
        let is_selected = !custom_active && cur_fam.eq_ignore_ascii_case(&val);
        let rx = px + pad;
        let hov = rect_hovered(hover, rx, cy, row_w, row_h);
        let (r_bg, r_bd) = if is_selected {
            (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER)
        } else if hov {
            ([255, 255, 255, 242], ACCENT_INDIGO_BORDER)
        } else {
            ([248, 250, 252, 200], HAIRLINE_SUBTLE)
        };
        blend_rounded_rect(buf, w, h, rx, cy, row_w, row_h, row_rad, r_bg);
        stroke_rounded_rect(buf, w, h, rx, cy, row_w, row_h, row_rad, r_bd);

        let (_, lh) = measure_text(te, &label, f_sm, TextWeight::Medium, false);
        draw_label(
            buf,
            te,
            w,
            h,
            rx + sc(10, s),
            cy + row_h.saturating_sub(lh) / 2,
            row_w.saturating_sub(sc(52, s)),
            &label,
            f_sm,
            if is_selected {
                TextWeight::Semibold
            } else {
                TextWeight::Medium
            },
            false,
            if is_selected { ACCENT_INDIGO } else { TEXT_PRIMARY },
        );
        if is_selected {
            let tag = "使用中";
            let (tw, th) = measure_text(te, tag, f_kbd, TextWeight::Semibold, false);
            draw_label(
                buf,
                te,
                w,
                h,
                rx + row_w - tw - sc(10, s),
                cy + row_h.saturating_sub(th) / 2,
                tw + 2,
                tag,
                f_kbd,
                TextWeight::Semibold,
                false,
                ACCENT_INDIGO,
            );
        }
        state.hits.push(HitTarget {
            x: rx,
            y: cy,
            w: row_w,
            h: row_h,
            action: OverlayClick::SetTerminalFontFamily(val),
        });
        cy += row_h + row_gap;
    }

    if has_sb && list_h >= sc(24, s) {
        let sb_w = sc(4, s).max(3);
        let sb_x = px + pw - pad - sb_w;
        blend_rounded_rect(buf, w, h, sb_x, list_start_y, sb_w, list_h, sb_w / 2, TRACK_BG);
        let thumb_h = ((list_h as usize * vis_rows) / total_items.max(1))
            .max(sc(18, s) as usize)
            .min(list_h as usize) as u32;
        let ratio = if max_off == 0 {
            0.0
        } else {
            (start_idx as f32 / max_off as f32).clamp(0.0, 1.0)
        };
        let thumb_y =
            list_start_y + ((list_h.saturating_sub(thumb_h)) as f32 * ratio).round() as u32;
        blend_rounded_rect(
            buf,
            w,
            h,
            sb_x,
            thumb_y,
            sb_w,
            thumb_h,
            sb_w / 2,
            [148, 163, 184, 210],
        );
    }

    // 5. CJK Fallback Quick Row (`自动` + top installed CJK fonts)
    cy = list_start_y + list_h + sc(9, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
    cy += sc(8, s);
    let (_, cjk_lh) = measure_text(te, "中文回退", f_kbd, TextWeight::Medium, false);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w,
        "中文回退字体",
        f_kbd,
        TextWeight::Medium,
        false,
        TEXT_MUTED,
    );
    cy += cjk_lh + sc(5, s);

    let chip_h = sc(24, s);
    let chip_gap = sc(5, s);
    let mut cx_cur = px + pad;
    let cx_end = px + pw - pad;
    let cur_cjk = state.terminal_cjk_fallback.clone();
    let mut cjk_choices: Vec<(String, String)> = vec![("Auto".into(), "自动".into())];
    for fam in state.terminal_cjk_fonts.iter().take(3) {
        let short = fam
            .replace("Microsoft YaHei UI", "微软雅黑")
            .replace("Microsoft YaHei", "微软雅黑")
            .replace("Noto Sans CJK SC", "Noto CJK")
            .replace("Noto Sans Mono CJK SC", "Noto Mono CJK");
        cjk_choices.push((fam.clone(), short));
    }
    for (val, lbl) in cjk_choices {
        let (lw, _) = measure_text(te, &lbl, f_kbd, TextWeight::Medium, false);
        let cw = (lw + sc(14, s)).min(sc(110, s));
        if cx_cur + cw > cx_end {
            break;
        }
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            cx_cur,
            cy,
            cw,
            chip_h,
            &lbl,
            None,
            f_kbd,
            f_kbd,
            cur_cjk.eq_ignore_ascii_case(&val),
            false,
            hover,
            OverlayClick::SetTerminalCjkFont(val),
        );
        cx_cur += cw + chip_gap;
    }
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
    // (label, value, is_tabular_mono, is_primary_metric)
    let rows: [(&str, &str, bool, bool); 11] = [
        ("网络延迟", &d.rtt_text, true, true),
        ("画面延迟", &d.frame_latency_text, true, true),
        ("实时帧率", &d.fps_text, true, true),
        ("带宽占用", &d.bitrate_text, true, false),
        ("丢包率", &d.loss_text, true, false),
        ("传输通道", &d.channel_text, false, true),
        ("对端地址", &d.remote_addr_text, true, false),
        ("客户端版本", &d.app_version_text, true, false),
        ("画面规格", &d.resolution_text, true, false),
        ("编解码器", &d.codec_text, false, false),
        ("采集方式", &d.capture_text, false, false),
    ];

    let pw = sc(376, s).min(w.saturating_sub(sc(16, s)));
    let row_h = sc(25, s);
    let has_note = d.active_note.as_deref().is_some_and(|n| !n.is_empty());
    let ph = (sc(48, s)
        + (rows.len() as u32) * row_h
        + if has_note { sc(30, s) } else { 0 }
        + sc(12, s))
    .min(h.saturating_sub(sc(16, s)).max(sc(180, s)));
    let (px, py) = if state.is_fullscreen {
        let (fx, fy, fw, _) = state.fullscreen_fab_rect;
        let max_px = w.saturating_sub(pw + sc(8, s)).max(sc(8, s));
        let aligned_x = if fx + fw / 2 < w / 2 {
            fx
        } else {
            (fx + fw).saturating_sub(pw)
        }
        .clamp(sc(8, s), max_px);
        let max_py = h.saturating_sub(ph + sc(8, s)).max(sc(8, s));
        let aligned_y = if pop_y + ph + sc(8, s) <= h {
            pop_y
        } else {
            fy.saturating_sub(ph + sc(8, s)).clamp(sc(8, s), max_py)
        };
        (aligned_x, aligned_y)
    } else {
        (
            state
                .status_pill_x
                .min(w.saturating_sub(pw + sc(8, s)))
                .max(sc(8, s)),
            pop_y,
        )
    };
    let rad = sc(14, s);

    draw_glass_card(
        buf,
        &mut state.glass_rects,
        w,
        h,
        px,
        py,
        pw,
        ph,
        rad,
        s,
        GLASS_PANEL_BG,
        HAIRLINE_BORDER,
    );
    state.hits.push(HitTarget {
        x: px,
        y: py,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let pad = sc(16, s);
    let inner_w = pw.saturating_sub(pad * 2);
    let mut cy = py + sc(13, s);

    let (_, title_h) = measure_text(te, "连接状态详情", f_lg, TextWeight::Bold, false);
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
        TextWeight::Bold,
        false,
        TEXT_PRIMARY,
    );
    let mut hdr_rx = px + pw - pad;
    if state.is_fullscreen {
        let back_lbl = "← 控制";
        let (btw, _) = measure_text(te, back_lbl, f_sm, TextWeight::Medium, false);
        let back_w = btw + sc(16, s);
        let back_h = sc(24, s);
        let back_x = hdr_rx.saturating_sub(back_w);
        draw_ghost_chip(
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
            None,
            f_sm,
            f_sm,
            false,
            false,
            hover,
            OverlayClick::TogglePopover(OverlayPopover::Control),
        );
        hdr_rx = back_x.saturating_sub(sc(6, s));
    }
    let (badge_txt, badge_bg, dot_col, badge_fg) = if d.signal_level <= 1 {
        ("连接波动", [255, 228, 230, 240], [225, 29, 72, 255], [190, 18, 60, 255])
    } else if d.signal_level == 2 || state.hud_warn {
        ("网络一般", [254, 243, 199, 240], [245, 158, 11, 255], [180, 83, 9, 255])
    } else if d.signal_level == 3 {
        ("连接良好", [220, 252, 231, 240], [16, 185, 129, 255], [21, 128, 61, 255])
    } else {
        ("极速稳定", [209, 250, 229, 240], [16, 185, 129, 255], [4, 120, 87, 255])
    };
    let (btw, bth) = measure_text(te, badge_txt, f_sm, TextWeight::Medium, false);
    let dot_sp = sc(10, s);
    let bw = btw + sc(16, s) + dot_sp;
    let bh = bth + sc(6, s);
    let bx = hdr_rx.saturating_sub(bw);
    blend_rounded_rect(buf, w, h, bx, cy, bw, bh, bh / 2, badge_bg);
    fill_circle_f(
        buf,
        w,
        h,
        (bx + sc(8, s)) as f32 + 2.0 * s,
        cy as f32 + bh as f32 * 0.5,
        2.6 * s,
        dot_col,
    );
    draw_label(
        buf,
        te,
        w,
        h,
        bx + sc(8, s) + dot_sp,
        cy + sc(3, s),
        btw + sc(2, s),
        badge_txt,
        f_sm,
        TextWeight::Medium,
        false,
        badge_fg,
    );
    cy += title_h.max(bh) + sc(9, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
    cy += sc(8, s);

    let key_w = sc(84, s);
    let val_x = px + pad + key_w;
    let val_max_w = inner_w.saturating_sub(key_w);

    for (i, &(k, v, is_mono, is_emphasis)) in rows.iter().enumerate() {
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
                [15, 23, 42, 7],
            );
        }
        let (_, kh) = measure_text(te, k, f_sm, TextWeight::Regular, false);
        let val_wt = if is_emphasis {
            TextWeight::Semibold
        } else {
            TextWeight::Regular
        };
        let val_px = if is_mono { f_sm } else { f_md };
        let (_, vh) = measure_text(te, v, val_px, val_wt, is_mono);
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
            TextWeight::Regular,
            false,
            TEXT_MUTED,
        );
        let v_col = if i == 5 {
            ACCENT_INDIGO
        } else if is_emphasis {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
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
            val_px,
            val_wt,
            is_mono,
            v_col,
        );
        cy += row_h;
    }

    if let Some(ref note) = d.active_note {
        if !note.is_empty() {
            cy += sc(6, s);
            let note_h = sc(24, s);
            blend_rounded_rect(
                buf,
                w,
                h,
                px + pad,
                cy,
                inner_w,
                note_h,
                sc(7, s),
                ACCENT_INDIGO_SOFT,
            );
            let (_, nh) = measure_text(te, note, f_sm, TextWeight::Medium, false);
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
                TextWeight::Medium,
                false,
                ACCENT_INDIGO,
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
    f_kbd: u16,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    hover: Option<(u32, u32)>,
    state: &mut OverlayState,
) {
    let pw = sc(400, s).min(w.saturating_sub(sc(16, s)));
    let pad = sc(16, s);
    let inner_w = pw.saturating_sub(pad * 2);
    let gap = sc(6, s);
    let seg_h = sc(30, s);
    let rh = sc(28, s);
    let sec_h = sc(22, s);
    let toggle_h = sc(27, s);

    // Exact dynamic popover height matching all rendered rows cleanly
    let fs_sessions_extra = if state.is_fullscreen && state.sessions.len() > 1 {
        rh + sc(8, s)
    } else {
        0
    };
    let fs_extra = if state.is_fullscreen {
        fs_sessions_extra + rh + sc(10, s) + sec_h + seg_h + sc(10, s) + sc(10, s)
    } else {
        0
    };
    let vdd_sub_extra = if state.vdd_enabled {
        sc(8, s) + rh + sc(6, s) + rh + sc(6, s) + rh + sc(8, s) + sc(6, s)
    } else {
        0
    };
    let clip_pull_extra = if state.clipboard_sync_enabled && state.remote_clipboard_hint.is_some() {
        rh + sc(6, s)
    } else {
        0
    };
    let raw_ph = sc(14, s)
        + sc(36, s) // Header + divider
        + fs_extra
        + (sec_h + seg_h + sc(10, s)) // Quality segmented control
        + (sec_h + seg_h + sc(10, s)) // Resolution single-row 6-segment control
        + (sec_h + seg_h + sc(10, s)) // Scale 4-segment control
        + (seg_h + sc(10, s)) // Inline FPS segmented control
        + sc(11, s) // Hairline divider
        + (toggle_h * 9 + sc(3, s) * 8 + vdd_sub_extra + clip_pull_extra + sc(8, s)) // 9 Toggle switch rows + optional VDD specs + optional lazy clipboard pull chip
        + sc(11, s) // Hairline divider
        + (sec_h + rh * 3 + sc(6, s) * 2) // System shortcut ghost chips + diagnostic export
        + sc(14, s);
    let (ph, px, py) = if state.is_fullscreen {
        let ph = raw_ph.min(h.saturating_sub(sc(16, s)).max(sc(220, s)));
        let (fx, fy, fw, _) = state.fullscreen_fab_rect;
        let max_px = w.saturating_sub(pw + sc(8, s)).max(sc(8, s));
        let px = if fx + fw / 2 < w / 2 {
            fx
        } else {
            (fx + fw).saturating_sub(pw)
        }
        .clamp(sc(8, s), max_px);
        let max_py = h.saturating_sub(ph + sc(8, s)).max(sc(8, s));
        let py = if pop_y + ph + sc(8, s) <= h {
            pop_y
        } else {
            fy.saturating_sub(ph + sc(8, s)).clamp(sc(8, s), max_py)
        };
        (ph, px, py)
    } else {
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
        (ph, px, pop_y)
    };
    let rad = sc(14, s);
    draw_glass_card(
        buf,
        &mut state.glass_rects,
        w,
        h,
        px,
        py,
        pw,
        ph,
        rad,
        s,
        GLASS_PANEL_BG,
        HAIRLINE_BORDER,
    );
    state.hits.push(HitTarget {
        x: px,
        y: py,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let mut cy = py + sc(14, s);

    // Header row: Bold "控制中心" + Live tabular telemetry status pill -> StatusDetails
    let (_, title_h) = measure_text(te, "控制中心", f_lg, TextWeight::Bold, false);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy + sc(1, s),
        inner_w.saturating_sub(sc(176, s)),
        "控制中心",
        f_lg,
        TextWeight::Bold,
        false,
        TEXT_PRIMARY,
    );
    let (htw, hth) = measure_text(te, &state.hud_pill_text, f_sm, TextWeight::Medium, true);
    let (dtw, dth) = measure_text(te, "详情 ›", f_sm, TextWeight::Medium, false);
    let dot_sp = sc(10, s);
    let pill_w = (sc(10, s) + dot_sp + htw + sc(8, s) + dtw + sc(10, s)).min(sc(196, s));
    let pill_h = sc(24, s);
    let pill_x = px + pw - pad - pill_w;
    let pill_hov = rect_hovered(hover, pill_x, cy, pill_w, pill_h);
    let (p_bg, p_bd) = if pill_hov {
        (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER)
    } else {
        ([248, 250, 252, 235], HAIRLINE_BORDER)
    };
    blend_rounded_rect(buf, w, h, pill_x, cy, pill_w, pill_h, pill_h / 2, p_bg);
    stroke_rounded_rect(buf, w, h, pill_x, cy, pill_w, pill_h, pill_h / 2, p_bd);
    let sig_dot = signal_color(state.status_details.signal_level, state.hud_warn);
    fill_circle_f(
        buf,
        w,
        h,
        (pill_x + sc(9, s)) as f32 + 2.0 * s,
        cy as f32 + pill_h as f32 * 0.5,
        2.7 * s,
        sig_dot,
    );
    let drawn_h = draw_label(
        buf,
        te,
        w,
        h,
        pill_x + sc(9, s) + dot_sp,
        cy + (pill_h.saturating_sub(hth)) / 2,
        pill_w.saturating_sub(sc(28, s) + dtw),
        &state.hud_pill_text,
        f_sm,
        TextWeight::Medium,
        true,
        TEXT_PRIMARY,
    );
    draw_label(
        buf,
        te,
        w,
        h,
        pill_x + sc(9, s) + dot_sp + drawn_h + sc(6, s),
        cy + (pill_h.saturating_sub(dth)) / 2,
        dtw + 2,
        "详情 ›",
        f_sm,
        TextWeight::Medium,
        false,
        ACCENT_INDIGO,
    );
    state.hits.push(HitTarget {
        x: pill_x,
        y: cy,
        w: pill_w,
        h: pill_h,
        action: OverlayClick::TogglePopover(OverlayPopover::StatusDetails),
    });

    cy += title_h.max(pill_h) + sc(8, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
    cy += sc(10, s);

    // Fullscreen-Only Quick Actions & Screen Switcher (since top bar is hidden in fullscreen)
    if state.is_fullscreen {
        if state.sessions.len() > 1 {
            let sw_x = px + pad;
            let sw_w = inner_w;
            let sw_hov = rect_hovered(hover, sw_x, cy, sw_w, rh);
            let sw_rad = sc(8, s);
            blend_rounded_rect(
                buf,
                w,
                h,
                sw_x,
                cy,
                sw_w,
                rh,
                sw_rad,
                if sw_hov {
                    ACCENT_INDIGO_SOFT
                } else {
                    [248, 250, 252, 235]
                },
            );
            stroke_rounded_rect(
                buf,
                w,
                h,
                sw_x,
                cy,
                sw_w,
                rh,
                sw_rad,
                if sw_hov {
                    ACCENT_INDIGO_BORDER
                } else {
                    HAIRLINE_BORDER
                },
            );
            draw_icon_monitor(
                buf,
                w,
                h,
                (sw_x + sc(10, s)) as f32 + sc(7, s) as f32,
                cy as f32 + rh as f32 * 0.5,
                s,
                ACCENT_INDIGO,
            );
            let switch_tag = format!("切换设备 ({}) ›", state.sessions.len());
            let (stw, sth) = measure_text(te, &switch_tag, f_sm, TextWeight::Medium, false);
            let peer_mono = state.peer_label.is_ascii() && !state.peer_label.contains('(');
            let (_, pth) =
                measure_text(te, &state.peer_label, f_sm, TextWeight::Semibold, peer_mono);
            draw_label(
                buf,
                te,
                w,
                h,
                sw_x + sc(28, s),
                cy + (rh.saturating_sub(pth)) / 2,
                sw_w.saturating_sub(sc(42, s) + stw),
                &state.peer_label,
                f_sm,
                TextWeight::Semibold,
                peer_mono,
                TEXT_PRIMARY,
            );
            draw_label(
                buf,
                te,
                w,
                h,
                sw_x + sw_w - sc(10, s) - stw,
                cy + (rh.saturating_sub(sth)) / 2,
                stw + 2,
                &switch_tag,
                f_sm,
                TextWeight::Medium,
                false,
                ACCENT_INDIGO,
            );
            state.hits.push(HitTarget {
                x: sw_x,
                y: cy,
                w: sw_w,
                h: rh,
                action: OverlayClick::TogglePopover(OverlayPopover::SessionSwitcher),
            });
            cy += rh + sc(8, s);
        }
        let q_gap = sc(5, s);
        let qw = (inner_w.saturating_sub(q_gap * 4)) / 5;
        let aud_lbl = if state.audio_muted { "已静音" } else { "声音" };
        draw_ghost_chip(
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
            None,
            f_sm,
            f_kbd,
            !state.audio_muted,
            state.audio_muted,
            hover,
            OverlayClick::ToggleAudio,
        );
        draw_ghost_chip(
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
            "文件",
            None,
            f_sm,
            f_kbd,
            state.show_files,
            false,
            hover,
            OverlayClick::ToggleFiles,
        );
        let (fs_term_lbl, fs_term_active, fs_term_act) = (
            "终端",
            state.active_terminal_id.is_some(),
            OverlayClick::TogglePopover(OverlayPopover::TerminalSwitcher),
        );
        draw_ghost_chip(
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
            fs_term_lbl,
            None,
            f_sm,
            f_kbd,
            fs_term_active,
            false,
            hover,
            fs_term_act,
        );
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + (qw + q_gap) * 3,
            cy,
            qw,
            rh,
            "退全屏",
            None,
            f_sm,
            f_kbd,
            false,
            false,
            hover,
            OverlayClick::ToggleFullscreen,
        );
        let disc_x = px + pad + (qw + q_gap) * 4;
        let disc_w = (px + pad + inner_w).saturating_sub(disc_x);
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            disc_x,
            cy,
            disc_w,
            rh,
            "断开连接",
            None,
            f_sm,
            f_kbd,
            false,
            true,
            hover,
            if state.sessions.len() > 1 {
                OverlayClick::RequestDisconnectCurrent
            } else {
                OverlayClick::RequestDisconnect
            },
        );
        cy += rh + sc(10, s);

        draw_section_header_with_kbd(
            buf,
            te,
            w,
            h,
            s,
            px + pad,
            cy,
            inner_w,
            sec_h,
            "切换远端屏幕",
            &["Ctrl+Alt+M"],
            f_sm,
            f_kbd,
        );
        cy += sec_h;
        let total_mons = state.monitor_count.clamp(1, 6);
        let mon_labels: Vec<String> = (0..total_mons)
            .map(|idx| {
                let is_cur = state.active_monitor == idx;
                let is_vdd_tab = (state.active_is_vdd && is_cur)
                    || (state.vdd_enabled && state.known_vdd_monitor == Some(idx));
                if is_vdd_tab {
                    if idx > 0 {
                        format!("屏幕 {} · 虚拟", idx + 1)
                    } else {
                        "虚拟屏".to_string()
                    }
                } else {
                    format!("屏幕 {}", idx + 1)
                }
            })
            .collect();
        let seg_mon_items: Vec<SegItem<'_>> = mon_labels
            .iter()
            .enumerate()
            .map(|(i, lbl)| SegItem {
                label: lbl.as_str(),
                active: state.active_monitor == i as u8,
                enabled: true,
                mono: false,
                action: OverlayClick::SelectMonitor(i as u8),
            })
            .collect();
        draw_segmented_control(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad,
            cy,
            inner_w,
            seg_h,
            f_sm,
            &seg_mon_items,
            hover,
        );
        cy += seg_h + sc(10, s);
        blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
        cy += sc(10, s);
    }

    // 1. Quality strategy — 3-way Segmented Control
    draw_section_header_with_kbd(
        buf,
        te,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        sec_h,
        "画质策略",
        &[],
        f_sm,
        f_kbd,
    );
    cy += sec_h;
    let yuv_lbl = if state.yuv444_supported {
        "4:4:4 原画"
    } else {
        "4:4:4 不可用"
    };
    let quality_items = [
        SegItem {
            label: "办公锐利",
            active: state.degrade_mode == 0,
            enabled: true,
            mono: false,
            action: OverlayClick::SetDegradeMode(0),
        },
        SegItem {
            label: "极致跟手",
            active: state.degrade_mode == 1,
            enabled: true,
            mono: false,
            action: OverlayClick::SetDegradeMode(1),
        },
        SegItem {
            label: yuv_lbl,
            active: state.degrade_mode == 2 && state.yuv444_supported,
            enabled: state.yuv444_supported,
            mono: false,
            action: OverlayClick::SetDegradeMode(2),
        },
    ];
    draw_segmented_control(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        seg_h,
        f_sm,
        &quality_items,
        hover,
    );
    cy += seg_h + sc(10, s);

    // 2. Encoding Stream Resolution — right-aligned `<kbd>Ctrl+Alt+R</kbd>` + single-row 6-way Segmented Control
    draw_section_header_with_kbd(
        buf,
        te,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        sec_h,
        "编码分辨率",
        &["Ctrl+Alt+R"],
        f_sm,
        f_kbd,
    );
    cy += sec_h;
    let res_items = [
        SegItem {
            label: "原生",
            active: state.resolution == StreamResolution::Native,
            enabled: true,
            mono: false,
            action: OverlayClick::SetResolution(StreamResolution::Native),
        },
        SegItem {
            label: "自动",
            active: state.resolution == StreamResolution::Auto,
            enabled: true,
            mono: false,
            action: OverlayClick::SetResolution(StreamResolution::Auto),
        },
        SegItem {
            label: "4K",
            active: state.resolution == StreamResolution::Fixed2160p,
            enabled: true,
            mono: true,
            action: OverlayClick::SetResolution(StreamResolution::Fixed2160p),
        },
        SegItem {
            label: "2K",
            active: state.resolution == StreamResolution::Fixed1440p,
            enabled: true,
            mono: true,
            action: OverlayClick::SetResolution(StreamResolution::Fixed1440p),
        },
        SegItem {
            label: "1080p",
            active: state.resolution == StreamResolution::Fixed1080p,
            enabled: true,
            mono: true,
            action: OverlayClick::SetResolution(StreamResolution::Fixed1080p),
        },
        SegItem {
            label: "720p",
            active: state.resolution == StreamResolution::Fixed720p,
            enabled: true,
            mono: true,
            action: OverlayClick::SetResolution(StreamResolution::Fixed720p),
        },
    ];
    draw_segmented_control(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        seg_h,
        f_sm,
        &res_items,
        hover,
    );
    cy += seg_h + sc(10, s);

    // 3. Display Scale Mode — right-aligned `<kbd>Ctrl+Alt+S</kbd>` + 4-way Segmented Control
    draw_section_header_with_kbd(
        buf,
        te,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        sec_h,
        "画面缩放比例",
        &["Ctrl+Alt+S"],
        f_sm,
        f_kbd,
    );
    cy += sec_h;
    let scale_items = [
        SegItem {
            label: "适应",
            active: state.scale_mode == DisplayScaleMode::Fit,
            enabled: true,
            mono: false,
            action: OverlayClick::SetScale(DisplayScaleMode::Fit),
        },
        SegItem {
            label: "1:1",
            active: state.scale_mode == DisplayScaleMode::Original100,
            enabled: true,
            mono: true,
            action: OverlayClick::SetScale(DisplayScaleMode::Original100),
        },
        SegItem {
            label: "150%",
            active: state.scale_mode == DisplayScaleMode::Zoom150,
            enabled: true,
            mono: true,
            action: OverlayClick::SetScale(DisplayScaleMode::Zoom150),
        },
        SegItem {
            label: "铺满",
            active: state.scale_mode == DisplayScaleMode::Stretch,
            enabled: true,
            mono: false,
            action: OverlayClick::SetScale(DisplayScaleMode::Stretch),
        },
    ];
    draw_segmented_control(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        seg_h,
        f_sm,
        &scale_items,
        hover,
    );
    cy += seg_h + sc(10, s);

    // 4. Max FPS inline row — label left + compact tabular Segmented Control right
    let (_, fh) = measure_text(te, "最高帧率", f_sm, TextWeight::Medium, false);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy + (seg_h.saturating_sub(fh)) / 2,
        sc(88, s),
        "最高帧率",
        f_sm,
        TextWeight::Medium,
        false,
        [71, 85, 105, 255],
    );
    let fps_ctrl_w = sc(240, s).min(inner_w.saturating_sub(sc(80, s)));
    let fps_items = [
        SegItem {
            label: "Auto",
            active: state.fps_cap == 0,
            enabled: true,
            mono: true,
            action: OverlayClick::SetFpsCap(0),
        },
        SegItem {
            label: "30",
            active: state.fps_cap == 30,
            enabled: true,
            mono: true,
            action: OverlayClick::SetFpsCap(30),
        },
        SegItem {
            label: "60",
            active: state.fps_cap == 60,
            enabled: true,
            mono: true,
            action: OverlayClick::SetFpsCap(60),
        },
        SegItem {
            label: "120",
            active: state.fps_cap == 120,
            enabled: true,
            mono: true,
            action: OverlayClick::SetFpsCap(120),
        },
    ];
    draw_segmented_control(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad + inner_w.saturating_sub(fps_ctrl_w),
        cy,
        fps_ctrl_w,
        seg_h,
        f_sm,
        &fps_items,
        hover,
    );
    cy += seg_h + sc(10, s);

    // Hairline Divider
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
    cy += sc(10, s);

    // 5. Modern Switch Rows (Fullscreen, MttVDD Virtual Display, Relative Mouse, Sys Key Grab)
    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "全屏沉浸显示",
        Some("Ctrl+Alt+F"),
        state.is_fullscreen,
        f_md,
        f_kbd,
        hover,
        OverlayClick::ToggleFullscreen,
    );
    cy += toggle_h + sc(3, s);

    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "虚拟扩展第二屏",
        Some("Ctrl+Alt+V"),
        state.vdd_enabled,
        f_md,
        f_kbd,
        hover,
        OverlayClick::ToggleVdd,
    );
    cy += toggle_h + sc(3, s);

    if state.vdd_enabled {
        let sub_h = sc(8, s) + rh + sc(6, s) + rh + sc(6, s) + rh + sc(8, s);
        let sub_rad = sc(10, s);
        blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, sub_h, sub_rad, [248, 250, 252, 200]);
        stroke_rounded_rect(buf, w, h, px + pad, cy, inner_w, sub_h, sub_rad, HAIRLINE_SUBTLE);
        let sub_pad = sc(10, s);
        let sub_inner = inner_w.saturating_sub(sub_pad * 2);
        let mut sy = cy + sc(8, s);

        let (_, vh1) = measure_text(te, "超分规格", f_sm, TextWeight::Regular, false);
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad + sub_pad,
            sy + (rh.saturating_sub(vh1)) / 2,
            sc(76, s),
            "超分规格",
            f_sm,
            TextWeight::Regular,
            false,
            TEXT_MUTED,
        );
        let vdd_ctrl_w = sc(244, s).min(sub_inner.saturating_sub(sc(66, s)));
        let is_preset_vdd = matches!(
            state.vdd_dims,
            (3840, 2160) | (2560, 1440) | (1920, 1080)
        );
        let vdd_res_items = [
            SegItem {
                label: "4K",
                active: state.vdd_dims == (3840, 2160),
                enabled: true,
                mono: true,
                action: OverlayClick::SetVddRes(3840, 2160),
            },
            SegItem {
                label: "2K",
                active: state.vdd_dims == (2560, 1440),
                enabled: true,
                mono: true,
                action: OverlayClick::SetVddRes(2560, 1440),
            },
            SegItem {
                label: "1080P",
                active: state.vdd_dims == (1920, 1080),
                enabled: true,
                mono: true,
                action: OverlayClick::SetVddRes(1920, 1080),
            },
            SegItem {
                label: "匹配屏",
                active: !is_preset_vdd,
                enabled: true,
                mono: false,
                action: OverlayClick::MatchViewerScreen,
            },
        ];
        draw_segmented_control(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + sub_pad + sub_inner.saturating_sub(vdd_ctrl_w),
            sy,
            vdd_ctrl_w,
            rh,
            f_sm,
            &vdd_res_items,
            hover,
        );
        sy += rh + sc(6, s);

        let (_, vh2) = measure_text(te, "缩放 DPI", f_sm, TextWeight::Regular, false);
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad + sub_pad,
            sy + (rh.saturating_sub(vh2)) / 2,
            sc(76, s),
            "缩放 DPI",
            f_sm,
            TextWeight::Regular,
            false,
            TEXT_MUTED,
        );
        let vdd_dpi_items = [
            SegItem {
                label: "100%",
                active: state.vdd_dpi == 100,
                enabled: true,
                mono: true,
                action: OverlayClick::SetVddDpi(100),
            },
            SegItem {
                label: "150%",
                active: state.vdd_dpi == 150,
                enabled: true,
                mono: true,
                action: OverlayClick::SetVddDpi(150),
            },
            SegItem {
                label: "200%",
                active: state.vdd_dpi == 200,
                enabled: true,
                mono: true,
                action: OverlayClick::SetVddDpi(200),
            },
            SegItem {
                label: "250%",
                active: state.vdd_dpi == 250,
                enabled: true,
                mono: true,
                action: OverlayClick::SetVddDpi(250),
            },
        ];
        draw_segmented_control(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + sub_pad + sub_inner.saturating_sub(vdd_ctrl_w),
            sy,
            vdd_ctrl_w,
            rh,
            f_sm,
            &vdd_dpi_items,
            hover,
        );
        sy += rh + sc(6, s);
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + sub_pad,
            sy,
            sub_inner,
            rh,
            "删除虚拟第二屏（保留第一屏）",
            None,
            f_sm,
            f_kbd,
            false,
            true,
            hover,
            OverlayClick::RemoveVdd,
        );
        cy += sub_h + sc(6, s);
    }

    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "相对鼠标锁定",
        Some("Ctrl+Alt+Shift+Z"),
        state.relative_mouse,
        f_md,
        f_kbd,
        hover,
        OverlayClick::ToggleRelativeMouse,
    );
    cy += toggle_h + sc(3, s);

    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "系统快捷键拦截",
        Some("Win / Alt"),
        state.sys_key_grab,
        f_md,
        f_kbd,
        hover,
        OverlayClick::ToggleSysKeyGrab,
    );
    cy += toggle_h + sc(3, s);

    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "Ctrl ⇄ Cmd 互换",
        Some("跨系统键位"),
        state.swap_ctrl_cmd,
        f_md,
        f_kbd,
        hover,
        OverlayClick::ToggleSwapCtrlCmd,
    );
    cy += toggle_h + sc(3, s);

    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "共享剪贴板",
        Some("按需同步"),
        state.clipboard_sync_enabled,
        f_md,
        f_kbd,
        hover,
        OverlayClick::ToggleClipboardSync,
    );
    cy += toggle_h + sc(3, s);

    if state.clipboard_sync_enabled {
        if let Some(ref hint) = state.remote_clipboard_hint {
            draw_ghost_chip(
                buf,
                te,
                &mut state.hits,
                w,
                h,
                s,
                px + pad,
                cy,
                inner_w,
                rh,
                hint,
                Some("粘贴至微信/本机"),
                f_sm,
                f_kbd,
                true,
                false,
                hover,
                OverlayClick::PullRemoteClipboardFiles,
            );
            cy += rh + sc(6, s);
        }
    }

    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "仅观看模式",
        Some("禁用键鼠"),
        state.view_only,
        f_md,
        f_kbd,
        hover,
        OverlayClick::ToggleViewOnly,
    );
    cy += toggle_h + sc(3, s);

    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "隐私屏防窥",
        Some("被控端黑屏"),
        state.privacy_screen,
        f_md,
        f_kbd,
        hover,
        OverlayClick::TogglePrivacyScreen,
    );
    cy += toggle_h + sc(3, s);

    draw_toggle_row(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        toggle_h,
        "锁定被控端输入",
        Some("禁物理键鼠"),
        state.block_local_input,
        f_md,
        f_kbd,
        hover,
        OverlayClick::ToggleBlockLocalInput,
    );
    cy += toggle_h + sc(8, s);

    // Hairline Divider
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, 1, 0, HAIRLINE_DIVIDER);
    cy += sc(10, s);

    // 6. System shortcut quick commands (lightweight hairline ghost chips)
    draw_section_header_with_kbd(
        buf,
        te,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        sec_h,
        "发送系统指令与诊断",
        &[],
        f_sm,
        f_kbd,
    );
    cy += sec_h;

    let cw = (inner_w.saturating_sub(gap)) / 2;
    let combos: [(&str, Option<&str>, OverlayClick); 4] = [
        ("Ctrl+Alt+Del", None, OverlayClick::SendCtrlAltDel),
        ("Win 开始菜单", None, OverlayClick::SendCombo("win")),
        ("任务管理器", None, OverlayClick::SendCombo("taskmgr")),
        ("锁定屏幕", Some("Win+L"), OverlayClick::SendCombo("lock")),
    ];
    for (i, &(lbl, kbd_opt, ref act)) in std::hint::black_box(&combos[..]).iter().enumerate() {
        let col = (i % 2) as u32;
        let row = (i / 2) as u32;
        draw_ghost_chip(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + col * (cw + gap),
            cy + row * (rh + sc(6, s)),
            cw,
            rh,
            lbl,
            kbd_opt,
            f_sm,
            f_kbd,
            false,
            false,
            hover,
            act.clone(),
        );
    }
    cy += (rh + sc(6, s)) * 2;
    draw_ghost_chip(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        px + pad,
        cy,
        inner_w,
        rh,
        "导出诊断日志 (.zip)",
        Some("脱敏打包"),
        f_sm,
        f_kbd,
        false,
        false,
        hover,
        OverlayClick::ExportDiagnostics,
    );
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_disconnect_modal(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    f_kbd: u16,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    state: &mut OverlayState,
) {
    // Subtle translucent scrim that blocks clicks to video or top bar while open
    blend_rounded_rect(buf, w, h, 0, 0, w, h, 0, [15, 23, 42, 64]);
    state.hits.push(HitTarget {
        x: 0,
        y: 0,
        w,
        h,
        action: OverlayClick::Swallow,
    });

    let mw = sc(384, s).min(w.saturating_sub(sc(24, s)));
    let mh = sc(168, s);
    let mx = w.saturating_sub(mw) / 2;
    let my = h.saturating_sub(mh) / 2;
    let rad = sc(14, s);

    draw_glass_card(
        buf,
        &mut state.glass_rects,
        w,
        h,
        mx,
        my,
        mw,
        mh,
        rad,
        s,
        [255, 255, 255, 224],
        HAIRLINE_BORDER,
    );

    let pad = sc(20, s);
    let inner_w = mw.saturating_sub(pad * 2);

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
        [244, 63, 94, 42],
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

    let multi_sessions = state.sessions.len() > 1;
    let title = if multi_sessions && state.confirm_disconnect_all {
        format!("确认断开全部 {} 台设备？", state.sessions.len())
    } else if multi_sessions {
        "确认断开当前设备？".to_string()
    } else {
        "确认断开远程连接？".to_string()
    };
    let body = if multi_sessions && state.confirm_disconnect_all {
        "断开后将结束当前窗口内所有远控会话并关闭远控窗口。".to_string()
    } else if multi_sessions {
        format!("将断开 {}，并自动切换至其他已连接设备。", state.peer_label)
    } else {
        format!("断开后将立即结束 {} 远控会话并关闭远控窗口。", state.peer_label)
    };
    let (_, t_h) = measure_text(te, &title, f_lg, TextWeight::Bold, false);
    draw_label(
        buf,
        te,
        w,
        h,
        mx + pad + badge_sz + sc(10, s),
        my + sc(18, s) + (badge_sz.saturating_sub(t_h)) / 2,
        inner_w.saturating_sub(badge_sz + sc(10, s)),
        &title,
        f_lg,
        TextWeight::Bold,
        false,
        TEXT_PRIMARY,
    );

    draw_label(
        buf,
        te,
        w,
        h,
        mx + pad,
        my + sc(58, s),
        inner_w,
        &body,
        f_md,
        TextWeight::Regular,
        false,
        TEXT_SECONDARY,
    );

    // Inline `<kbd>Esc</kbd> 取消 · <kbd>Enter</kbd> 确认断开`
    let hint_cy = my + sc(90, s);
    let mut hx = mx + pad;
    let esc_w = measure_text(te, "Esc", f_kbd, TextWeight::Regular, true).0 + sc(12, s);
    let _ = draw_kbd_badge(buf, te, w, h, s, hx + esc_w, hint_cy, "Esc", f_kbd);
    hx += esc_w + sc(6, s);
    let (cw1, ch1) = measure_text(te, "取消   ", f_sm, TextWeight::Regular, false);
    draw_label(
        buf,
        te,
        w,
        h,
        hx,
        hint_cy.saturating_sub(ch1 / 2),
        cw1 + 2,
        "取消   ",
        f_sm,
        TextWeight::Regular,
        false,
        TEXT_MUTED,
    );
    hx += cw1;
    let ent_w = measure_text(te, "Enter", f_kbd, TextWeight::Regular, true).0 + sc(12, s);
    let _ = draw_kbd_badge(buf, te, w, h, s, hx + ent_w, hint_cy, "Enter", f_kbd);
    hx += ent_w + sc(6, s);
    let (cw2, ch2) = measure_text(te, "确认断开", f_sm, TextWeight::Regular, false);
    draw_label(
        buf,
        te,
        w,
        h,
        hx,
        hint_cy.saturating_sub(ch2 / 2),
        cw2 + 2,
        "确认断开",
        f_sm,
        TextWeight::Regular,
        false,
        TEXT_MUTED,
    );

    let btn_w = sc(96, s);
    let btn_h = sc(32, s);
    let btn_y = my + mh - sc(18, s) - btn_h;
    let confirm_x = mx + mw - pad - btn_w;
    let cancel_x = confirm_x.saturating_sub(btn_w + sc(10, s));
    let btn_rad = sc(8, s);

    let modal_hov = state.hover_pos;
    let cancel_hov = rect_hovered(modal_hov, cancel_x, btn_y, btn_w, btn_h);
    draw_micro_shadow(buf, w, h, cancel_x, btn_y, btn_w, btn_h, btn_rad, s);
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
            [241, 245, 249, 255]
        } else {
            [255, 255, 255, 255]
        },
    );
    stroke_rounded_rect(buf, w, h, cancel_x, btn_y, btn_w, btn_h, btn_rad, HAIRLINE_BORDER);
    let (ctw, cth) = measure_text(te, "取消", f_md, TextWeight::Medium, false);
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
        TextWeight::Medium,
        false,
        TEXT_SECONDARY,
    );
    state.hits.push(HitTarget {
        x: cancel_x,
        y: btn_y,
        w: btn_w,
        h: btn_h,
        action: OverlayClick::CancelDisconnect,
    });

    let ok_hov = rect_hovered(modal_hov, confirm_x, btn_y, btn_w, btn_h);
    draw_micro_shadow(buf, w, h, confirm_x, btn_y, btn_w, btn_h, btn_rad, s);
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
    let (okw, okh) = measure_text(te, "确认断开", f_md, TextWeight::Semibold, false);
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
        TextWeight::Semibold,
        false,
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

fn format_file_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / GB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / MB)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / KB)
    } else {
        format!("{bytes} B")
    }
}

fn truncate_text_end(
    te: &mut TextEngine,
    text: &str,
    max_w: u32,
    px: u16,
    weight: TextWeight,
    mono: bool,
) -> String {
    if max_w == 0 || text.is_empty() {
        return String::new();
    }
    if measure_text(te, text, px, weight, mono).0 <= max_w {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        let mut cand: String = chars[..mid].iter().collect();
        cand.push('…');
        if measure_text(te, &cand, px, weight, mono).0 <= max_w {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut out: String = chars[..lo].iter().collect();
    out.push('…');
    out
}

fn truncate_path_head(
    te: &mut TextEngine,
    path: &str,
    max_w: u32,
    px: u16,
    weight: TextWeight,
    mono: bool,
) -> String {
    if max_w == 0 || path.is_empty() {
        return String::new();
    }
    if measure_text(te, path, px, weight, mono).0 <= max_w {
        return path.to_string();
    }
    let chars: Vec<char> = path.chars().collect();
    let len = chars.len();
    let mut lo = 0usize;
    let mut hi = len;
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        let mut cand = String::from("…");
        cand.extend(chars[len - mid..].iter());
        if measure_text(te, &cand, px, weight, mono).0 <= max_w {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut out = String::from("…");
    out.extend(chars[len - lo..].iter());
    out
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
    let pw = sc(460, s).min(w.saturating_sub(sc(20, s)));
    let py = top_y + sc(6, s);
    let ph = h.saturating_sub(py + sc(12, s)).max(sc(220, s));
    let px = w.saturating_sub(pw + sc(8, s));
    let rad = sc(14, s);
    state.file_drawer_rect = (px, py, pw, ph);

    draw_glass_card(
        buf,
        &mut state.glass_rects,
        w,
        h,
        px,
        py,
        pw,
        ph,
        rad,
        s,
        GLASS_PANEL_BG,
        HAIRLINE_BORDER,
    );
    state.hits.push(HitTarget {
        x: px,
        y: py,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let pad = sc(14, s);
    let (title_tw, title_th) = measure_text(te, "远程文件快传", f_lg, TextWeight::Bold, false);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        py + sc(11, s),
        title_tw + sc(4, s),
        "远程文件快传",
        f_lg,
        TextWeight::Bold,
        false,
        TEXT_PRIMARY,
    );

    let nav_btns = [
        ("上级", sc(46, s), OverlayClick::FileUp),
        ("盘符", sc(46, s), OverlayClick::FileRoots),
        ("刷新", sc(46, s), OverlayClick::FileRefresh),
        ("✕", sc(28, s), OverlayClick::FileClose),
    ];
    let mut nx = px + pw - pad;
    let btn_h = sc(26, s);
    for &(lbl, bw, ref act) in std::hint::black_box(&nav_btns[..]).iter().rev() {
        nx = nx.saturating_sub(bw);
        draw_ghost_chip(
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
            None,
            f_sm,
            f_sm,
            false,
            false,
            hover,
            act.clone(),
        );
        nx = nx.saturating_sub(sc(5, s));
    }

    let cwd_raw = if state.file_cwd.is_empty() {
        "正在读取远端盘符...".to_string()
    } else if state.file_cwd == "This PC" {
        "此电脑（所有盘符）".to_string()
    } else {
        state.file_cwd.clone()
    };
    let bar_y = py + sc(42, s);
    let bar_h = sc(26, s);
    let inner_w = pw.saturating_sub(pad * 2);
    blend_rounded_rect(buf, w, h, px + pad, bar_y, inner_w, bar_h, sc(7, s), TRACK_BG);
    stroke_rounded_rect(
        buf,
        w,
        h,
        px + pad,
        bar_y,
        inner_w,
        bar_h,
        sc(7, s),
        HAIRLINE_SUBTLE,
    );
    let cwd_display = truncate_path_head(
        te,
        &cwd_raw,
        inner_w.saturating_sub(sc(16, s)),
        f_sm,
        TextWeight::Regular,
        true,
    );
    let (_, cwd_th) = measure_text(te, &cwd_display, f_sm, TextWeight::Regular, true);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad + sc(8, s),
        bar_y + (bar_h.saturating_sub(cwd_th)) / 2,
        inner_w.saturating_sub(sc(16, s)),
        &cwd_display,
        f_sm,
        TextWeight::Regular,
        true,
        TEXT_SECONDARY,
    );

    let mut list_top_y = bar_y + bar_h + sc(8, s);
    if let Some(ref err) = state.file_error {
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad,
            list_top_y,
            inner_w,
            err,
            f_sm,
            TextWeight::Medium,
            false,
            [220, 38, 38, 255],
        );
        list_top_y += sc(20, s);
    }

    let footer_h = sc(38, s);
    let list_bottom_y = py + ph - footer_h;
    let row_h = sc(34, s);
    let row_gap = sc(4, s);
    let row_step = row_h + row_gap;
    let list_area_h = list_bottom_y.saturating_sub(list_top_y);
    let visible_rows = ((list_area_h + row_gap) / row_step.max(1)).max(1) as usize;
    state.file_visible_rows = visible_rows;

    let total = state.file_entries.len();
    let max_offset = total.saturating_sub(visible_rows);
    let offset = state.file_scroll_offset.min(max_offset);
    state.file_scroll_offset = offset;
    let needs_scroll = total > visible_rows;

    // Header item count pill (shows total and current visible window so users see nothing is missing)
    if total > 0 {
        let end_idx = (offset + visible_rows).min(total);
        let badge_txt = if needs_scroll {
            format!("{}-{end_idx} / {total}", offset + 1)
        } else {
            format!("共 {total} 项")
        };
        let (bw_txt, bh_txt) = measure_text(te, &badge_txt, f_sm, TextWeight::Medium, true);
        let badge_x = px + pad + title_tw + sc(8, s);
        let badge_w = bw_txt + sc(12, s);
        let badge_h = sc(20, s);
        if badge_x + badge_w + sc(6, s) <= nx {
            let badge_y = py + sc(11, s) + title_th.saturating_sub(badge_h) / 2;
            blend_rounded_rect(
                buf,
                w,
                h,
                badge_x,
                badge_y,
                badge_w,
                badge_h,
                badge_h / 2,
                ACCENT_INDIGO_SOFT,
            );
            draw_label(
                buf,
                te,
                w,
                h,
                badge_x + sc(6, s),
                badge_y + (badge_h.saturating_sub(bh_txt)) / 2,
                bw_txt + sc(2, s),
                &badge_txt,
                f_sm,
                TextWeight::Medium,
                true,
                ACCENT_INDIGO,
            );
        }
    }

    let scroll_col_w = if needs_scroll { sc(22, s) } else { 0 };
    let scroll_gap = if needs_scroll { sc(6, s) } else { 0 };
    let row_w = inner_w.saturating_sub(scroll_col_w + scroll_gap);

    if state.file_entries.is_empty() && state.file_error.is_none() {
        let empty_msg = if state.file_cwd.is_empty() {
            "正在加载远端目录..."
        } else {
            "此目录为空（可直接拖拽本地文件到此处上传）"
        };
        let (ew, eh) = measure_text(te, empty_msg, f_sm, TextWeight::Regular, false);
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad + row_w.saturating_sub(ew) / 2,
            list_top_y + list_area_h.saturating_sub(eh) / 3,
            row_w,
            empty_msg,
            f_sm,
            TextWeight::Regular,
            false,
            TEXT_MUTED,
        );
    }

    let mut row_y = list_top_y;
    for entry in state.file_entries.iter().skip(offset).take(visible_rows) {
        if row_y + row_h > list_bottom_y {
            break;
        }
        let row_x = px + pad;
        let row_hov = rect_hovered(hover, row_x, row_y, row_w, row_h);
        let (bg, bd) = if row_hov {
            ([245, 247, 255, 245], ACCENT_INDIGO_BORDER)
        } else if entry.is_dir {
            ([255, 255, 255, 224], HAIRLINE_BORDER)
        } else {
            ([255, 255, 255, 190], HAIRLINE_SUBTLE)
        };
        blend_rounded_rect(buf, w, h, row_x, row_y, row_w, row_h, sc(8, s), bg);
        stroke_rounded_rect(buf, w, h, row_x, row_y, row_w, row_h, sc(8, s), bd);

        // Left crisp vector icon (folder vs file)
        let icon_cx = (row_x + sc(16, s)) as f32;
        let icon_cy = row_y as f32 + row_h as f32 * 0.5;
        if entry.is_dir {
            draw_icon_folder(buf, w, h, icon_cx, icon_cy, s, ACCENT_INDIGO);
        } else {
            draw_icon_file(
                buf,
                w,
                h,
                icon_cx,
                icon_cy,
                s,
                if row_hov { ACCENT_INDIGO } else { TEXT_SECONDARY },
            );
        }

        // Right unmistakable dedicated action pill: Indigo `[↓ 下载]` for files,
        // `[↓]` (folder download) + `[打开 ›]` for non-root directories
        let act_btn_h = sc(24, s);
        let act_btn_y = row_y + (row_h.saturating_sub(act_btn_h)) / 2;
        let act_btn_w = if entry.is_dir { sc(54, s) } else { sc(64, s) };
        let act_btn_x = row_x + row_w - sc(6, s) - act_btn_w;
        let act_hov = rect_hovered(hover, act_btn_x, act_btn_y, act_btn_w, act_btn_h);

        let mut left_of_actions_x = act_btn_x;
        let show_dir_dl = entry.is_dir && state.file_cwd != "This PC";
        if show_dir_dl {
            let dl_w = sc(30, s);
            let dl_x = act_btn_x.saturating_sub(dl_w + sc(5, s));
            let dl_hov = rect_hovered(hover, dl_x, act_btn_y, dl_w, act_btn_h);
            let (dbg, dbd, dfg) = if dl_hov {
                (ACCENT_INDIGO, ACCENT_INDIGO, [255, 255, 255, 255])
            } else {
                (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
            };
            blend_rounded_rect(buf, w, h, dl_x, act_btn_y, dl_w, act_btn_h, sc(6, s), dbg);
            stroke_rounded_rect(buf, w, h, dl_x, act_btn_y, dl_w, act_btn_h, sc(6, s), dbd);
            draw_icon_download(
                buf,
                w,
                h,
                dl_x as f32 + dl_w as f32 * 0.5,
                act_btn_y as f32 + act_btn_h as f32 * 0.5,
                s,
                dfg,
            );
            state.hits.push(HitTarget {
                x: dl_x,
                y: act_btn_y,
                w: dl_w,
                h: act_btn_h,
                action: OverlayClick::FilePullDir(entry.path.clone()),
            });
            left_of_actions_x = dl_x;
        }

        if entry.is_dir {
            let (abg, abd, afg) = if act_hov || row_hov {
                (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
            } else {
                ([248, 250, 252, 235], HAIRLINE_BORDER, TEXT_SECONDARY)
            };
            blend_rounded_rect(buf, w, h, act_btn_x, act_btn_y, act_btn_w, act_btn_h, sc(6, s), abg);
            stroke_rounded_rect(buf, w, h, act_btn_x, act_btn_y, act_btn_w, act_btn_h, sc(6, s), abd);
            let (otw, oth) = measure_text(te, "打开 ›", f_sm, TextWeight::Medium, false);
            draw_label(
                buf,
                te,
                w,
                h,
                act_btn_x + (act_btn_w.saturating_sub(otw)) / 2,
                act_btn_y + (act_btn_h.saturating_sub(oth)) / 2,
                act_btn_w,
                "打开 ›",
                f_sm,
                TextWeight::Medium,
                false,
                afg,
            );
        } else {
            let (abg, abd, afg) = if act_hov || row_hov {
                (ACCENT_INDIGO, ACCENT_INDIGO, [255, 255, 255, 255])
            } else {
                (ACCENT_INDIGO_SOFT, ACCENT_INDIGO_BORDER, ACCENT_INDIGO)
            };
            blend_rounded_rect(buf, w, h, act_btn_x, act_btn_y, act_btn_w, act_btn_h, sc(6, s), abg);
            stroke_rounded_rect(buf, w, h, act_btn_x, act_btn_y, act_btn_w, act_btn_h, sc(6, s), abd);
            let dl_icon_w = sc(12, s);
            let (dtw, dth) = measure_text(te, "下载", f_sm, TextWeight::Semibold, false);
            let content_w = dl_icon_w + sc(3, s) + dtw;
            let start_x = act_btn_x + (act_btn_w.saturating_sub(content_w)) / 2;
            draw_icon_download(
                buf,
                w,
                h,
                start_x as f32 + dl_icon_w as f32 * 0.5,
                act_btn_y as f32 + act_btn_h as f32 * 0.5,
                s,
                afg,
            );
            draw_label(
                buf,
                te,
                w,
                h,
                start_x + dl_icon_w + sc(3, s),
                act_btn_y + (act_btn_h.saturating_sub(dth)) / 2,
                dtw + sc(2, s),
                "下载",
                f_sm,
                TextWeight::Semibold,
                false,
                afg,
            );
        }

        // Compact right-aligned file size / drive kind metadata left of the action button
        let size_txt = if entry.is_dir {
            if state.file_cwd == "This PC" {
                let bytes = entry.path.as_bytes();
                if bytes.len() == 3 && bytes[1] == b':' && bytes[2] == b'\\' {
                    "磁盘".to_string()
                } else {
                    "位置".to_string()
                }
            } else {
                "文件夹".to_string()
            }
        } else {
            format_file_size(entry.size)
        };
        let (sz_tw, sz_th) = measure_text(te, &size_txt, f_sm, TextWeight::Regular, !entry.is_dir);
        let name_x = row_x + sc(30, s);
        let show_size = left_of_actions_x > name_x + sz_tw + sc(90, s);
        let name_right_limit = if show_size {
            let sz_x = left_of_actions_x.saturating_sub(sz_tw + sc(10, s));
            draw_label(
                buf,
                te,
                w,
                h,
                sz_x,
                row_y + (row_h.saturating_sub(sz_th)) / 2,
                sz_tw + sc(2, s),
                &size_txt,
                f_sm,
                TextWeight::Regular,
                !entry.is_dir,
                TEXT_MUTED,
            );
            sz_x.saturating_sub(sc(8, s))
        } else {
            left_of_actions_x.saturating_sub(sc(8, s))
        };

        let name_max_w = name_right_limit.saturating_sub(name_x);
        let name_weight = if entry.is_dir {
            TextWeight::Medium
        } else {
            TextWeight::Regular
        };
        let disp_name = truncate_text_end(te, &entry.name, name_max_w, f_md, name_weight, false);
        let (_, nth) = measure_text(te, &disp_name, f_md, name_weight, false);
        draw_label(
            buf,
            te,
            w,
            h,
            name_x,
            row_y + (row_h.saturating_sub(nth)) / 2,
            name_max_w,
            &disp_name,
            f_md,
            name_weight,
            false,
            if entry.is_dir && row_hov {
                ACCENT_INDIGO
            } else {
                TEXT_PRIMARY
            },
        );

        state.hits.push(HitTarget {
            x: row_x,
            y: row_y,
            w: if show_dir_dl {
                left_of_actions_x.saturating_sub(row_x)
            } else {
                row_w
            },
            h: row_h,
            action: if entry.is_dir {
                OverlayClick::FileOpenDir(entry.path.clone())
            } else {
                OverlayClick::FilePull(entry.path.clone())
            },
        });
        if show_dir_dl {
            state.hits.push(HitTarget {
                x: act_btn_x,
                y: row_y,
                w: (row_x + row_w).saturating_sub(act_btn_x),
                h: row_h,
                action: OverlayClick::FileOpenDir(entry.path.clone()),
            });
        }
        row_y += row_step;
    }

    // Sleek vertical scrollbar + ▲/▼ page buttons when directory exceeds visible rows
    if needs_scroll && list_area_h >= sc(64, s) {
        let sx = px + pad + row_w + scroll_gap;
        let sb_btn_h = sc(20, s);
        let page_step = visible_rows.saturating_sub(1).max(1) as i32;

        // Top page-up button `▲`
        let up_hov = rect_hovered(hover, sx, list_top_y, scroll_col_w, sb_btn_h);
        blend_rounded_rect(
            buf,
            w,
            h,
            sx,
            list_top_y,
            scroll_col_w,
            sb_btn_h,
            sc(5, s),
            if offset == 0 {
                [241, 245, 249, 140]
            } else if up_hov {
                ACCENT_INDIGO_SOFT
            } else {
                [255, 255, 255, 220]
            },
        );
        stroke_rounded_rect(
            buf,
            w,
            h,
            sx,
            list_top_y,
            scroll_col_w,
            sb_btn_h,
            sc(5, s),
            if up_hov && offset > 0 {
                ACCENT_INDIGO_BORDER
            } else {
                HAIRLINE_SUBTLE
            },
        );
        draw_icon_chevron_down(
            buf,
            w,
            h,
            sx as f32 + scroll_col_w as f32 * 0.5,
            list_top_y as f32 + sb_btn_h as f32 * 0.5,
            s,
            true,
            if offset == 0 {
                [148, 163, 184, 150]
            } else if up_hov {
                ACCENT_INDIGO
            } else {
                TEXT_SECONDARY
            },
        );
        state.hits.push(HitTarget {
            x: sx,
            y: list_top_y,
            w: scroll_col_w,
            h: sb_btn_h,
            action: OverlayClick::FileScrollPage(-page_step),
        });

        // Bottom page-down button `▼`
        let dn_y = list_bottom_y.saturating_sub(sb_btn_h + sc(4, s));
        let dn_hov = rect_hovered(hover, sx, dn_y, scroll_col_w, sb_btn_h);
        blend_rounded_rect(
            buf,
            w,
            h,
            sx,
            dn_y,
            scroll_col_w,
            sb_btn_h,
            sc(5, s),
            if offset >= max_offset {
                [241, 245, 249, 140]
            } else if dn_hov {
                ACCENT_INDIGO_SOFT
            } else {
                [255, 255, 255, 220]
            },
        );
        stroke_rounded_rect(
            buf,
            w,
            h,
            sx,
            dn_y,
            scroll_col_w,
            sb_btn_h,
            sc(5, s),
            if dn_hov && offset < max_offset {
                ACCENT_INDIGO_BORDER
            } else {
                HAIRLINE_SUBTLE
            },
        );
        draw_icon_chevron_down(
            buf,
            w,
            h,
            sx as f32 + scroll_col_w as f32 * 0.5,
            dn_y as f32 + sb_btn_h as f32 * 0.5,
            s,
            false,
            if offset >= max_offset {
                [148, 163, 184, 150]
            } else if dn_hov {
                ACCENT_INDIGO
            } else {
                TEXT_SECONDARY
            },
        );
        state.hits.push(HitTarget {
            x: sx,
            y: dn_y,
            w: scroll_col_w,
            h: sb_btn_h,
            action: OverlayClick::FileScrollPage(page_step),
        });

        // Proportional scrollbar track & thumb between ▲ and ▼
        let track_y = list_top_y + sb_btn_h + sc(5, s);
        let track_h = dn_y.saturating_sub(track_y + sc(5, s));
        if track_h >= sc(18, s) {
            let track_w = sc(6, s);
            let track_x = sx + (scroll_col_w.saturating_sub(track_w)) / 2;
            blend_rounded_rect(
                buf,
                w,
                h,
                track_x,
                track_y,
                track_w,
                track_h,
                track_w / 2,
                TRACK_BG,
            );
            let thumb_h = ((track_h as f32) * (visible_rows as f32 / total as f32))
                .round()
                .clamp(sc(16, s) as f32, track_h as f32) as u32;
            let travel = track_h.saturating_sub(thumb_h);
            let thumb_off = if max_offset > 0 {
                ((travel as f32) * (offset as f32 / max_offset as f32)).round() as u32
            } else {
                0
            };
            blend_rounded_rect(
                buf,
                w,
                h,
                track_x,
                track_y + thumb_off,
                track_w,
                thumb_h,
                track_w / 2,
                [99, 102, 241, 185],
            );
        }
    }

    let foot_y = py + ph - sc(32, s);
    blend_rounded_rect(buf, w, h, px + pad, foot_y - sc(4, s), inner_w, 1, 0, HAIRLINE_DIVIDER);
    let hint = state
        .file_status
        .as_deref()
        .unwrap_or("滚轮可翻页 · 点击「下载」保存至 Downloads/AetherDesk · 支持拖拽上传");
    let foot_col = match state.file_status.as_deref() {
        Some(s_txt) if s_txt.starts_with("下载失败") || s_txt.starts_with("Pull failed") => {
            [220, 38, 38, 255]
        }
        Some(s_txt) if s_txt.starts_with("正在下载") => ACCENT_INDIGO,
        Some(_) => [5, 150, 105, 255],
        None => TEXT_MUTED,
    };
    let foot_disp = truncate_text_end(te, hint, inner_w, f_sm, TextWeight::Regular, false);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        foot_y + sc(4, s),
        inner_w,
        &foot_disp,
        f_sm,
        TextWeight::Regular,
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

#[inline(never)]
fn draw_icon_drag_grip(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let r = (1.15 * s).max(1.0);
    let dx = 1.9 * s;
    let dy = 3.4 * s;
    for &ox in &[-dx, dx] {
        for &oy in &[-dy, 0.0, dy] {
            fill_circle_f(buf, w, h, cx + ox, cy + oy, r, c);
        }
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

#[inline(never)]
fn draw_icon_fullscreen(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let r = 4.6 * s;
    let arm = 3.1 * s;
    let t = (0.95 * s).max(0.88);
    // Top-left corner bracket
    draw_segment_aa(buf, w, h, cx - r, cy - r, cx - r + arm, cy - r, t, c);
    draw_segment_aa(buf, w, h, cx - r, cy - r, cx - r, cy - r + arm, t, c);
    // Top-right corner bracket
    draw_segment_aa(buf, w, h, cx + r, cy - r, cx + r - arm, cy - r, t, c);
    draw_segment_aa(buf, w, h, cx + r, cy - r, cx + r, cy - r + arm, t, c);
    // Bottom-left corner bracket
    draw_segment_aa(buf, w, h, cx - r, cy + r, cx - r + arm, cy + r, t, c);
    draw_segment_aa(buf, w, h, cx - r, cy + r, cx - r, cy + r - arm, t, c);
    // Bottom-right corner bracket
    draw_segment_aa(buf, w, h, cx + r, cy + r, cx + r - arm, cy + r, t, c);
    draw_segment_aa(buf, w, h, cx + r, cy + r, cx + r, cy + r - arm, t, c);
}

#[inline(never)]
fn draw_icon_file(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let fw = sc(10, s);
    let fh = sc(12, s);
    let fx = (cx - fw as f32 * 0.5).round().max(0.0) as u32;
    let fy = (cy - fh as f32 * 0.5).round().max(0.0) as u32;
    blend_rounded_rect(buf, w, h, fx, fy, fw, fh, sc(2, s), [c[0], c[1], c[2], 32]);
    stroke_rounded_rect(buf, w, h, fx, fy, fw, fh, sc(2, s), c);
    let t = (0.8 * s).max(0.75);
    let lx0 = cx - 2.6 * s;
    let lx1 = cx + 2.6 * s;
    draw_segment_aa(buf, w, h, lx0, cy - 1.5 * s, lx1, cy - 1.5 * s, t, c);
    draw_segment_aa(buf, w, h, lx0, cy + 1.5 * s, lx1 - 1.2 * s, cy + 1.5 * s, t, c);
}

#[inline(never)]
fn draw_icon_download(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let t = (0.9 * s).max(0.85);
    // Vertical downward shaft + arrowhead
    draw_segment_aa(buf, w, h, cx, cy - 3.6 * s, cx, cy + 1.8 * s, t, c);
    draw_segment_aa(buf, w, h, cx - 2.4 * s, cy - 0.5 * s, cx, cy + 2.0 * s, t, c);
    draw_segment_aa(buf, w, h, cx + 2.4 * s, cy - 0.5 * s, cx, cy + 2.0 * s, t, c);
    // Bottom tray bar
    draw_segment_aa(buf, w, h, cx - 3.4 * s, cy + 3.8 * s, cx + 3.4 * s, cy + 3.8 * s, t, c);
}

#[inline(never)]
fn draw_icon_terminal(buf: &mut [u8], w: u32, h: u32, cx: f32, cy: f32, s: f32, c: [u8; 4]) {
    let fw = sc(13, s);
    let fh = sc(10, s);
    let fx = (cx - fw as f32 * 0.5).round().max(0.0) as u32;
    let fy = (cy - fh as f32 * 0.5).round().max(0.0) as u32;
    blend_rounded_rect(buf, w, h, fx, fy, fw, fh, sc(2, s), [c[0], c[1], c[2], 24]);
    stroke_rounded_rect(buf, w, h, fx, fy, fw, fh, sc(2, s), c);
    let t = (0.85 * s).max(0.8);
    // Prompt chevron `>`
    draw_segment_aa(buf, w, h, cx - 3.6 * s, cy - 2.0 * s, cx - 1.2 * s, cy, t, c);
    draw_segment_aa(buf, w, h, cx - 3.6 * s, cy + 2.0 * s, cx - 1.2 * s, cy, t, c);
    // Underscore `_`
    draw_segment_aa(buf, w, h, cx + 0.4 * s, cy + 2.0 * s, cx + 3.6 * s, cy + 2.0 * s, t, c);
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
struct GlassUniforms {
    info: vec4<f32>, // xy = surf_size, z = blur_radius_px, w = rect_count
    rects: array<vec4<f32>, 4>,
    radii: vec4<f32>,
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
@group(0) @binding(2) var backdrop_tex: texture_2d<f32>;
@group(0) @binding(3) var backdrop_samp: sampler;
@group(0) @binding(4) var<uniform> glass: GlassUniforms;

fn glass_rrect_cov(p: vec2<f32>, rect: vec4<f32>, radius: f32) -> f32 {
    let center = rect.xy + rect.zw * 0.5;
    let r = min(radius, min(rect.z, rect.w) * 0.5);
    let q = abs(p - center) - (rect.zw * 0.5 - vec2<f32>(r, r));
    let dist = length(max(q, vec2<f32>(0.0, 0.0))) + min(max(q.x, q.y), 0.0) - r;
    return clamp(0.5 - dist, 0.0, 1.0);
}

fn sample_frosted_backdrop(uv: vec2<f32>, px_step: vec2<f32>) -> vec3<f32> {
    let r1 = px_step * 0.45;
    let r2 = px_step * 0.95;
    let d1 = r1 * 0.7071;
    let d2 = r2 * 0.7071;
    var acc = textureSampleLevel(backdrop_tex, backdrop_samp, uv, 0.0).rgb * 0.16;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>( r1.x, 0.0), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.09;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(-r1.x, 0.0), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.09;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(0.0,  r1.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.09;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(0.0, -r1.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.09;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>( d1.x,  d1.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.06;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(-d1.x,  d1.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.06;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>( d1.x, -d1.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.06;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(-d1.x, -d1.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.06;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>( r2.x, 0.0), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.035;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(-r2.x, 0.0), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.035;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(0.0,  r2.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.035;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(0.0, -r2.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.035;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>( d2.x,  d2.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.025;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(-d2.x,  d2.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.025;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>( d2.x, -d2.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.025;
    acc += textureSampleLevel(backdrop_tex, backdrop_samp, clamp(uv + vec2<f32>(-d2.x, -d2.y), vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb * 0.025;
    return acc;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let ov = textureSampleLevel(overlay_tex, overlay_samp, in.uv, 0.0);
    let count = glass.info.w;
    if (count < 0.5) {
        return ov;
    }
    let p = in.pos.xy;
    var cov = glass_rrect_cov(p, glass.rects[0], glass.radii.x);
    if (count > 1.5) {
        cov = max(cov, glass_rrect_cov(p, glass.rects[1], glass.radii.y));
    }
    if (count > 2.5) {
        cov = max(cov, glass_rrect_cov(p, glass.rects[2], glass.radii.z));
    }
    if (count > 3.5) {
        cov = max(cov, glass_rrect_cov(p, glass.rects[3], glass.radii.w));
    }
    if (cov <= 0.001) {
        return ov;
    }
    let px_step = vec2<f32>(glass.info.z) / max(glass.info.xy, vec2<f32>(1.0, 1.0));
    let blurred = sample_frosted_backdrop(in.uv, px_step);
    let frosted_rgb = ov.rgb * ov.a + blurred * (1.0 - ov.a);
    let out_a = cov + ov.a * (1.0 - cov);
    let pm = frosted_rgb * cov + (ov.rgb * ov.a) * (1.0 - cov);
    return vec4<f32>(pm / max(out_a, 0.0001), out_a);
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

        let (tx, ty) = find_target_center(&st, |a| {
            matches!(a, OverlayClick::TogglePopover(OverlayPopover::TerminalSwitcher))
        })
        .unwrap();
        assert!(matches!(
            st.hit_test(tx, ty),
            Some(OverlayClick::TogglePopover(OverlayPopover::TerminalSwitcher))
        ));
        assert!(
            vx < tx,
            "remote terminal button ({tx}) must sit directly to the right of virtual display button ({vx})"
        );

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

        let (fsx, fsy) =
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleFullscreen)).unwrap();
        assert!(matches!(st.hit_test(fsx, fsy), Some(OverlayClick::ToggleFullscreen)));

        let (ax, ay) = find_target_center(&st, |a| matches!(a, OverlayClick::ToggleAudio)).unwrap();
        assert!(matches!(st.hit_test(ax, ay), Some(OverlayClick::ToggleAudio)));
        assert!(
            cx < fsx && fsx < ax,
            "fullscreen icon button ({fsx}) must sit strictly between Control ({cx}) and Audio ({ax})"
        );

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

        // Top bar must be completely absent in fullscreen, AND top-right OS close/max/min zone
        // must remain 100% click-through (default pill sits shifted left of close buttons).
        for (x, y) in [
            (20.0, 12.0),
            (200.0, 18.0),
            (640.0, 18.0),
            (1160.0, 18.0),
            (1260.0, 18.0),
            (640.0, 360.0),
        ] {
            assert!(
                st.hit_test(x, y).is_none(),
                "fullscreen unexpectedly blocked click at ({x}, {y})"
            );
        }

        // Floating control capsule exists, shifted cleanly left of top-right close buttons, and is draggable
        let (fx, fy) = find_target_center(&st, |a| matches!(a, OverlayClick::FullscreenFab))
            .expect("floating control button must exist in fullscreen");
        let (rx, ry, rw, rh) = st.fullscreen_fab_rect;
        assert!(
            rx + rw <= 1280 - 170 && fy < 55.0,
            "floating button should sit left of top-right caption buttons: rect=({rx},{ry},{rw},{rh})"
        );
        assert!(matches!(st.hit_test(fx, fy), Some(OverlayClick::FullscreenFab)));

        // Dragging the capsule moves and clamps it cleanly across the viewport
        st.set_fullscreen_fab_pos(120, 620);
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert_eq!(st.fullscreen_fab_rect.0, 120);
        assert_eq!(st.fullscreen_fab_rect.1, 620);
        st.set_fullscreen_fab_pos(9999, 9999);
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert!(st.fullscreen_fab_rect.0 + st.fullscreen_fab_rect.2 <= 1280 - 8);
        assert!(st.fullscreen_fab_rect.1 + st.fullscreen_fab_rect.3 <= 720 - 8);

        // Expanding the floating control menu exposes screens, status details, audio, files, exit fullscreen & disconnect
        st.fullscreen_fab_pos = None;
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
        assert!(
            !st.glass_rects.is_empty(),
            "fullscreen floating pill and popover should register frosted-glass backdrop rects"
        );
    }

    #[test]
    fn control_popover_exposes_segmented_controls_and_toggles() {
        let mut st = OverlayState {
            peer_label: "814 209 531".into(),
            hud_pill_text: "18 ms · 60 FPS".into(),
            open_popover: Some(OverlayPopover::Control),
            vdd_enabled: true,
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 900);
        assert!(
            !st.glass_rects.is_empty(),
            "open control popover must register a frosted-glass backdrop rect"
        );
        for check in [
            find_target_center(&st, |a| matches!(a, OverlayClick::SetDegradeMode(0))),
            find_target_center(&st, |a| matches!(a, OverlayClick::SetDegradeMode(2))),
            find_target_center(&st, |a| {
                matches!(a, OverlayClick::SetResolution(StreamResolution::Fixed2160p))
            }),
            find_target_center(&st, |a| {
                matches!(a, OverlayClick::SetResolution(StreamResolution::Fixed720p))
            }),
            find_target_center(&st, |a| {
                matches!(a, OverlayClick::SetScale(DisplayScaleMode::Original100))
            }),
            find_target_center(&st, |a| matches!(a, OverlayClick::SetFpsCap(60))),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleFullscreen)),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleVdd)),
            find_target_center(&st, |a| matches!(a, OverlayClick::RemoveVdd)),
            find_target_center(&st, |a| matches!(a, OverlayClick::SetVddRes(3840, 2160))),
            find_target_center(&st, |a| matches!(a, OverlayClick::MatchViewerScreen)),
            find_target_center(&st, |a| matches!(a, OverlayClick::SetVddDpi(200))),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleRelativeMouse)),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleSysKeyGrab)),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleSwapCtrlCmd)),
            find_target_center(&st, |a| matches!(a, OverlayClick::ToggleClipboardSync)),
            find_target_center(&st, |a| matches!(a, OverlayClick::SendCtrlAltDel)),
        ] {
            assert!(check.is_some(), "control popover missing expected segmented/toggle control");
        }
        assert!(st.sys_key_grab, "sys_key_grab must default to ON");
        assert!(st.clipboard_sync_enabled, "clipboard_sync_enabled must default to ON");
    }

    #[test]
    fn file_transfer_drawer_scrolls_beyond_24_items_and_exposes_download_buttons() {
        let mut entries = Vec::new();
        for i in 0..60 {
            entries.push(RemoteDirEntry {
                name: if i < 10 {
                    format!("folder_{i:02}")
                } else {
                    format!("document_{i:02}_with_long_name.pdf")
                },
                path: format!("/remote/dir/item_{i:02}"),
                is_dir: i < 10,
                size: if i < 10 { 0 } else { (i as u64 + 1) * 128 * 1024 },
                modified_unix: 0,
            });
        }
        let mut st = OverlayState {
            show_files: true,
            file_cwd: "/home/user/very/deep/project/folder/remote/dir".into(),
            file_entries: entries,
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert!(st.file_drawer_rect.2 >= 400 && st.file_drawer_rect.3 >= 300);
        assert!(st.file_visible_rows > 0 && st.file_visible_rows < 60);
        assert!(
            find_target_center(&st, |a| matches!(a, OverlayClick::FileOpenDir(p) if p == "/remote/dir/item_00"))
                .is_some()
        );
        assert!(
            find_target_center(&st, |a| matches!(a, OverlayClick::FileScrollPage(d) if *d > 0))
                .is_some()
        );

        // Scrolling past item #24 exposes later files cleanly with direct FilePull download targets
        st.file_scroll_offset = 45;
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert!(
            find_target_center(&st, |a| matches!(a, OverlayClick::FilePull(p) if p == "/remote/dir/item_50"))
                .is_some(),
            "scrolling file drawer must expose entries well past legacy 24-item cap"
        );
    }

    #[test]
    fn session_switcher_displays_remark_and_exposes_tab_actions() {
        let mut st = OverlayState {
            peer_label: "HOME(000-111-111)".into(),
            hud_pill_text: "15 ms · 60 FPS".into(),
            sessions: vec![
                SessionTabInfo {
                    session_id: 1,
                    display_label: "HOME(000-111-111)".into(),
                    short_code: "000-111-111".into(),
                    alias: "HOME".into(),
                    status_text: "15 ms · 60 FPS".into(),
                    signal_level: 4,
                    warn: false,
                    is_active: true,
                },
                SessionTabInfo {
                    session_id: 2,
                    display_label: "OFFICE(222-333-444)".into(),
                    short_code: "222-333-444".into(),
                    alias: "OFFICE".into(),
                    status_text: "24 ms · 60 FPS".into(),
                    signal_level: 3,
                    warn: false,
                    is_active: false,
                },
            ],
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 720);
        let (px, py) = find_target_center(&st, |a| {
            matches!(a, OverlayClick::TogglePopover(OverlayPopover::SessionSwitcher))
        })
        .expect("top-left peer switcher hit target missing");
        assert!(matches!(
            st.hit_test(px, py),
            Some(OverlayClick::TogglePopover(OverlayPopover::SessionSwitcher))
        ));

        st.open_popover = Some(OverlayPopover::SessionSwitcher);
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::SwitchSession(1))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::SwitchSession(2))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::CloseSessionTab(1))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::CloseSessionTab(2))).is_some());

        st.is_fullscreen = true;
        st.open_popover = Some(OverlayPopover::Control);
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert!(find_target_center(&st, |a| {
            matches!(a, OverlayClick::TogglePopover(OverlayPopover::SessionSwitcher))
        })
        .is_some());
    }

    #[test]
    fn terminal_switcher_lists_current_host_terminals_and_actions() {
        let mut st = OverlayState {
            peer_label: "HOME(000-111-111)".into(),
            hud_pill_text: "12 ms · 60 FPS".into(),
            terminals: vec![
                TerminalTabInfo {
                    terminal_id: 10,
                    title: "终端 1".into(),
                    active_shell: "PowerShell 7".into(),
                    subtitle: "PowerShell 7 · Windows".into(),
                    exited: false,
                    is_active: true,
                },
                TerminalTabInfo {
                    terminal_id: 11,
                    title: "终端 2".into(),
                    active_shell: "CMD".into(),
                    subtitle: "CMD · Windows".into(),
                    exited: false,
                    is_active: false,
                },
                TerminalTabInfo {
                    terminal_id: 12,
                    title: "终端 3".into(),
                    active_shell: "WSL".into(),
                    subtitle: "WSL · Windows".into(),
                    exited: false,
                    is_active: false,
                },
            ],
            active_terminal_id: Some(10),
            terminal_host_os: "Windows".into(),
            terminal_available_shells: vec![
                ("pwsh".into(), "PowerShell 7".into()),
                ("cmd".into(), "CMD".into()),
                ("wsl".into(), "WSL".into()),
            ],
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 720);
        // Clicking the terminal pill always toggles the per-host shell picker & switcher popover
        assert!(find_target_center(&st, |a| {
            matches!(a, OverlayClick::TogglePopover(OverlayPopover::TerminalSwitcher))
        })
        .is_some());

        st.open_popover = Some(OverlayPopover::TerminalSwitcher);
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::SwitchTerminal(10))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::SwitchTerminal(11))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::SwitchTerminal(12))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::CloseTerminal(10))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::CloseTerminal(11))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::CloseTerminal(12))).is_some());
        assert!(find_target_center(&st, |a| {
            matches!(a, OverlayClick::OpenRemoteTerminal(Some(s)) if s == "pwsh")
        })
        .is_some());
        assert!(find_target_center(&st, |a| {
            matches!(a, OverlayClick::OpenRemoteTerminal(Some(s)) if s == "cmd")
        })
        .is_some());
        assert!(find_target_center(&st, |a| {
            matches!(a, OverlayClick::OpenRemoteTerminal(Some(s)) if s == "wsl")
        })
        .is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::ReturnToDesktop)).is_some());

        // When no terminals are opened yet, clicking `远程终端` opens the shell picker directly
        let mut empty_st = OverlayState {
            peer_label: "ARCH(111-222-333)".into(),
            open_popover: Some(OverlayPopover::TerminalSwitcher),
            terminal_host_os: "Linux".into(),
            terminal_available_shells: vec![
                ("fish".into(), "fish".into()),
                ("zsh".into(), "zsh".into()),
                ("bash".into(), "bash".into()),
            ],
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut empty_st, 1280, 720);
        assert!(find_target_center(&empty_st, |a| {
            matches!(a, OverlayClick::OpenRemoteTerminal(Some(s)) if s == "fish")
        })
        .is_some());
        assert!(find_target_center(&empty_st, |a| {
            matches!(a, OverlayClick::OpenRemoteTerminal(Some(s)) if s == "zsh")
        })
        .is_some());
        assert!(find_target_center(&empty_st, |a| {
            matches!(a, OverlayClick::OpenRemoteTerminal(Some(s)) if s == "bash")
        })
        .is_some());
    }

    #[test]
    fn terminal_font_popover_exposes_size_line_height_fonts_and_import() {
        let mut st = OverlayState {
            peer_label: "HOME(000-111-111)".into(),
            active_terminal_id: Some(10),
            open_popover: Some(OverlayPopover::TerminalFont),
            terminal_font_family: "JetBrains Mono".into(),
            terminal_font_size: 16,
            terminal_line_height_pct: 115,
            terminal_mono_fonts: vec![
                "JetBrains Mono".into(),
                "Cascadia Mono".into(),
                "Consolas".into(),
            ],
            terminal_cjk_fonts: vec!["Microsoft YaHei UI".into(), "Sarasa Mono SC".into()],
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::TerminalFontSizeDelta(-1))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::TerminalFontSizeDelta(1))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::SetTerminalLineHeight(105))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::SetTerminalLineHeight(130))).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::ImportTerminalFontFile)).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::ResetTerminalFont)).is_some());
        assert!(find_target_center(&st, |a| {
            matches!(a, OverlayClick::SetTerminalFontFamily(f) if f == "Cascadia Mono")
        })
        .is_some());
        assert!(find_target_center(&st, |a| {
            matches!(a, OverlayClick::SetTerminalCjkFont(f) if f == "Sarasa Mono SC")
        })
        .is_some());
    }

    #[test]
    fn control_popover_exposes_view_only_privacy_and_diagnostics_on_1080p() {
        let mut st = OverlayState {
            open_popover: Some(OverlayPopover::Control),
            view_only: true,
            privacy_screen: true,
            block_local_input: true,
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1920, 1080);
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::ToggleViewOnly)).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::TogglePrivacyScreen)).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::ToggleBlockLocalInput)).is_some());
        assert!(find_target_center(&st, |a| matches!(a, OverlayClick::ExportDiagnostics)).is_some());
    }

    #[test]
    fn overlay_strip_mode_minimizes_canvas_height_when_idle_and_expands_on_modals() {
        let mut st = OverlayState::default();
        assert!(!overlay_needs_full_canvas(&st));
        let strip_h = overlay_target_height_px(2160, 1.0, false);
        assert_eq!(strip_h, 44);
        // Strip mode saves >97% of a 4K full-window overlay buffer.
        assert!(strip_h * 40 < 2160);

        // Any popup/drawer/modal/toast/banner/fullscreen switches seamlessly to full canvas.
        st.open_popover = Some(OverlayPopover::Control);
        assert!(overlay_needs_full_canvas(&st));
        assert_eq!(overlay_target_height_px(2160, 1.0, true), 2160);
        st.open_popover = None;

        st.show_files = true;
        assert!(overlay_needs_full_canvas(&st));
        st.show_files = false;

        // Fullscreen FAB-only uses a tiny local ~160x60 quad (0 backdrop passes, <0.2% of 4K canvas),
        // and expands seamlessly to the full frosted-glass canvas once a popover/modal opens.
        st.is_fullscreen = true;
        assert!(overlay_is_fullscreen_fab_only(&st));
        assert!(!overlay_needs_full_canvas(&st));
        st.open_popover = Some(OverlayPopover::Control);
        assert!(!overlay_is_fullscreen_fab_only(&st));
        assert!(overlay_needs_full_canvas(&st));
        st.open_popover = None;
        st.is_fullscreen = false;

        st.status_details.active_note = Some("已连接".into());
        assert!(overlay_needs_full_canvas(&st));
        st.status_details.active_note = None;

        st.reconnect_banner = Some("重连中...".into());
        assert!(overlay_needs_full_canvas(&st));
        st.reconnect_banner = None;

        st.confirm_disconnect_open = true;
        assert!(overlay_needs_full_canvas(&st));
        st.confirm_disconnect_open = false;

        assert!(!overlay_needs_full_canvas(&st));
    }
}
