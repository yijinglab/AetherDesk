//! Modern floating glass capsule toolbar, interactive popovers (Display & 4K MttVDD, Stream Quality
//! & Scale, System Keys), top-left title-free semi-transparent 100% click-through telemetry HUD,
//! and right-side slide-over file transfer drawer rendered natively onto the wgpu swapchain.

use crate::DisplayScaleMode;
use aether_codec::StreamResolution;
use aether_proto::RemoteDirEntry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayPopover {
    Display,
    Quality,
    Actions,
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
    CollapseToolbar,
    ExpandToolbar,
    ToggleHud,
    TogglePopover(OverlayPopover),
    SelectMonitor(u8),
    ToggleVdd,
    SetVddRes(u32, u32),
    SetVddDpi(u16),
    /// `0` = OfficeSharp, `1` = FluidMotion (weak-net bitrate-only), `2` = YUV 4:4:4 lossless chroma
    SetDegradeMode(u8),
    SetResolution(StreamResolution),
    SetScale(DisplayScaleMode),
    SetFpsCap(u8),
    ToggleAudio,
    SendCtrlAltDel,
    SendCombo(&'static str),
    ToggleRelativeMouse,
    ToggleSysKeyGrab,
    ToggleFiles,
    Disconnect,
    FileUp,
    FileRoots,
    FileRefresh,
    FileClose,
    FileOpenDir(String),
    FilePull(String),
}

pub struct OverlayState {
    pub pinned: bool,
    pub collapsed: bool,
    pub hover_top_zone: bool,
    pub last_hover_at: std::time::Instant,
    pub open_popover: Option<OverlayPopover>,
    /// Top-left title-free semi-transparent click-through telemetry HUD (`Ctrl+Alt+H` or pill click).
    pub show_stats: bool,
    pub show_files: bool,
    pub hud_pill_text: String,
    pub hud_line1: String,
    pub hud_line2: String,
    pub hud_warn: bool,
    pub resolution: StreamResolution,
    pub resolution_label: String,
    pub scale_mode: DisplayScaleMode,
    pub scale_label: String,
    pub monitor_count: u8,
    pub active_monitor: u8,
    pub monitor_label: String,
    pub vdd_enabled: bool,
    pub active_is_vdd: bool,
    pub vdd_dims: (u32, u32),
    pub vdd_dpi: u16,
    /// `0` = OfficeSharp, `1` = FluidMotion, `2` = YUV 4:4:4
    pub degrade_mode: u8,
    /// `0` = Auto, `30`, `60`, `120`
    pub fps_cap: u8,
    pub audio_muted: bool,
    pub relative_mouse: bool,
    pub sys_key_grab: bool,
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
            pinned: true,
            collapsed: false,
            hover_top_zone: false,
            last_hover_at: std::time::Instant::now(),
            open_popover: None,
            show_stats: true,
            show_files: false,
            hud_pill_text: "连接中".into(),
            hud_line1: String::new(),
            hud_line2: String::new(),
            hud_warn: false,
            resolution: StreamResolution::Auto,
            resolution_label: "Auto".into(),
            scale_mode: DisplayScaleMode::Fit,
            scale_label: "适应".into(),
            monitor_count: 1,
            active_monitor: 0,
            monitor_label: "屏幕 1/1".into(),
            vdd_enabled: false,
            active_is_vdd: false,
            vdd_dims: (3840, 2160),
            vdd_dpi: 200,
            degrade_mode: 0,
            fps_cap: 0,
            audio_muted: false,
            relative_mouse: false,
            sys_key_grab: true,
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
    pub fn should_show_toolbar(&self) -> bool {
        if self.collapsed {
            return false;
        }
        self.pinned
            || self.open_popover.is_some()
            || self.show_files
            || self.hover_top_zone
            || self.last_hover_at.elapsed() < std::time::Duration::from_secs(3)
    }

    pub fn hit_test(&self, px: f64, py: f64) -> Option<OverlayClick> {
        let x = px.max(0.0).round() as u32;
        let y = py.max(0.0).round() as u32;
        for h in self.hits.iter().rev() {
            if x >= h.x && x < h.x + h.w && y >= h.y && y < h.y + h.h {
                return Some(h.action.clone());
            }
        }
        None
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
    const ANTIALIASED_QUALITY: u32 = 4;
    const OPAQUE_MODE: i32 = 2;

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
                cache: HashMap::with_capacity(256),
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
        fn ensure_font(&mut self, px_height: u16, bold: bool) -> isize {
            let key = (px_height.max(10), bold);
            if let Some(&hf) = self.fonts.get(&key) {
                return hf;
            }
            let face: Vec<u16> = "Microsoft YaHei UI\0".encode_utf16().collect();
            let weight = if bold { 600 } else { 400 };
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
                    ANTIALIASED_QUALITY,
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
            let alloc_w = need_w.max(self.dib_w).max(1024).next_power_of_two().min(4096);
            let alloc_h = need_h.max(self.dib_h).max(64).next_power_of_two().min(256);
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
                if self.cache.len() >= 384 {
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
            let hf = self.ensure_font(px_height, bold);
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
                let tw = (sz.cx as u32 + 2).min(3800);
                let th = (sz.cy as u32 + 2).min(240);
                if !self.ensure_dib(tw, th) {
                    return GlyphRun {
                        width: 0,
                        height: px_height as u32,
                        alpha: Vec::new(),
                    };
                }
                let stride = self.dib_w as usize;
                for row in 0..(th as usize) {
                    let row_slice =
                        std::slice::from_raw_parts_mut(self.dib_bits.add(row * stride), tw as usize);
                    row_slice.fill(0);
                }
                let _ = SetBkMode(self.hdc, OPAQUE_MODE);
                let _ = SetBkColor(self.hdc, 0x0000_0000);
                let _ = SetTextColor(self.hdc, 0x00FF_FFFF);
                let _ = TextOutW(self.hdc, 0, 0, wide.as_ptr(), wide.len() as i32);
                let _ = GdiFlush();

                let mut alpha = vec![0u8; (tw * th) as usize];
                for row in 0..(th as usize) {
                    let src = std::slice::from_raw_parts(self.dib_bits.add(row * stride), tw as usize);
                    let dst = &mut alpha[row * (tw as usize)..(row + 1) * (tw as usize)];
                    for (d, &px) in dst.iter_mut().zip(src.iter()) {
                        let r = ((px >> 16) & 0xFF) as u8;
                        let g = ((px >> 8) & 0xFF) as u8;
                        let b = (px & 0xFF) as u8;
                        *d = r.max(g).max(b);
                    }
                }
                GlyphRun {
                    width: tw,
                    height: th,
                    alpha,
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod fallback_text {
    use super::GlyphRun;

    const FONT_W: u32 = 5;
    const FONT_H: u32 = 7;

    #[derive(Default)]
    pub struct TextEngine;

    impl TextEngine {
        #[inline(never)]
pub fn shape_and_rasterize(&mut self, text: &str, px_height: u16, _bold: bool) -> GlyphRun {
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
        let show_bar = state.should_show_toolbar();
        let show_ear = state.collapsed;
        let show_hud = state.show_stats && !state.hud_line1.is_empty();
        if !show_bar
            && !show_ear
            && !show_hud
            && !state.show_files
            && state.reconnect_banner.is_none()
        {
            state.hits.clear();
            return;
        }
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
                show_bar,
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

/// Public pure rasterizer entry point (also exercised directly by unit tests to verify that the
/// top-left telemetry HUD registers zero `HitTarget`s and stays 100% mouse click-through).
pub fn rasterize_overlay_for_test(state: &mut OverlayState, w: u32, h: u32) {
    let mut pixels = vec![0u8; (w * h * 4) as usize];
    let mut te = TextEngine::default();
    let show_bar = state.should_show_toolbar();
    rasterize_scene(&mut pixels, &mut te, w, h, 1.0, state, show_bar);
}

#[inline(never)]
fn rasterize_scene(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    state: &mut OverlayState,
    show_bar: bool,
) {
    buf.fill(0);
    state.hits.clear();

    let f_sm = sc(11, s) as u16;
    let f_md = sc(12, s) as u16;
    let f_lg = sc(13, s) as u16;

    // ========================================================================
    // 1. Top-Left Title-Free, Semi-Transparent, 100% Mouse Click-Through HUD
    //    (Deliberately pushes ZERO `HitTarget`s into `state.hits`!)
    // ========================================================================
    if state.show_stats && !state.hud_line1.is_empty() {
        let hx = sc(10, s);
        let hy = sc(10, s);
        let pad_x = sc(10, s);
        let pad_y = sc(6, s);
        let dot_r = sc(3, s);
        let dot_space = dot_r * 2 + sc(6, s);

        let (w1, h1) = measure_text(te, &state.hud_line1, f_md, true);
        let (w2, h2) = if state.hud_line2.is_empty() {
            (0, 0)
        } else {
            measure_text(te, &state.hud_line2, f_sm, false)
        };
        let max_box_w = w.saturating_sub(hx * 2).max(60);
        let content_w = (dot_space + w1).max(w2);
        let box_w = (content_w + pad_x * 2).min(max_box_w);
        let line_gap = if h2 > 0 { sc(3, s) } else { 0 };
        let box_h = pad_y * 2 + h1 + line_gap + h2;
        let rad = sc(8, s);

        // High-transparency dark glass (`alpha = 112` ~ 44%) + subtle white/10 border
        blend_rounded_rect(buf, w, h, hx, hy, box_w, box_h, rad, [10, 15, 26, 112]);
        stroke_rounded_rect(buf, w, h, hx, hy, box_w, box_h, rad, [255, 255, 255, 26]);

        let dot_col = if state.hud_warn {
            [251, 191, 36, 235]
        } else {
            [52, 211, 153, 235]
        };
        fill_circle(
            buf,
            w,
            h,
            (hx + pad_x + dot_r) as i32,
            (hy + pad_y + h1 / 2) as i32,
            dot_r as i32,
            dot_col,
        );
        draw_label(
            buf,
            te,
            w,
            h,
            hx + pad_x + dot_space,
            hy + pad_y,
            box_w.saturating_sub(pad_x * 2 + dot_space),
            &state.hud_line1,
            f_md,
            true,
            [241, 245, 249, 232],
        );
        if h2 > 0 {
            draw_label(
                buf,
                te,
                w,
                h,
                hx + pad_x,
                hy + pad_y + h1 + line_gap,
                box_w.saturating_sub(pad_x * 2),
                &state.hud_line2,
                f_sm,
                false,
                [203, 213, 225, 195],
            );
        }
    }

    // ========================================================================
    // 2. Collapsed Top-Center Mini Trigger Tab OR Floating Glass Capsule Toolbar
    // ========================================================================
    let mut bar_bottom_y = sc(48, s);

    if state.collapsed {
        let ear_lbl = format!("展开控制栏 ({}) v", state.hud_pill_text);
        let (tw, th) = measure_text(te, &ear_lbl, f_sm, true);
        let pad_x = sc(14, s);
        let ew = tw + pad_x * 2 + sc(12, s);
        let eh = th + sc(10, s);
        let ex = w.saturating_sub(ew) / 2;
        let ey = 0u32;
        blend_rounded_rect(buf, w, h, ex, ey, ew, eh, sc(9, s), [15, 23, 42, 214]);
        stroke_rounded_rect(buf, w, h, ex, ey, ew, eh, sc(9, s), [100, 116, 139, 135]);
        let dot_col = if state.hud_warn {
            [251, 191, 36, 245]
        } else {
            [52, 211, 153, 245]
        };
        fill_circle(
            buf,
            w,
            h,
            (ex + sc(10, s)) as i32,
            (ey + eh / 2) as i32,
            sc(3, s) as i32,
            dot_col,
        );
        draw_label(
            buf,
            te,
            w,
            h,
            ex + sc(18, s),
            ey + (eh.saturating_sub(th)) / 2,
            ew.saturating_sub(sc(22, s)),
            &ear_lbl,
            f_sm,
            true,
            [241, 245, 249, 250],
        );
        state.hits.push(HitTarget {
            x: ex,
            y: ey,
            w: ew,
            h: eh,
            action: OverlayClick::ExpandToolbar,
        });
    } else if show_bar {
        let hud_tag = if state.show_stats { "HUD开" } else { "HUD关" };
        let hud_btn_lbl = format!("{} · {hud_tag}", state.hud_pill_text);
        let mon_lbl = format!("{} v", state.monitor_label);
        let qual_lbl = format!("{} · {} v", state.resolution_label, state.scale_label);
        let aud_lbl = if state.audio_muted { "静音" } else { "声音" };

        let pills: [(OverlayClick, &str, [u8; 4], [u8; 4], bool); 8] = [
            (
                OverlayClick::CollapseToolbar,
                "^",
                [30, 41, 59, 165],
                [203, 213, 225, 245],
                true,
            ),
            (
                OverlayClick::ToggleHud,
                &hud_btn_lbl,
                if state.show_stats {
                    [37, 99, 235, 88]
                } else {
                    [30, 41, 59, 145]
                },
                if state.show_stats {
                    [191, 219, 254, 255]
                } else {
                    [203, 213, 225, 240]
                },
                true,
            ),
            (
                OverlayClick::TogglePopover(OverlayPopover::Display),
                &mon_lbl,
                if state.open_popover == Some(OverlayPopover::Display) {
                    [37, 99, 235, 235]
                } else if state.vdd_enabled {
                    [79, 70, 229, 95]
                } else {
                    [30, 41, 59, 145]
                },
                [248, 250, 252, 255],
                true,
            ),
            (
                OverlayClick::TogglePopover(OverlayPopover::Quality),
                &qual_lbl,
                if state.open_popover == Some(OverlayPopover::Quality) {
                    [37, 99, 235, 235]
                } else {
                    [30, 41, 59, 145]
                },
                [248, 250, 252, 255],
                true,
            ),
            (
                OverlayClick::ToggleAudio,
                aud_lbl,
                if state.audio_muted {
                    [190, 24, 93, 130]
                } else {
                    [30, 41, 59, 145]
                },
                if state.audio_muted {
                    [253, 164, 175, 255]
                } else {
                    [226, 232, 240, 250]
                },
                false,
            ),
            (
                OverlayClick::TogglePopover(OverlayPopover::Actions),
                "控制 v",
                if state.open_popover == Some(OverlayPopover::Actions) {
                    [37, 99, 235, 235]
                } else {
                    [30, 41, 59, 145]
                },
                [248, 250, 252, 255],
                true,
            ),
            (
                OverlayClick::ToggleFiles,
                "文件",
                if state.show_files {
                    [37, 99, 235, 235]
                } else {
                    [30, 41, 59, 145]
                },
                [248, 250, 252, 255],
                true,
            ),
            (
                OverlayClick::Disconnect,
                "断开",
                [225, 29, 72, 220],
                [255, 255, 255, 255],
                true,
            ),
        ];

        let pad_x = sc(10, s);
        let gap = sc(5, s);
        let btn_h = sc(28, s);
        let bar_pad = sc(6, s);

        let mut measured: Vec<(u32, u32)> = Vec::with_capacity(pills.len());
        for (_, lbl, _, _, bold) in &pills {
            let (tw, th) = measure_text(te, lbl, f_md, *bold);
            measured.push((tw + pad_x * 2, th));
        }
        let total_w: u32 = measured.iter().map(|(bw, _)| *bw).sum::<u32>()
            + gap * (pills.len().saturating_sub(1) as u32)
            + bar_pad * 2;
        let bar_x = w.saturating_sub(total_w) / 2;
        let bar_y = sc(8, s);
        let bar_h = btn_h + bar_pad * 2;
        bar_bottom_y = bar_y + bar_h;

        let bar_rad = sc(14, s);
        blend_rounded_rect(buf, w, h, bar_x, bar_y, total_w, bar_h, bar_rad, [15, 23, 42, 218]);
        stroke_rounded_rect(
            buf,
            w,
            h,
            bar_x,
            bar_y,
            total_w,
            bar_h,
            bar_rad,
            [100, 116, 139, 145],
        );

        state.hits.push(HitTarget {
            x: bar_x,
            y: bar_y,
            w: total_w,
            h: bar_h,
            action: OverlayClick::Swallow,
        });
        let mut cx = bar_x + bar_pad;
        let cy = bar_y + bar_pad;
        let pill_rad = sc(9, s);
        for ((act, lbl, bg, fg, bold), &(bw, th)) in std::hint::black_box(&pills[..]).iter().zip(measured.iter()) {
            let act = act.clone();
            let lbl = *lbl;
            let bg = *bg;
            let fg = *fg;
            let bold = *bold;
            blend_rounded_rect(buf, w, h, cx, cy, bw, btn_h, pill_rad, bg);
            if matches!(act, OverlayClick::ToggleHud) && state.show_stats {
                stroke_rounded_rect(buf, w, h, cx, cy, bw, btn_h, pill_rad, [96, 165, 250, 140]);
            }
            draw_label(
                buf,
                te,
                w,
                h,
                cx + pad_x,
                cy + (btn_h.saturating_sub(th)) / 2,
                bw.saturating_sub(pad_x),
                lbl,
                f_md,
                bold,
                fg,
            );
            state.hits.push(HitTarget {
                x: cx,
                y: cy,
                w: bw,
                h: btn_h,
                action: act,
            });
            cx += bw + gap;
        }

        // ====================================================================
        // 3. Interactive Popover Menus (Display & VDD / Quality / Actions)
        // ====================================================================
        if let Some(pop) = state.open_popover {
            let pop_y = bar_bottom_y + sc(6, s);
            match pop {
                OverlayPopover::Display => {
                    draw_display_popover(buf, te, w, h, s, pop_y, f_sm, f_md, f_lg, state);
                }
                OverlayPopover::Quality => {
                    draw_quality_popover(buf, te, w, h, s, pop_y, f_sm, f_md, f_lg, state);
                }
                OverlayPopover::Actions => {
                    draw_actions_popover(buf, te, w, h, s, pop_y, f_sm, f_md, f_lg, state);
                }
            }
        }
    }

    // ========================================================================
    // 4. Reconnect / Network Status Banner (Bottom-Center)
    // ========================================================================
    if let Some(ref banner) = state.reconnect_banner {
        let bw = (w.saturating_sub(sc(40, s))).min(sc(640, s));
        let bh = sc(36, s);
        let bx = w.saturating_sub(bw) / 2;
        let by = h.saturating_sub(bh + sc(22, s));
        let rad = sc(10, s);
        blend_rounded_rect(buf, w, h, bx, by, bw, bh, rad, [146, 64, 14, 236]);
        stroke_rounded_rect(buf, w, h, bx, by, bw, bh, rad, [251, 191, 36, 220]);
        let (_, th) = measure_text(te, banner, f_md, true);
        draw_label(
            buf,
            te,
            w,
            h,
            bx + sc(14, s),
            by + (bh.saturating_sub(th)) / 2,
            bw.saturating_sub(sc(24, s)),
            banner,
            f_md,
            true,
            [255, 255, 255, 255],
        );
    }

    // ========================================================================
    // 5. Right-Side Slide-Over File Transfer Drawer
    // ========================================================================
    if state.show_files {
        draw_files_drawer(buf, te, w, h, s, bar_bottom_y, f_sm, f_md, f_lg, state);
    }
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
    action: OverlayClick,
) {
    let rad = sc(8, s);
    let bg = if active {
        [37, 99, 235, 235]
    } else {
        [30, 41, 59, 200]
    };
    let border = if active {
        [96, 165, 250, 220]
    } else {
        [51, 65, 85, 180]
    };
    blend_rounded_rect(buf, w, h, x, y, bw, bh, rad, bg);
    stroke_rounded_rect(buf, w, h, x, y, bw, bh, rad, border);
    let (tw, th) = measure_text(te, label, font_px, active);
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
        active,
        [248, 250, 252, 255],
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
fn draw_display_popover(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    pop_y: u32,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    state: &mut OverlayState,
) {
    let pw = sc(356, s).min(w.saturating_sub(sc(16, s)));
    let ph = if state.vdd_enabled {
        sc(238, s)
    } else {
        sc(168, s)
    };
    let px = w.saturating_sub(pw) / 2;
    let rad = sc(14, s);
    blend_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [15, 23, 42, 240]);
    stroke_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [71, 85, 105, 190]);
    state.hits.push(HitTarget {
        x: px,
        y: pop_y,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let pad = sc(14, s);
    let mut cy = pop_y + sc(12, s);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        pw - pad * 2,
        "多屏切换与 MttVDD 虚拟扩展屏",
        f_lg,
        true,
        [248, 250, 252, 255],
    );
    cy += sc(22, s);

    // Monitor cards row
    let inner_w = pw.saturating_sub(pad * 2);
    let gap = sc(8, s);
    let cols = state.monitor_count.max(2).min(4) as u32;
    let card_w = (inner_w.saturating_sub(gap * (cols - 1))) / cols;
    let card_h = sc(54, s);

    for idx in 0..cols {
        let cx = px + pad + idx * (card_w + gap);
        let mon_u8 = idx as u8;
        let exists = mon_u8 < state.monitor_count;
        let is_cur = exists && state.active_monitor == mon_u8;
        let is_vdd_slot = idx == 1 && (!exists || state.vdd_enabled);

        let bg = if is_cur {
            [37, 99, 235, 75]
        } else {
            [15, 23, 42, 190]
        };
        let bcol = if is_cur {
            [59, 130, 246, 240]
        } else {
            [51, 65, 85, 190]
        };
        blend_rounded_rect(buf, w, h, cx, cy, card_w, card_h, sc(10, s), bg);
        stroke_rounded_rect(buf, w, h, cx, cy, card_w, card_h, sc(10, s), bcol);

        let title = if is_vdd_slot {
            if state.vdd_enabled {
                format!("屏幕 {} (VDD)", idx + 1)
            } else {
                "虚拟第二屏".to_string()
            }
        } else {
            format!("屏幕 {}", idx + 1)
        };
        let sub = if is_vdd_slot {
            if state.vdd_enabled {
                format!("{}x{}", state.vdd_dims.0, state.vdd_dims.1)
            } else {
                "点击开启 4K".to_string()
            }
        } else if is_cur {
            "当前画面".to_string()
        } else {
            "点击切换".to_string()
        };

        draw_label(
            buf,
            te,
            w,
            h,
            cx + sc(9, s),
            cy + sc(8, s),
            card_w.saturating_sub(sc(14, s)),
            &title,
            f_md,
            true,
            [241, 245, 249, 255],
        );
        draw_label(
            buf,
            te,
            w,
            h,
            cx + sc(9, s),
            cy + sc(29, s),
            card_w.saturating_sub(sc(14, s)),
            &sub,
            f_sm,
            false,
            if is_vdd_slot && state.vdd_enabled {
                [147, 197, 253, 255]
            } else {
                [148, 163, 184, 240]
            },
        );
        let act = if !exists && idx == 1 {
            OverlayClick::ToggleVdd
        } else {
            OverlayClick::SelectMonitor(mon_u8)
        };
        state.hits.push(HitTarget {
            x: cx,
            y: cy,
            w: card_w,
            h: card_h,
            action: act,
        });
    }
    cy += card_h + sc(12, s);

    // VDD toggle row
    let row_h = sc(38, s);
    blend_rounded_rect(buf, w, h, px + pad, cy, inner_w, row_h, sc(10, s), [9, 14, 24, 210]);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad + sc(10, s),
        cy + sc(10, s),
        inner_w.saturating_sub(sc(90, s)),
        "按需挂载第二虚拟屏 (Ctrl+Alt+V)",
        f_md,
        false,
        [226, 232, 240, 250],
    );
    let sw_w = sc(58, s);
    let sw_h = sc(26, s);
    let sw_x = px + pad + inner_w - sw_w - sc(8, s);
    let sw_y = cy + (row_h - sw_h) / 2;
    draw_choice_btn(
        buf,
        te,
        &mut state.hits,
        w,
        h,
        s,
        sw_x,
        sw_y,
        sw_w,
        sw_h,
        if state.vdd_enabled { "已开启" } else { "开启" },
        f_sm,
        state.vdd_enabled,
        OverlayClick::ToggleVdd,
    );
    cy += row_h + sc(10, s);

    if state.vdd_enabled {
        let btn_h = sc(26, s);
        draw_label(
            buf,
            te,
            w,
            h,
            px + pad,
            cy + sc(4, s),
            sc(90, s),
            "虚拟屏超分",
            f_sm,
            false,
            [148, 163, 184, 240],
        );
        let res_opts = [
            ("4K", 3840u32, 2160u32),
            ("2K", 2560, 1440),
            ("1080P", 1920, 1080),
        ];
        let bw = sc(62, s);
        let mut rx = px + pad + inner_w - (bw * 3 + sc(6, s) * 2);
        for &(lbl, rw, rh) in std::hint::black_box(&res_opts[..]).iter() {
            draw_choice_btn(
                buf,
                te,
                &mut state.hits,
                w,
                h,
                s,
                rx,
                cy,
                bw,
                btn_h,
                lbl,
                f_sm,
                state.vdd_dims == (rw, rh),
                OverlayClick::SetVddRes(rw, rh),
            );
            rx += bw + sc(6, s);
        }
        cy += btn_h + sc(8, s);

        draw_label(
            buf,
            te,
            w,
            h,
            px + pad,
            cy + sc(4, s),
            sc(90, s),
            "虚拟屏 DPI",
            f_sm,
            false,
            [148, 163, 184, 240],
        );
        let dpi_opts = [100u16, 150, 200, 250];
        let dw = sc(48, s);
        let mut dx = px + pad + inner_w - (dw * 4 + sc(5, s) * 3);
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
                dw,
                btn_h,
                &dlbl,
                f_sm,
                state.vdd_dpi == d,
                OverlayClick::SetVddDpi(d),
            );
            dx += dw + sc(5, s);
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_quality_popover(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    pop_y: u32,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    state: &mut OverlayState,
) {
    let pw = sc(348, s).min(w.saturating_sub(sc(16, s)));
    let ph = sc(258, s);
    let px = w.saturating_sub(pw) / 2;
    let rad = sc(14, s);
    blend_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [15, 23, 42, 240]);
    stroke_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [71, 85, 105, 190]);
    state.hits.push(HitTarget {
        x: px,
        y: pop_y,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let pad = sc(14, s);
    let inner_w = pw.saturating_sub(pad * 2);
    let mut cy = pop_y + sc(12, s);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w,
        "画质策略与视口缩放",
        f_lg,
        true,
        [248, 250, 252, 255],
    );
    cy += sc(22, s);

    // 3 Scenario strategy pills
    let gap = sc(6, s);
    let sw = (inner_w - gap * 2) / 3;
    let sh = sc(30, s);
    for (idx, &(mode, lbl)) in std::hint::black_box(&[(0u8, "办公锐利"), (1, "极致跟手"), (2, "4:4:4原画")][..])
        .iter()
        .enumerate()
    {
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + (idx as u32) * (sw + gap),
            cy,
            sw,
            sh,
            lbl,
            f_md,
            state.degrade_mode == mode,
            OverlayClick::SetDegradeMode(mode),
        );
    }
    cy += sh + sc(10, s);

    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w,
        "编码分辨率上限 (Ctrl+Alt+R)",
        f_sm,
        false,
        [148, 163, 184, 240],
    );
    cy += sc(17, s);

    let res_items = [
        (StreamResolution::Native, "原生"),
        (StreamResolution::Auto, "匹配窗口"),
        (StreamResolution::Fixed2160p, "4K"),
        (StreamResolution::Fixed1440p, "2K"),
        (StreamResolution::Fixed1080p, "1080p"),
        (StreamResolution::Fixed720p, "720p"),
    ];
    let rw = (inner_w - gap * 2) / 3;
    let rh = sc(26, s);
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
            OverlayClick::SetResolution(r),
        );
    }
    cy += rh * 2 + sc(15, s);

    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w,
        "画面缩放模式 (Ctrl+Alt+S)",
        f_sm,
        false,
        [148, 163, 184, 240],
    );
    cy += sc(17, s);

    let scale_items = [
        (DisplayScaleMode::Fit, "适应"),
        (DisplayScaleMode::Original100, "1:1"),
        (DisplayScaleMode::Zoom150, "150%"),
        (DisplayScaleMode::Stretch, "铺满"),
    ];
    let sc_w = (inner_w - gap * 3) / 4;
    for (i, &(m, lbl)) in std::hint::black_box(&scale_items[..]).iter().enumerate() {
        draw_choice_btn(
            buf,
            te,
            &mut state.hits,
            w,
            h,
            s,
            px + pad + (i as u32) * (sc_w + gap),
            cy,
            sc_w,
            rh,
            lbl,
            f_sm,
            state.scale_mode == m,
            OverlayClick::SetScale(m),
        );
    }
    cy += rh + sc(10, s);

    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy + sc(4, s),
        sc(90, s),
        "最高帧率",
        f_sm,
        false,
        [148, 163, 184, 240],
    );
    let fw = sc(52, s);
    let fps_opts = [(0u8, "Auto"), (30, "30fps"), (60, "60fps"), (120, "120fps")];
    let mut fx = px + pad + inner_w - (fw * 4 + sc(5, s) * 3);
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
            OverlayClick::SetFpsCap(f),
        );
        fx += fw + sc(5, s);
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn draw_actions_popover(
    buf: &mut [u8],
    te: &mut TextEngine,
    w: u32,
    h: u32,
    s: f32,
    pop_y: u32,
    f_sm: u16,
    f_md: u16,
    f_lg: u16,
    state: &mut OverlayState,
) {
    let pw = sc(304, s).min(w.saturating_sub(sc(16, s)));
    let ph = sc(184, s);
    let px = (w.saturating_sub(pw) / 2 + sc(70, s)).min(w.saturating_sub(pw + sc(8, s)));
    let rad = sc(14, s);
    blend_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [15, 23, 42, 240]);
    stroke_rounded_rect(buf, w, h, px, pop_y, pw, ph, rad, [71, 85, 105, 190]);
    state.hits.push(HitTarget {
        x: px,
        y: pop_y,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let pad = sc(12, s);
    let inner_w = pw.saturating_sub(pad * 2);
    let mut cy = pop_y + sc(11, s);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        cy,
        inner_w,
        "远程系统组合键与输入控制",
        f_lg,
        true,
        [248, 250, 252, 255],
    );
    cy += sc(22, s);

    let gap = sc(6, s);
    let bw = (inner_w - gap) / 2;
    let bh = sc(28, s);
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
            px + pad + col * (bw + gap),
            cy + row * (bh + sc(6, s)),
            bw,
            bh,
            lbl,
            f_sm,
            false,
            act.clone(),
        );
    }
    cy += bh * 2 + sc(14, s);

    let rel_lbl = if state.relative_mouse {
        "游戏相对鼠标锁定: 已开启"
    } else {
        "游戏相对鼠标锁定: 关闭"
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
        inner_w,
        sc(27, s),
        rel_lbl,
        f_md,
        state.relative_mouse,
        OverlayClick::ToggleRelativeMouse,
    );
    cy += sc(33, s);

    let grab_lbl = if state.sys_key_grab {
        "拦截 Win / Alt+Tab 到远端: 已开启"
    } else {
        "拦截 Win / Alt+Tab 到远端: 已暂停"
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
        inner_w,
        sc(27, s),
        grab_lbl,
        f_md,
        state.sys_key_grab,
        OverlayClick::ToggleSysKeyGrab,
    );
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
    state: &mut OverlayState,
) {
    let pw = sc(356, s).min(w.saturating_sub(sc(20, s)));
    let py = top_y + sc(8, s);
    let ph = h.saturating_sub(py + sc(14, s)).max(sc(180, s));
    let px = w.saturating_sub(pw + sc(10, s));
    let rad = sc(14, s);

    blend_rounded_rect(buf, w, h, px, py, pw, ph, rad, [15, 23, 42, 242]);
    stroke_rounded_rect(buf, w, h, px, py, pw, ph, rad, [71, 85, 105, 195]);
    state.hits.push(HitTarget {
        x: px,
        y: py,
        w: pw,
        h: ph,
        action: OverlayClick::Swallow,
    });

    let pad = sc(12, s);
    draw_label(
        buf,
        te,
        w,
        h,
        px + pad,
        py + sc(11, s),
        pw.saturating_sub(sc(180, s)),
        "远程文件快传",
        f_lg,
        true,
        [248, 250, 252, 255],
    );

    let nav_btns = [
        ("上级", sc(44, s), OverlayClick::FileUp),
        ("盘符", sc(44, s), OverlayClick::FileRoots),
        ("刷新", sc(44, s), OverlayClick::FileRefresh),
        ("X", sc(28, s), OverlayClick::FileClose),
    ];
    let mut nx = px + pw - pad;
    let btn_h = sc(24, s);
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
        [9, 14, 24, 210],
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
        [148, 163, 184, 245],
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
            [248, 113, 113, 255],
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
        let bg = if entry.is_dir {
            [30, 41, 59, 175]
        } else {
            [22, 30, 44, 155]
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
        let prefix = if entry.is_dir { "[目录] " } else { "[下载] " };
        let color = if entry.is_dir {
            [147, 197, 253, 255]
        } else {
            [226, 232, 240, 255]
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
        [52, 211, 153, 255]
    } else {
        [148, 163, 184, 230]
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
// Anti-Aliased Rounded-Rect & Circle Straight-Alpha Compositors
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
                let cov = rounded_rect_sdf_alpha(px as f32 + 0.5, py as f32 + 0.5, xf, yf, rwf, rhf, r);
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
            let inner = rounded_rect_sdf_alpha(pxf, pyf, xf + 1.0, yf + 1.0, rwf - 2.0, rhf - 2.0, ri);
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
fn fill_circle(buf: &mut [u8], w: u32, h: u32, cx: i32, cy: i32, r: i32, c: [u8; 4]) {
    let rf = r as f32 + 0.5;
    for py in (cy - r - 1).max(0)..=(cy + r + 1).min(h as i32 - 1) {
        for px in (cx - r - 1).max(0)..=(cx + r + 1).min(w as i32 - 1) {
            let dx = (px - cx) as f32;
            let dy = (py - cy) as f32;
            let dist = (dx * dx + dy * dy).sqrt();
            let cov = (rf - dist).clamp(0.0, 1.0);
            if cov > 0.02 {
                let idx = ((py as u32 * w + px as u32) as usize) * 4;
                let sa = ((c[3] as f32) * cov).round() as u8;
                blend_pixel(&mut buf[idx..idx + 4], [c[0], c[1], c[2], sa]);
            }
        }
    }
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

    #[test]
    fn top_left_telemetry_hud_is_100_percent_mouse_click_through() {
        let mut st = OverlayState {
            show_stats: true,
            hud_pill_text: "19.0ms · 60fps".into(),
            hud_line1: "L4-XDP 28.4ms | 19.0ms | 60FPS | 18.6Mbps | 0.0%".into(),
            hud_line2: "3840x2160 [Fit] · HEVC NVENC -> D3D11VA".into(),
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1920, 1080);

        // Every point inside the top-left HUD area (0..320, 0..80) must pass clicks straight
        // through to the remote desktop (`hit_test == None`), while the centered capsule toolbar
        // remains clickable.
        for x in [12.0, 40.0, 120.0, 220.0] {
            for y in [12.0, 24.0, 42.0] {
                assert!(
                    st.hit_test(x, y).is_none(),
                    "HUD blocked mouse click at ({x}, {y})"
                );
            }
        }
        assert!(st.hit_test(960.0, 22.0).is_some(), "capsule toolbar should be clickable");
    }

    #[test]
    fn collapse_and_expand_mini_ear_hit_targets() {
        let mut st = OverlayState {
            collapsed: true,
            hud_pill_text: "18.5ms · 60fps".into(),
            ..Default::default()
        };
        rasterize_overlay_for_test(&mut st, 1280, 720);
        assert!(matches!(
            st.hit_test(640.0, 8.0),
            Some(OverlayClick::ExpandToolbar)
        ));
    }
}
