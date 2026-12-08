//! Auto-hiding floating toolbar, stats HUD, reconnect banner, and bidirectional file browser
//! rendered natively as crisp 2D RGBA overlays on top of the wgpu swapchain.

use aether_proto::RemoteDirEntry;

const FONT_W: u32 = 5;
const FONT_H: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolbarButtonId {
    Monitor,
    VirtualDisplay,
    Audio,
    Resolution,
    Scale,
    RelativeMouse,
    ComboWin,
    CtrlAltDel,
    Files,
    Stats,
    Disconnect,
    Pin,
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
    Toolbar(ToolbarButtonId),
    FileUp,
    FileRoots,
    FileRefresh,
    FileClose,
    FileOpenDir(String),
    FilePull(String),
}

pub struct OverlayState {
    pub pinned: bool,
    pub hover_top_zone: bool,
    pub last_hover_at: std::time::Instant,
    pub show_stats: bool,
    pub show_files: bool,
    pub resolution_label: String,
    pub scale_label: String,
    pub monitor_label: String,
    pub vdd_enabled: bool,
    pub audio_muted: bool,
    pub relative_mouse: bool,
    pub stats_text: String,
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
}

impl Default for OverlayState {
    fn default() -> Self {
        Self {
            pinned: false,
            hover_top_zone: false,
            last_hover_at: std::time::Instant::now(),
            show_stats: false,
            show_files: false,
            resolution_label: "Auto".into(),
            scale_label: "Fit".into(),
            monitor_label: "Mon 1".into(),
            vdd_enabled: false,
            audio_muted: false,
            relative_mouse: false,
            stats_text: String::new(),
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
        }
    }
}

impl OverlayState {
    pub fn should_show_toolbar(&self) -> bool {
        self.pinned
            || self.show_files
            || self.hover_top_zone
            || self.last_hover_at.elapsed() < std::time::Duration::from_secs(3)
    }

    pub fn hit_test(&self, px: f64, py: f64) -> Option<OverlayClick> {
        let x = px.round() as u32;
        let y = py.round() as u32;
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

pub struct OverlayRenderer {
    pipeline: wgpu::RenderPipeline,
    bind_group_layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    texture: wgpu::Texture,
    bind_group: wgpu::BindGroup,
    pixels: Vec<u8>,
    tex_w: u32,
    tex_h: u32,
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
        state: &mut OverlayState,
    ) {
        let show_bar = state.should_show_toolbar();
        if !show_bar && !state.show_stats && !state.show_files && state.reconnect_banner.is_none() {
            state.hits.clear();
            return;
        }
        let w = surf_w.max(1);
        let h = surf_h.max(1);
        if self.tex_w != w || self.tex_h != h {
            self.tex_w = w;
            self.tex_h = h;
            self.pixels.resize((w * h * 4) as usize, 0);
            let (t, bg) = Self::alloc_tex(device, &self.bind_group_layout, &self.sampler, w, h);
            self.texture = t;
            self.bind_group = bg;
            state.dirty = true;
        }
        if state.dirty || state.tex_w != w || state.tex_h != h {
            state.tex_w = w;
            state.tex_h = h;
            state.dirty = false;
            self.rasterize(w, h, state, show_bar);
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

    fn rasterize(&mut self, w: u32, h: u32, state: &mut OverlayState, show_bar: bool) {
        self.pixels.fill(0);
        state.hits.clear();

        if show_bar {
            let btns: Vec<(ToolbarButtonId, String, [u8; 4])> = vec![
                (ToolbarButtonId::Pin, if state.pinned { "PIN*" } else { "PIN" }.into(), [48, 54, 61, 240]),
                (ToolbarButtonId::Monitor, state.monitor_label.clone(), [33, 38, 45, 240]),
                (
                    ToolbarButtonId::VirtualDisplay,
                    if state.vdd_enabled { "VDD*" } else { "VDD" }.into(),
                    if state.vdd_enabled { [31, 111, 235, 240] } else { [33, 38, 45, 240] },
                ),
                (ToolbarButtonId::Audio, if state.audio_muted { "MUTE" } else { "AUD" }.into(), if state.audio_muted { [130, 50, 50, 240] } else { [33, 38, 45, 240] }),
                (ToolbarButtonId::Resolution, state.resolution_label.clone(), [33, 38, 45, 240]),
                (ToolbarButtonId::Scale, state.scale_label.clone(), [33, 38, 45, 240]),
                (ToolbarButtonId::RelativeMouse, if state.relative_mouse { "REL*" } else { "REL" }.into(), if state.relative_mouse { [31, 111, 235, 240] } else { [33, 38, 45, 240] }),
                (ToolbarButtonId::ComboWin, "WIN".into(), [33, 38, 45, 240]),
                (ToolbarButtonId::CtrlAltDel, "CAD".into(), [88, 56, 30, 240]),
                (ToolbarButtonId::Files, if state.show_files { "FILES*" } else { "FILES" }.into(), if state.show_files { [31, 111, 235, 240] } else { [33, 38, 45, 240] }),
                (ToolbarButtonId::Stats, if state.show_stats { "HUD*" } else { "HUD" }.into(), if state.show_stats { [31, 111, 235, 240] } else { [33, 38, 45, 240] }),
                (ToolbarButtonId::Disconnect, "X".into(), [180, 45, 45, 245]),
            ];
            let scale = 2u32;
            let btn_h = 26u32;
            let pad_x = if w < 900 { 7u32 } else { 10u32 };
            let gap = if w < 900 { 4u32 } else { 6u32 };
            let widths: Vec<u32> = btns
                .iter()
                .map(|(_, lbl, _)| (lbl.len() as u32) * (FONT_W + 1) * scale + pad_x * 2)
                .collect();
            let total_w: u32 = widths.iter().sum::<u32>() + gap * (btns.len().saturating_sub(1) as u32) + 16;
            let bar_x = w.saturating_sub(total_w) / 2;
            let bar_y = 8u32;
            let bar_h = btn_h + 10;
            fill_rect(&mut self.pixels, w, h, bar_x, bar_y, total_w, bar_h, [13, 17, 23, 225]);
            draw_border(&mut self.pixels, w, h, bar_x, bar_y, total_w, bar_h, [48, 54, 61, 255]);

            let mut cx = bar_x + 8;
            let cy = bar_y + 5;
            for ((id, lbl, bg), bw) in btns.into_iter().zip(widths.into_iter()) {
                fill_rect(&mut self.pixels, w, h, cx, cy, bw, btn_h, bg);
                draw_border(&mut self.pixels, w, h, cx, cy, bw, btn_h, [68, 76, 86, 255]);
                draw_text(
                    &mut self.pixels,
                    w,
                    h,
                    cx + pad_x,
                    cy + (btn_h - FONT_H * scale) / 2,
                    &lbl,
                    scale,
                    [240, 246, 252, 255],
                );
                state.hits.push(HitTarget {
                    x: cx,
                    y: cy,
                    w: bw,
                    h: btn_h,
                    action: OverlayClick::Toolbar(id),
                });
                cx += bw + gap;
            }
        }


        if let Some(ref banner) = state.reconnect_banner {
            let bw = (w.saturating_sub(40)).min(680);
            let bh = 38u32;
            let bx = w.saturating_sub(bw) / 2;
            let by = h.saturating_sub(bh + 24);
            fill_rect(&mut self.pixels, w, h, bx, by, bw, bh, [130, 70, 15, 235]);
            draw_border(&mut self.pixels, w, h, bx, by, bw, bh, [227, 179, 65, 255]);
            draw_text(&mut self.pixels, w, h, bx + 12, by + 12, banner, 2, [255, 255, 255, 255]);
        }

        if state.show_stats && !state.stats_text.is_empty() {
            let sw = (w.saturating_sub(32)).min(920);
            let sh = 28u32;
            let sx = 12u32;
            let sy = if show_bar { 52 } else { 12 };
            fill_rect(&mut self.pixels, w, h, sx, sy, sw, sh, [13, 17, 23, 215]);
            draw_border(&mut self.pixels, w, h, sx, sy, sw, sh, [48, 54, 61, 240]);
            draw_text(&mut self.pixels, w, h, sx + 8, sy + 7, &state.stats_text, 2, [121, 192, 255, 255]);
        }

        if state.show_files {
            let pw = (w.saturating_sub(40)).min(620);
            let ph = (h.saturating_sub(110)).min(460);
            let px = 16u32;
            let py = 86u32;
            fill_rect(&mut self.pixels, w, h, px, py, pw, ph, [22, 27, 34, 242]);
            draw_border(&mut self.pixels, w, h, px, py, pw, ph, [56, 139, 253, 255]);

            fill_rect(&mut self.pixels, w, h, px, py, pw, 34, [13, 17, 23, 250]);
            draw_text(&mut self.pixels, w, h, px + 10, py + 10, "REMOTE FILES", 2, [240, 246, 252, 255]);

            let nav_btns = [
                ("UP", 54u32, OverlayClick::FileUp),
                ("DRIVES", 92, OverlayClick::FileRoots),
                ("REF", 62, OverlayClick::FileRefresh),
                ("X", 34, OverlayClick::FileClose),
            ];
            let mut nx = px + pw - 10;
            for (lbl, bw, act) in nav_btns.into_iter().rev() {
                nx = nx.saturating_sub(bw);
                fill_rect(&mut self.pixels, w, h, nx, py + 5, bw, 24, [48, 54, 61, 255]);
                draw_text(&mut self.pixels, w, h, nx + 8, py + 10, lbl, 2, [240, 246, 252, 255]);
                state.hits.push(HitTarget {
                    x: nx,
                    y: py + 5,
                    w: bw,
                    h: 24,
                    action: act,
                });
                nx = nx.saturating_sub(6);
            }

            let cwd_label = if state.file_cwd.is_empty() {
                "Loading remote directory...".to_string()
            } else {
                state.file_cwd.clone()
            };
            draw_text(&mut self.pixels, w, h, px + 10, py + 42, &cwd_label, 2, [139, 148, 158, 255]);
            if let Some(ref st) = state.file_status {
                draw_text(&mut self.pixels, w, h, px + 10, py + ph - 24, st, 2, [63, 185, 80, 255]);
            }
            if let Some(ref err) = state.file_error {
                draw_text(&mut self.pixels, w, h, px + 10, py + 66, err, 2, [248, 81, 73, 255]);
            }

            let mut row_y = py + 66;
            let max_y = py + ph - 32;
            for entry in state.file_entries.iter().take(14) {
                if row_y + 24 > max_y {
                    break;
                }
                let bg = if entry.is_dir { [28, 35, 45, 220] } else { [22, 27, 34, 220] };
                fill_rect(&mut self.pixels, w, h, px + 8, row_y, pw - 16, 22, bg);
                let tag = if entry.is_dir { "[DIR] " } else { "[GET] " };
                let color = if entry.is_dir { [121, 192, 255, 255] } else { [201, 209, 217, 255] };
                let size_str = if entry.is_dir {
                    String::new()
                } else if entry.size >= 1024 * 1024 {
                    format!(" ({:.1}M)", entry.size as f64 / (1024.0 * 1024.0))
                } else {
                    format!(" ({}K)", (entry.size + 1023) / 1024)
                };
                let line = format!("{tag}{}{size_str}", entry.name);
                draw_text(&mut self.pixels, w, h, px + 14, row_y + 4, &line, 2, color);
                state.hits.push(HitTarget {
                    x: px + 8,
                    y: row_y,
                    w: pw - 16,
                    h: 22,
                    action: if entry.is_dir {
                        OverlayClick::FileOpenDir(entry.path.clone())
                    } else {
                        OverlayClick::FilePull(entry.path.clone())
                    },
                });
                row_y += 24;
            }
        }
    }
}

fn fill_rect(buf: &mut [u8], w: u32, h: u32, x: u32, y: u32, rw: u32, rh: u32, c: [u8; 4]) {
    let x1 = (x + rw).min(w);
    let y1 = (y + rh).min(h);
    for py in y.min(h)..y1 {
        let row = (py * w) as usize;
        for px in x.min(w)..x1 {
            let idx = (row + px as usize) * 4;
            buf[idx..idx + 4].copy_from_slice(&c);
        }
    }
}

fn draw_border(buf: &mut [u8], w: u32, h: u32, x: u32, y: u32, rw: u32, rh: u32, c: [u8; 4]) {
    if rw == 0 || rh == 0 {
        return;
    }
    fill_rect(buf, w, h, x, y, rw, 1, c);
    fill_rect(buf, w, h, x, y + rh - 1, rw, 1, c);
    fill_rect(buf, w, h, x, y, 1, rh, c);
    fill_rect(buf, w, h, x + rw - 1, y, 1, rh, c);
}

fn draw_text(buf: &mut [u8], w: u32, h: u32, mut x: u32, y: u32, text: &str, scale: u32, c: [u8; 4]) {
    for ch in text.chars() {
        if x + FONT_W * scale >= w {
            break;
        }
        let glyph = glyph_5x7(ch.to_ascii_uppercase());
        for (row_idx, row_bits) in glyph.iter().enumerate() {
            for col in 0..FONT_W {
                if (row_bits >> (4 - col)) & 1 == 1 {
                    fill_rect(
                        buf,
                        w,
                        h,
                        x + col * scale,
                        y + (row_idx as u32) * scale,
                        scale,
                        scale,
                        c,
                    );
                }
            }
        }
        x += (FONT_W + 1) * scale;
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
