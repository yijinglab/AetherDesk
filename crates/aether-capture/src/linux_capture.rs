//! Native Linux screen capture for Arch Linux (Wayland + `niri` / wlroots), Ubuntu GNOME/KDE
//! Wayland (`xdg-desktop-portal` `ScreenCast` + PipeWire via runtime-`dlopen`ed GStreamer
//! `pipewiresrc`), and X11 (`libX11` + `libXrandr` + `libXfixes` cursor).

#![allow(non_camel_case_types, dead_code)]

use crate::{CaptureTick, CapturedDesktopFrame, CursorShapeData, CursorUpdate};
use anyhow::Context;
use bytes::Bytes;
use serde::Deserialize;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CString};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use wayland_client::protocol::{wl_buffer, wl_output, wl_registry, wl_shm, wl_shm_pool};
use wayland_client::{delegate_noop, Connection, Dispatch, EventQueue, QueueHandle, WEnum};
use wayland_protocols::xdg::xdg_output::zv1::client::{zxdg_output_manager_v1, zxdg_output_v1};
use wayland_protocols_wlr::screencopy::v1::client::{
    zwlr_screencopy_frame_v1, zwlr_screencopy_manager_v1,
};

#[derive(Debug, Clone)]
pub struct LinuxDisplayInfo {
    pub index: u32,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub logical_w: i32,
    pub logical_h: i32,
    pub pixel_w: u32,
    pub pixel_h: u32,
}

#[derive(Deserialize)]
struct NiriMode {
    width: u32,
    height: u32,
}

#[derive(Deserialize)]
struct NiriLogical {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

#[derive(Deserialize)]
struct NiriOutput {
    name: String,
    #[serde(default)]
    modes: Vec<NiriMode>,
    #[serde(default)]
    current_mode: Option<usize>,
    #[serde(default)]
    logical: Option<NiriLogical>,
}

fn list_niri_displays() -> Option<Vec<LinuxDisplayInfo>> {
    std::env::var_os("NIRI_SOCKET")?;
    let out = Command::new("niri")
        .args(["msg", "--json", "outputs"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let map: HashMap<String, NiriOutput> = serde_json::from_slice(&out.stdout).ok()?;
    if map.is_empty() {
        return None;
    }
    let mut entries: Vec<NiriOutput> = map.into_values().collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut res = Vec::with_capacity(entries.len());
    for (idx, item) in entries.into_iter().enumerate() {
        let mode = item
            .current_mode
            .and_then(|i| item.modes.get(i))
            .or_else(|| item.modes.first());
        let (pw, ph) = mode.map(|m| (m.width, m.height)).unwrap_or((1920, 1080));
        let (x, y, lw, lh) = match item.logical {
            Some(l) => (l.x, l.y, l.width as i32, l.height as i32),
            None => (0, 0, pw as i32, ph as i32),
        };
        res.push(LinuxDisplayInfo {
            index: idx as u32,
            name: item.name,
            x,
            y,
            logical_w: lw.max(1),
            logical_h: lh.max(1),
            pixel_w: pw.max(2) & !1,
            pixel_h: ph.max(2) & !1,
        });
    }
    Some(res)
}

fn list_x11_displays() -> Option<Vec<LinuxDisplayInfo>> {
    let x11 = X11Api::load()?;
    unsafe {
        let dpy = (x11.open_display)(ptr::null());
        if dpy.is_null() {
            return None;
        }
        let screen = (x11.default_screen)(dpy);
        let root = (x11.root_window)(dpy, screen);
        let mut out = Vec::new();
        if let (Some(get_mons), Some(free_mons)) = (x11.xrr_get_monitors, x11.xrr_free_monitors) {
            let mut n: c_int = 0;
            let mons = get_mons(dpy, root, 1, &mut n);
            if !mons.is_null() && n > 0 {
                let slice = std::slice::from_raw_parts(mons, n as usize);
                for (i, m) in slice.iter().enumerate() {
                    if m.width > 0 && m.height > 0 {
                        out.push(LinuxDisplayInfo {
                            index: i as u32,
                            name: format!("X11-{}", i + 1),
                            x: m.x,
                            y: m.y,
                            logical_w: m.width,
                            logical_h: m.height,
                            pixel_w: (m.width as u32) & !1,
                            pixel_h: (m.height as u32) & !1,
                        });
                    }
                }
                free_mons(mons);
            }
        }
        if out.is_empty() {
            let w = (x11.display_width)(dpy, screen).max(640);
            let h = (x11.display_height)(dpy, screen).max(480);
            out.push(LinuxDisplayInfo {
                index: 0,
                name: "X11-1".into(),
                x: 0,
                y: 0,
                logical_w: w,
                logical_h: h,
                pixel_w: (w as u32) & !1,
                pixel_h: (h as u32) & !1,
            });
        }
        (x11.close_display)(dpy);
        Some(out)
    }
}

pub fn list_displays() -> Vec<LinuxDisplayInfo> {
    if let Some(niri) = list_niri_displays() {
        return niri;
    }
    if let Ok(wl) = probe_wayland_outputs() {
        if !wl.is_empty() {
            return wl;
        }
    }
    if let Some(x11) = list_x11_displays() {
        return x11;
    }
    vec![LinuxDisplayInfo {
        index: 0,
        name: "DISPLAY-1".into(),
        x: 0,
        y: 0,
        logical_w: 1920,
        logical_h: 1080,
        pixel_w: 1920,
        pixel_h: 1080,
    }]
}

pub fn monitor_count() -> u8 {
    list_displays().len().clamp(1, u8::MAX as usize) as u8
}

pub fn primary_dimensions() -> (u32, u32) {
    list_displays()
        .first()
        .map(|d| (d.pixel_w, d.pixel_h))
        .unwrap_or((1920, 1080))
}

pub fn find_monitor_index_by_name(name: &str) -> Option<u32> {
    list_displays()
        .into_iter()
        .find(|d| d.name.eq_ignore_ascii_case(name))
        .map(|d| d.index)
}

// ============================================================================
// Tier 1: Wayland Native `zwlr_screencopy_manager_v1` (Arch Linux + Niri / Sway / Hyprland)
// ============================================================================

struct WlOutputRecord {
    global_name: u32,
    output: wl_output::WlOutput,
    xdg_output: Option<zxdg_output_v1::ZxdgOutputV1>,
    name: String,
    x: i32,
    y: i32,
    logical_w: i32,
    logical_h: i32,
    pixel_w: u32,
    pixel_h: u32,
}

struct ShmMemBuf {
    fd: OwnedFd,
    ptr: *mut u8,
    len: usize,
    width: u32,
    height: u32,
    stride: u32,
    format: wl_shm::Format,
    pool: wl_shm_pool::WlShmPool,
    buffer: wl_buffer::WlBuffer,
}

unsafe impl Send for ShmMemBuf {}

impl Drop for ShmMemBuf {
    fn drop(&mut self) {
        self.buffer.destroy();
        self.pool.destroy();
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut c_void, self.len);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

struct WlrState {
    shm: Option<wl_shm::WlShm>,
    xdg_mgr: Option<zxdg_output_manager_v1::ZxdgOutputManagerV1>,
    screencopy_mgr: Option<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1>,
    outputs: Vec<WlOutputRecord>,
    shm_buf: Option<ShmMemBuf>,
    frame_copied: bool,
    frame_ready: bool,
    frame_failed: bool,
    frame_y_invert: bool,
}

impl WlrState {
    fn ensure_shm_buffer(
        &mut self,
        qh: &QueueHandle<Self>,
        format: wl_shm::Format,
        width: u32,
        height: u32,
        stride: u32,
    ) -> bool {
        if let Some(ref b) = self.shm_buf {
            if b.width == width && b.height == height && b.stride == stride && b.format == format {
                return true;
            }
        }
        self.shm_buf = None;
        let Some(ref shm) = self.shm else {
            return false;
        };
        let len = (stride as usize).saturating_mul(height as usize);
        if len == 0 {
            return false;
        }
        unsafe {
            let raw_fd = libc::memfd_create(
                b"aether-wl-cap\0".as_ptr() as *const c_char,
                libc::MFD_CLOEXEC,
            );
            if raw_fd < 0 {
                return false;
            }
            let fd = OwnedFd::from_raw_fd(raw_fd);
            if libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) != 0 {
                return false;
            }
            let mapped = libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            );
            if mapped == libc::MAP_FAILED || mapped.is_null() {
                return false;
            }
            let pool = shm.create_pool(fd.as_fd(), len as i32, qh, ());
            let buffer = pool.create_buffer(
                0,
                width as i32,
                height as i32,
                stride as i32,
                format,
                qh,
                (),
            );
            self.shm_buf = Some(ShmMemBuf {
                fd,
                ptr: mapped as *mut u8,
                len,
                width,
                height,
                stride,
                format,
                pool,
                buffer,
            });
            true
        }
    }
}

delegate_noop!(WlrState: ignore wl_shm::WlShm);
delegate_noop!(WlrState: ignore wl_shm_pool::WlShmPool);
delegate_noop!(WlrState: ignore wl_buffer::WlBuffer);
delegate_noop!(WlrState: ignore zxdg_output_manager_v1::ZxdgOutputManagerV1);
delegate_noop!(WlrState: ignore zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1);

impl Dispatch<wl_registry::WlRegistry, ()> for WlrState {
    fn event(
        state: &mut Self,
        reg: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            match interface.as_str() {
                "wl_shm" => {
                    state.shm = Some(reg.bind::<wl_shm::WlShm, _, _>(name, version.min(1), qh, ()));
                }
                "zxdg_output_manager_v1" => {
                    state.xdg_mgr = Some(reg.bind::<zxdg_output_manager_v1::ZxdgOutputManagerV1, _, _>(
                        name,
                        version.min(3),
                        qh,
                        (),
                    ));
                }
                "zwlr_screencopy_manager_v1" => {
                    state.screencopy_mgr = Some(
                        reg.bind::<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1, _, _>(
                            name,
                            version.min(3),
                            qh,
                            (),
                        ),
                    );
                }
                "wl_output" => {
                    let out = reg.bind::<wl_output::WlOutput, _, _>(name, version.min(4), qh, name);
                    let idx = state.outputs.len();
                    state.outputs.push(WlOutputRecord {
                        global_name: name,
                        output: out,
                        xdg_output: None,
                        name: format!("WL-{}", idx + 1),
                        x: 0,
                        y: 0,
                        logical_w: 1920,
                        logical_h: 1080,
                        pixel_w: 1920,
                        pixel_h: 1080,
                    });
                }
                _ => {}
            }
        }
    }
}

impl Dispatch<wl_output::WlOutput, u32> for WlrState {
    fn event(
        state: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        global_name: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let Some(rec) = state
            .outputs
            .iter_mut()
            .find(|o| o.global_name == *global_name)
        else {
            return;
        };
        match event {
            wl_output::Event::Mode {
                flags,
                width,
                height,
                ..
            } => {
                let is_current = matches!(flags, WEnum::Value(f) if f.contains(wl_output::Mode::Current));
                if is_current && width > 0 && height > 0 {
                    rec.pixel_w = (width as u32) & !1;
                    rec.pixel_h = (height as u32) & !1;
                    if rec.logical_w == 1920 && rec.logical_h == 1080 {
                        rec.logical_w = width;
                        rec.logical_h = height;
                    }
                }
            }
            wl_output::Event::Name { name } => {
                if !name.is_empty() {
                    rec.name = name;
                }
            }
            wl_output::Event::Geometry { x, y, .. } => {
                rec.x = x;
                rec.y = y;
            }
            _ => {}
        }
    }
}

impl Dispatch<zxdg_output_v1::ZxdgOutputV1, u32> for WlrState {
    fn event(
        state: &mut Self,
        _: &zxdg_output_v1::ZxdgOutputV1,
        event: zxdg_output_v1::Event,
        global_name: &u32,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let Some(rec) = state
            .outputs
            .iter_mut()
            .find(|o| o.global_name == *global_name)
        else {
            return;
        };
        match event {
            zxdg_output_v1::Event::LogicalPosition { x, y } => {
                rec.x = x;
                rec.y = y;
            }
            zxdg_output_v1::Event::LogicalSize { width, height } => {
                if width > 0 && height > 0 {
                    rec.logical_w = width;
                    rec.logical_h = height;
                }
            }
            zxdg_output_v1::Event::Name { name } => {
                if !name.is_empty() {
                    rec.name = name;
                }
            }
            _ => {}
        }
    }
}

impl Dispatch<zwlr_screencopy_frame_v1::ZwlrScreencopyFrameV1, ()> for WlrState {
    fn event(
        state: &mut Self,
        frame: &zwlr_screencopy_frame_v1::ZwlrScreencopyFrameV1,
        event: zwlr_screencopy_frame_v1::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_screencopy_frame_v1::Event::Buffer {
                format,
                width,
                height,
                stride,
            } => {
                if state.frame_copied {
                    return;
                }
                if let WEnum::Value(fmt) = format {
                    if matches!(
                        fmt,
                        wl_shm::Format::Argb8888
                            | wl_shm::Format::Xrgb8888
                            | wl_shm::Format::Abgr8888
                            | wl_shm::Format::Xbgr8888
                    ) {
                        if state.ensure_shm_buffer(qh, fmt, width, height, stride) {
                            if let Some(ref buf) = state.shm_buf {
                                frame.copy(&buf.buffer);
                                state.frame_copied = true;
                            }
                        }
                    }
                }
            }
            zwlr_screencopy_frame_v1::Event::Flags { flags } => {
                if let WEnum::Value(f) = flags {
                    state.frame_y_invert =
                        f.contains(zwlr_screencopy_frame_v1::Flags::YInvert);
                }
            }
            zwlr_screencopy_frame_v1::Event::Ready { .. } => {
                state.frame_ready = true;
            }
            zwlr_screencopy_frame_v1::Event::Failed => {
                state.frame_failed = true;
            }
            _ => {}
        }
    }
}

fn connect_wlr_state() -> anyhow::Result<(Connection, EventQueue<WlrState>, WlrState)> {
    let conn = Connection::connect_to_env().context("connect Wayland display")?;
    let mut queue = conn.new_event_queue();
    let qh = queue.handle();
    let display = conn.display();
    let mut state = WlrState {
        shm: None,
        xdg_mgr: None,
        screencopy_mgr: None,
        outputs: Vec::new(),
        shm_buf: None,
        frame_copied: false,
        frame_ready: false,
        frame_failed: false,
        frame_y_invert: false,
    };
    let _reg = display.get_registry(&qh, ());
    queue.roundtrip(&mut state)?;
    if let Some(ref xdg) = state.xdg_mgr {
        for o in &mut state.outputs {
            o.xdg_output = Some(xdg.get_xdg_output(&o.output, &qh, o.global_name));
        }
    }
    queue.roundtrip(&mut state)?;
    state.outputs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((conn, queue, state))
}

fn probe_wayland_outputs() -> anyhow::Result<Vec<LinuxDisplayInfo>> {
    let (_conn, _queue, state) = connect_wlr_state()?;
    Ok(state
        .outputs
        .iter()
        .enumerate()
        .map(|(idx, o)| LinuxDisplayInfo {
            index: idx as u32,
            name: o.name.clone(),
            x: o.x,
            y: o.y,
            logical_w: o.logical_w.max(1),
            logical_h: o.logical_h.max(1),
            pixel_w: o.pixel_w.max(2) & !1,
            pixel_h: o.pixel_h.max(2) & !1,
        })
        .collect())
}

struct WlrCapturer {
    _conn: Connection,
    queue: EventQueue<WlrState>,
    state: WlrState,
    active_index: usize,
    started_at: Instant,
    last_frame_hash: u64,
    last_emit_at: Instant,
}

impl WlrCapturer {
    fn open(monitor_index: u32, preferred_name: Option<&str>) -> anyhow::Result<Self> {
        let (conn, queue, state) = connect_wlr_state()?;
        if state.screencopy_mgr.is_none() || state.shm.is_none() {
            anyhow::bail!("compositor does not advertise zwlr_screencopy_manager_v1");
        }
        if state.outputs.is_empty() {
            anyhow::bail!("no Wayland wl_output found");
        }
        let active_index = preferred_name
            .and_then(|n| state.outputs.iter().position(|o| o.name.eq_ignore_ascii_case(n)))
            .unwrap_or_else(|| (monitor_index as usize).min(state.outputs.len() - 1));
        tracing::info!(
            "Linux Wayland wlr-screencopy active on {} ({}x{})",
            state.outputs[active_index].name,
            state.outputs[active_index].pixel_w,
            state.outputs[active_index].pixel_h
        );
        Ok(Self {
            _conn: conn,
            queue,
            state,
            active_index,
            started_at: Instant::now(),
            last_frame_hash: 0,
            last_emit_at: Instant::now() - Duration::from_secs(1),
        })
    }

    fn info(&self) -> LinuxDisplayInfo {
        let o = &self.state.outputs[self.active_index];
        LinuxDisplayInfo {
            index: self.active_index as u32,
            name: o.name.clone(),
            x: o.x,
            y: o.y,
            logical_w: o.logical_w.max(1),
            logical_h: o.logical_h.max(1),
            pixel_w: o.pixel_w.max(2) & !1,
            pixel_h: o.pixel_h.max(2) & !1,
        }
    }

    fn switch_index(&mut self, index: u32) -> anyhow::Result<()> {
        if !self.state.outputs.is_empty() {
            self.active_index = (index as usize).min(self.state.outputs.len() - 1);
            self.last_frame_hash = 0;
        }
        Ok(())
    }

    fn switch_name(&mut self, name: &str) -> anyhow::Result<()> {
        if let Some(pos) = self
            .state
            .outputs
            .iter()
            .position(|o| o.name.eq_ignore_ascii_case(name))
        {
            self.active_index = pos;
            self.last_frame_hash = 0;
        }
        Ok(())
    }

    fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        let qh = self.queue.handle();
        let Some(ref mgr) = self.state.screencopy_mgr else {
            anyhow::bail!("zwlr_screencopy_manager_v1 missing");
        };
        let out_obj = self.state.outputs[self.active_index].output.clone();
        self.state.frame_copied = false;
        self.state.frame_ready = false;
        self.state.frame_failed = false;
        self.state.frame_y_invert = false;

        // overlay_cursor = 0 so the Viewer renders its crisp 0ms native cursor with zero double cursor!
        let frame_obj = mgr.capture_output(0, &out_obj, &qh, ());
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms.max(20)));
        while !self.state.frame_ready && !self.state.frame_failed {
            self.queue.roundtrip(&mut self.state)?;
            if Instant::now() >= deadline {
                break;
            }
        }
        frame_obj.destroy();

        if !self.state.frame_ready || self.state.frame_failed {
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        }
        let Some(ref buf) = self.state.shm_buf else {
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        };

        let w = buf.width as usize;
        let h = buf.height as usize;
        let stride = buf.stride as usize;
        let row_bytes = w * 4;
        let swap_rb = matches!(
            buf.format,
            wl_shm::Format::Abgr8888 | wl_shm::Format::Xbgr8888
        );
        let y_inv = self.state.frame_y_invert;

        let mut bgra = vec![0u8; row_bytes * h];
        let mut quick_hash: u64 = 0x9E37_79B9_7F4A_7C15;
        unsafe {
            for dst_row in 0..h {
                let src_row = if y_inv { h - 1 - dst_row } else { dst_row };
                let src = std::slice::from_raw_parts(buf.ptr.add(src_row * stride), row_bytes);
                let dst = &mut bgra[dst_row * row_bytes..(dst_row + 1) * row_bytes];
                if swap_rb {
                    for px in 0..w {
                        let o = px * 4;
                        dst[o] = src[o + 2];
                        dst[o + 1] = src[o + 1];
                        dst[o + 2] = src[o];
                        dst[o + 3] = 255;
                    }
                } else {
                    dst.copy_from_slice(src);
                }
                // Strided 32-row content hash to detect static desktop frames cleanly.
                if dst_row % 16 == 0 {
                    for chunk in dst.chunks_exact(64) {
                        let v = u64::from_le_bytes([
                            chunk[0], chunk[1], chunk[2], chunk[3], chunk[32], chunk[33],
                            chunk[34], chunk[35],
                        ]);
                        quick_hash = quick_hash.rotate_left(7) ^ v;
                    }
                }
            }
        }

        if quick_hash == self.last_frame_hash
            && self.last_emit_at.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(8));
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        }
        self.last_frame_hash = quick_hash;
        self.last_emit_at = Instant::now();
        self.state.outputs[self.active_index].pixel_w = buf.width;
        self.state.outputs[self.active_index].pixel_h = buf.height;

        Ok(CaptureTick {
            frame: Some(CapturedDesktopFrame {
                width: buf.width,
                height: buf.height,
                stride: row_bytes,
                bgra_bytes: Bytes::from(bgra),
                captured_at: Instant::now(),
                timestamp_us: self.started_at.elapsed().as_micros() as u64,
                dirty_area_permille: 1000,
            }),
            cursor: None,
        })
    }
}

// ============================================================================
// Tier 2: xdg-desktop-portal ScreenCast + PipeWire via runtime GStreamer `pipewiresrc`
// (Ubuntu GNOME / KDE Wayland universal path with `persist_mode = 2` restore_token)
// ============================================================================

fn portal_restore_token_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join("aetherdesk").join("screencast_restore_token.txt")
}

struct GstPipewireApi {
    _gst: *mut c_void,
    _app: *mut c_void,
    gst_init_check: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char, *mut *mut c_void) -> c_int,
    gst_parse_launch: unsafe extern "C" fn(*const c_char, *mut *mut c_void) -> *mut c_void,
    gst_bin_get_by_name: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,
    gst_element_set_state: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    gst_app_sink_try_pull_sample: unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void,
    gst_sample_get_buffer: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gst_sample_get_caps: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gst_caps_get_structure: unsafe extern "C" fn(*mut c_void, c_uint) -> *mut c_void,
    gst_structure_get_int: unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_int) -> c_int,
    gst_buffer_get_size: unsafe extern "C" fn(*mut c_void) -> usize,
    gst_buffer_extract: unsafe extern "C" fn(*mut c_void, usize, *mut c_void, usize) -> usize,
    gst_object_unref: unsafe extern "C" fn(*mut c_void),
    gst_mini_object_unref: unsafe extern "C" fn(*mut c_void),
}

unsafe impl Send for GstPipewireApi {}
unsafe impl Sync for GstPipewireApi {}

impl GstPipewireApi {
    fn load() -> Option<&'static Self> {
        static API: OnceLock<Option<GstPipewireApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let gst = libc::dlopen(
                b"libgstreamer-1.0.so.0\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_GLOBAL,
            );
            let app = libc::dlopen(
                b"libgstapp-1.0.so.0\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if gst.is_null() || app.is_null() {
                return None;
            }
            macro_rules! sym {
                ($lib:expr, $n:literal) => {{
                    let p = libc::dlsym($lib, concat!($n, "\0").as_ptr() as *const c_char);
                    if p.is_null() {
                        return None;
                    }
                    std::mem::transmute(p)
                }};
            }
            let init: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char, *mut *mut c_void) -> c_int =
                sym!(gst, "gst_init_check");
            let mut err: *mut c_void = ptr::null_mut();
            if init(ptr::null_mut(), ptr::null_mut(), &mut err) == 0 {
                return None;
            }
            Some(GstPipewireApi {
                _gst: gst,
                _app: app,
                gst_init_check: init,
                gst_parse_launch: sym!(gst, "gst_parse_launch"),
                gst_bin_get_by_name: sym!(gst, "gst_bin_get_by_name"),
                gst_element_set_state: sym!(gst, "gst_element_set_state"),
                gst_app_sink_try_pull_sample: sym!(app, "gst_app_sink_try_pull_sample"),
                gst_sample_get_buffer: sym!(gst, "gst_sample_get_buffer"),
                gst_sample_get_caps: sym!(gst, "gst_sample_get_caps"),
                gst_caps_get_structure: sym!(gst, "gst_caps_get_structure"),
                gst_structure_get_int: sym!(gst, "gst_structure_get_int"),
                gst_buffer_get_size: sym!(gst, "gst_buffer_get_size"),
                gst_buffer_extract: sym!(gst, "gst_buffer_extract"),
                gst_object_unref: sym!(gst, "gst_object_unref"),
                gst_mini_object_unref: sym!(gst, "gst_mini_object_unref"),
            })
        })
        .as_ref()
    }
}

struct PortalPipewireCapturer {
    api: &'static GstPipewireApi,
    _pw_fd: OwnedFd,
    pipeline: *mut c_void,
    appsink: *mut c_void,
    width: u32,
    height: u32,
    started_at: Instant,
}

unsafe impl Send for PortalPipewireCapturer {}

impl Drop for PortalPipewireCapturer {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.api.gst_element_set_state)(self.pipeline, 1); // GST_STATE_NULL
            (self.api.gst_object_unref)(self.appsink);
            (self.api.gst_object_unref)(self.pipeline);
        }
    }
}

impl PortalPipewireCapturer {
    fn open() -> anyhow::Result<Self> {
        let api = GstPipewireApi::load()
            .context("GStreamer 1.0 (`libgstreamer-1.0.so.0` + `gst-plugin-pipewire`) not installed")?;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("create tokio runtime for ScreenCast portal")?;

        let (pw_fd, node_id, dims) = rt.block_on(Self::negotiate_portal_screencast())?;
        let raw_fd = pw_fd.as_raw_fd();
        let desc = format!(
            "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true keepalive-time=1000 ! videorate drop-only=true max-rate=60 ! videoconvert ! video/x-raw,format=BGRA ! appsink name=sink max-buffers=1 drop=true sync=false"
        );
        let c_desc = CString::new(desc.as_str())?;
        unsafe {
            let mut err: *mut c_void = ptr::null_mut();
            let pipeline = (api.gst_parse_launch)(c_desc.as_ptr(), &mut err);
            if pipeline.is_null() {
                anyhow::bail!("GStreamer failed to launch pipewiresrc pipeline ({desc})");
            }
            let appsink = (api.gst_bin_get_by_name)(pipeline, b"sink\0".as_ptr() as *const c_char);
            if appsink.is_null() {
                (api.gst_object_unref)(pipeline);
                anyhow::bail!("pipewiresrc appsink missing");
            }
            if (api.gst_element_set_state)(pipeline, 4) == 0 {
                (api.gst_object_unref)(appsink);
                (api.gst_object_unref)(pipeline);
                anyhow::bail!("pipewiresrc pipeline failed to enter PLAYING");
            }
            tracing::info!(
                "Linux Wayland ScreenCast Portal + PipeWire active (node_id={node_id}, {}x{})",
                dims.0,
                dims.1
            );
            Ok(Self {
                api,
                _pw_fd: pw_fd,
                pipeline,
                appsink,
                width: dims.0,
                height: dims.1,
                started_at: Instant::now(),
            })
        }
    }

    async fn negotiate_portal_screencast() -> anyhow::Result<(OwnedFd, u32, (u32, u32))> {
        use futures_util_shim::call_portal_request;
        use zbus::zvariant::{OwnedFd as ZOwnedFd, OwnedObjectPath, Value};

        let conn = zbus::Connection::session()
            .await
            .context("connect session D-Bus for ScreenCast portal")?;
        let proxy = zbus::Proxy::new(
            &conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.ScreenCast",
        )
        .await
        .context("open org.freedesktop.portal.ScreenCast proxy")?;

        let pid = std::process::id();
        let sess_tok = format!("aether_sc_sess_{pid}");

        // 1. CreateSession (pre-subscribe to Request::Response before invoking method)
        let tok1 = format!("aether_sc_c_{pid}");
        let mut opts1: HashMap<&str, Value<'_>> = HashMap::new();
        opts1.insert("handle_token", Value::from(tok1.as_str()));
        opts1.insert("session_handle_token", Value::from(sess_tok));
        let (code1, res1) = call_portal_request(&conn, &proxy, &tok1, "CreateSession", &(opts1,)).await?;
        if code1 != 0 {
            anyhow::bail!("ScreenCast CreateSession rejected (code={code1})");
        }
        let session_handle_str: String = res1
            .get("session_handle")
            .and_then(|v| match &**v {
                Value::Str(s) => Some(s.to_string()),
                Value::ObjectPath(p) => Some(p.to_string()),
                _ => None,
            })
            .context("missing session_handle from CreateSession")?;
        let session_path = OwnedObjectPath::try_from(session_handle_str)?;

        // 2. SelectSources (monitor = 1, cursor_mode = 1 Hidden, persist_mode = 2 with saved restore_token)
        let saved_token = std::fs::read_to_string(portal_restore_token_path())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let tok2 = format!("aether_sc_s_{pid}");
        let mut opts2: HashMap<&str, Value<'_>> = HashMap::new();
        opts2.insert("handle_token", Value::from(tok2.as_str()));
        opts2.insert("types", Value::from(1u32));
        opts2.insert("multiple", Value::from(false));
        opts2.insert("cursor_mode", Value::from(1u32));
        opts2.insert("persist_mode", Value::from(2u32));
        if let Some(ref tok) = saved_token {
            opts2.insert("restore_token", Value::from(tok.as_str()));
        }
        let (code2, _) =
            call_portal_request(&conn, &proxy, &tok2, "SelectSources", &(&session_path, opts2))
                .await?;
        if code2 != 0 {
            anyhow::bail!("ScreenCast SelectSources rejected (code={code2})");
        }

        // 3. Start
        let tok3 = format!("aether_sc_st_{pid}");
        let mut opts3: HashMap<&str, Value<'_>> = HashMap::new();
        opts3.insert("handle_token", Value::from(tok3.as_str()));
        let (code3, res3) =
            call_portal_request(&conn, &proxy, &tok3, "Start", &(&session_path, "", opts3)).await?;
        if code3 != 0 {
            anyhow::bail!("ScreenCast Start cancelled or rejected (code={code3})");
        }

        if let Some(tok) = res3
            .get("restore_token")
            .and_then(|v| match &**v {
                Value::Str(s) => Some(s.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
        {
            let p = portal_restore_token_path();
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(p, tok);
        }

        let streams_val = res3
            .get("streams")
            .context("ScreenCast Start returned no streams")?;
        let mut parsed_stream: Option<(u32, (u32, u32))> = None;
        if let Value::Array(arr) = &**streams_val {
            for item in arr.inner() {
                if let Value::Structure(st) = item {
                    let fields = st.fields();
                    if let Some(Value::U32(node_id)) = fields.first() {
                        let mut dims = (1920u32, 1080u32);
                        if let Some(Value::Dict(dict)) = fields.get(1) {
                            for (k, v) in dict.iter() {
                                if matches!(k, Value::Str(ks) if ks.as_str() == "size") {
                                    let inner_v = match v {
                                        Value::Value(b) => &**b,
                                        other => other,
                                    };
                                    if let Value::Structure(sz) = inner_v {
                                        let sf = sz.fields();
                                        if let (Some(Value::I32(w)), Some(Value::I32(h))) =
                                            (sf.first(), sf.get(1))
                                        {
                                            dims = ((*w).max(2) as u32 & !1, (*h).max(2) as u32 & !1);
                                        }
                                    }
                                }
                            }
                        }
                        parsed_stream = Some((*node_id, dims));
                        break;
                    }
                }
            }
        }
        let (node_id, dims) = parsed_stream.context("ScreenCast returned empty or unparseable stream list")?;

        // 4. OpenPipeWireRemote
        let empty_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let zfd: ZOwnedFd = proxy
            .call("OpenPipeWireRemote", &(&session_path, empty_opts))
            .await?;
        let owned_fd: OwnedFd = zfd.into();
        Ok((owned_fd, node_id, dims))
    }

    fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        unsafe {
            let sample = (self.api.gst_app_sink_try_pull_sample)(
                self.appsink,
                u64::from(timeout_ms.clamp(1, 50)) * 1_000_000,
            );
            if sample.is_null() {
                return Ok(CaptureTick {
                    frame: None,
                    cursor: None,
                });
            }
            let caps = (self.api.gst_sample_get_caps)(sample);
            if !caps.is_null() {
                let s = (self.api.gst_caps_get_structure)(caps, 0);
                if !s.is_null() {
                    let mut w: c_int = 0;
                    let mut h: c_int = 0;
                    if (self.api.gst_structure_get_int)(s, b"width\0".as_ptr() as *const c_char, &mut w)
                        != 0
                        && (self.api.gst_structure_get_int)(
                            s,
                            b"height\0".as_ptr() as *const c_char,
                            &mut h,
                        ) != 0
                        && w >= 2
                        && h >= 2
                    {
                        self.width = (w as u32) & !1;
                        self.height = (h as u32) & !1;
                    }
                }
            }
            let buf = (self.api.gst_sample_get_buffer)(sample);
            let need = (self.width as usize) * (self.height as usize) * 4;
            let frame_opt = if !buf.is_null() {
                let sz = (self.api.gst_buffer_get_size)(buf);
                if sz >= need && need > 0 {
                    let mut raw = vec![0u8; need];
                    (self.api.gst_buffer_extract)(buf, 0, raw.as_mut_ptr() as *mut c_void, need);
                    Some(CapturedDesktopFrame {
                        width: self.width,
                        height: self.height,
                        stride: (self.width as usize) * 4,
                        bgra_bytes: Bytes::from(raw),
                        captured_at: Instant::now(),
                        timestamp_us: self.started_at.elapsed().as_micros() as u64,
                        dirty_area_permille: 1000,
                    })
                } else {
                    None
                }
            } else {
                None
            };
            (self.api.gst_mini_object_unref)(sample);
            Ok(CaptureTick {
                frame: frame_opt,
                cursor: None,
            })
        }
    }
}

mod futures_util_shim {
    use anyhow::Context;
    use futures_util::StreamExt;
    use serde::Serialize;
    use std::collections::HashMap;
    use zbus::zvariant::{DynamicType, OwnedObjectPath, OwnedValue};

    pub async fn call_portal_request<B: Serialize + DynamicType>(
        conn: &zbus::Connection,
        portal_proxy: &zbus::Proxy<'_>,
        handle_token: &str,
        method: &str,
        body: &B,
    ) -> anyhow::Result<(u32, HashMap<String, OwnedValue>)> {
        let sender = conn
            .unique_name()
            .context("D-Bus session connection has no unique name")?
            .as_str()
            .trim_start_matches(':')
            .replace('.', "_");
        let predicted_path = format!("/org/freedesktop/portal/desktop/request/{sender}/{handle_token}");
        let req_proxy = zbus::Proxy::new(
            conn,
            "org.freedesktop.portal.Desktop",
            predicted_path.as_str(),
            "org.freedesktop.portal.Request",
        )
        .await?;
        let mut stream = req_proxy.receive_signal("Response").await?;
        let _actual_path: OwnedObjectPath = portal_proxy.call(method, body).await?;
        let msg = tokio::time::timeout(std::time::Duration::from_secs(60), stream.next())
            .await
            .context("timed out waiting for xdg-desktop-portal user confirmation")?
            .context("portal Response signal stream ended unexpectedly")?;
        let parsed: (u32, HashMap<String, OwnedValue>) = msg.body().deserialize()?;
        Ok(parsed)
    }
}

// ============================================================================
// Tier 3: X11 Capture (`libX11.so.6` + `libXrandr.so.2` + `libXfixes.so.3`)
// ============================================================================

#[repr(C)]
struct XRRMonitorInfo {
    name: c_ulong,
    primary: c_int,
    automatic: c_int,
    noutput: c_int,
    x: c_int,
    y: c_int,
    width: c_int,
    height: c_int,
    mwidth: c_int,
    mheight: c_int,
    outputs: *mut c_ulong,
}

#[repr(C)]
struct XImage {
    width: c_int,
    height: c_int,
    xoffset: c_int,
    format: c_int,
    data: *mut c_char,
    byte_order: c_int,
    bitmap_unit: c_int,
    bitmap_bit_order: c_int,
    bitmap_pad: c_int,
    depth: c_int,
    bytes_per_line: c_int,
    bits_per_pixel: c_int,
    red_mask: c_ulong,
    green_mask: c_ulong,
    blue_mask: c_ulong,
    obdata: *mut c_char,
    f_create_image: *mut c_void,
    f_destroy_image: Option<unsafe extern "C" fn(*mut XImage) -> c_int>,
}

#[repr(C)]
struct XFixesCursorImage {
    x: i16,
    y: i16,
    width: u16,
    height: u16,
    xhot: u16,
    yhot: u16,
    cursor_serial: c_ulong,
    pixels: *mut c_ulong,
}

struct X11Api {
    _x11: *mut c_void,
    _xrr: *mut c_void,
    _xfixes: *mut c_void,
    open_display: unsafe extern "C" fn(*const c_char) -> *mut c_void,
    close_display: unsafe extern "C" fn(*mut c_void) -> c_int,
    default_screen: unsafe extern "C" fn(*mut c_void) -> c_int,
    root_window: unsafe extern "C" fn(*mut c_void, c_int) -> c_ulong,
    display_width: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    display_height: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    get_image: unsafe extern "C" fn(
        *mut c_void,
        c_ulong,
        c_int,
        c_int,
        c_uint,
        c_uint,
        c_ulong,
        c_int,
    ) -> *mut XImage,
    x_free: unsafe extern "C" fn(*mut c_void) -> c_int,
    xrr_get_monitors: Option<
        unsafe extern "C" fn(*mut c_void, c_ulong, c_int, *mut c_int) -> *mut XRRMonitorInfo,
    >,
    xrr_free_monitors: Option<unsafe extern "C" fn(*mut XRRMonitorInfo)>,
    xfixes_get_cursor: Option<unsafe extern "C" fn(*mut c_void) -> *mut XFixesCursorImage>,
}

unsafe impl Send for X11Api {}
unsafe impl Sync for X11Api {}

impl X11Api {
    fn load() -> Option<&'static Self> {
        static API: OnceLock<Option<X11Api>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let x11 = libc::dlopen(
                b"libX11.so.6\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if x11.is_null() {
                return None;
            }
            macro_rules! sym {
                ($lib:expr, $n:literal) => {{
                    let p = libc::dlsym($lib, concat!($n, "\0").as_ptr() as *const c_char);
                    if p.is_null() {
                        return None;
                    }
                    std::mem::transmute(p)
                }};
            }
            let xrr = libc::dlopen(
                b"libXrandr.so.2\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            let xfixes = libc::dlopen(
                b"libXfixes.so.3\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            let xrr_get_monitors = if !xrr.is_null() {
                let p = libc::dlsym(xrr, b"XRRGetMonitors\0".as_ptr() as *const c_char);
                if p.is_null() { None } else { Some(std::mem::transmute(p)) }
            } else {
                None
            };
            let xrr_free_monitors = if !xrr.is_null() {
                let p = libc::dlsym(xrr, b"XRRFreeMonitors\0".as_ptr() as *const c_char);
                if p.is_null() { None } else { Some(std::mem::transmute(p)) }
            } else {
                None
            };
            let xfixes_get_cursor = if !xfixes.is_null() {
                let p = libc::dlsym(xfixes, b"XFixesGetCursorImage\0".as_ptr() as *const c_char);
                if p.is_null() { None } else { Some(std::mem::transmute(p)) }
            } else {
                None
            };
            Some(X11Api {
                _x11: x11,
                _xrr: xrr,
                _xfixes: xfixes,
                open_display: sym!(x11, "XOpenDisplay"),
                close_display: sym!(x11, "XCloseDisplay"),
                default_screen: sym!(x11, "XDefaultScreen"),
                root_window: sym!(x11, "XRootWindow"),
                display_width: sym!(x11, "XDisplayWidth"),
                display_height: sym!(x11, "XDisplayHeight"),
                get_image: sym!(x11, "XGetImage"),
                x_free: sym!(x11, "XFree"),
                xrr_get_monitors,
                xrr_free_monitors,
                xfixes_get_cursor,
            })
        })
        .as_ref()
    }
}

struct X11Capturer {
    api: &'static X11Api,
    display: *mut c_void,
    root: c_ulong,
    monitors: Vec<LinuxDisplayInfo>,
    active_index: usize,
    started_at: Instant,
    last_cursor_serial: c_ulong,
    last_cursor_pos: Option<(i32, i32)>,
}

unsafe impl Send for X11Capturer {}

impl Drop for X11Capturer {
    fn drop(&mut self) {
        if !self.display.is_null() {
            unsafe {
                (self.api.close_display)(self.display);
            }
            self.display = ptr::null_mut();
        }
    }
}

impl X11Capturer {
    fn open(monitor_index: u32) -> anyhow::Result<Self> {
        let api = X11Api::load().context("libX11.so.6 unavailable")?;
        let monitors = list_x11_displays().context("X11 display unavailable")?;
        unsafe {
            let display = (api.open_display)(ptr::null());
            if display.is_null() {
                anyhow::bail!("XOpenDisplay returned NULL");
            }
            let screen = (api.default_screen)(display);
            let root = (api.root_window)(display, screen);
            let active_index = (monitor_index as usize).min(monitors.len().saturating_sub(1));
            tracing::info!(
                "Linux X11 capture active on {} ({}x{})",
                monitors[active_index].name,
                monitors[active_index].pixel_w,
                monitors[active_index].pixel_h
            );
            Ok(Self {
                api,
                display,
                root,
                monitors,
                active_index,
                started_at: Instant::now(),
                last_cursor_serial: 0,
                last_cursor_pos: None,
            })
        }
    }

    fn info(&self) -> LinuxDisplayInfo {
        self.monitors[self.active_index].clone()
    }

    fn poll_next(&mut self, _timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        let m = self.monitors[self.active_index].clone();
        let w = m.pixel_w;
        let h = m.pixel_h;
        unsafe {
            let img = (self.api.get_image)(
                self.display,
                self.root,
                m.x,
                m.y,
                w,
                h,
                c_ulong::MAX,
                2, // ZPixmap
            );
            let frame = if !img.is_null() {
                let bpl = (*img).bytes_per_line as usize;
                let bpp = (*img).bits_per_pixel;
                let row_bytes = (w as usize) * 4;
                let out = if bpp == 32 && !(*img).data.is_null() && bpl >= row_bytes {
                    let mut bgra = vec![0u8; row_bytes * (h as usize)];
                    for r in 0..(h as usize) {
                        ptr::copy_nonoverlapping(
                            ((*img).data as *const u8).add(r * bpl),
                            bgra.as_mut_ptr().add(r * row_bytes),
                            row_bytes,
                        );
                    }
                    Some(CapturedDesktopFrame {
                        width: w,
                        height: h,
                        stride: row_bytes,
                        bgra_bytes: Bytes::from(bgra),
                        captured_at: Instant::now(),
                        timestamp_us: self.started_at.elapsed().as_micros() as u64,
                        dirty_area_permille: 1000,
                    })
                } else {
                    None
                };
                if let Some(destroy) = (*img).f_destroy_image {
                    let _ = destroy(img);
                }
                out
            } else {
                None
            };

            let cursor = self.sample_xfixes_cursor(&m);
            Ok(CaptureTick { frame, cursor })
        }
    }

    unsafe fn sample_xfixes_cursor(&mut self, m: &LinuxDisplayInfo) -> Option<CursorUpdate> {
        let get_cur = self.api.xfixes_get_cursor?;
        let cur = get_cur(self.display);
        if cur.is_null() {
            return None;
        }
        let cx = i32::from((*cur).x) - m.x;
        let cy = i32::from((*cur).y) - m.y;
        let visible = cx >= 0 && cy >= 0 && cx < m.logical_w && cy < m.logical_h;
        let serial = (*cur).cursor_serial;
        let shape = if serial != self.last_cursor_serial
            && (*cur).width > 0
            && (*cur).height > 0
            && !(*cur).pixels.is_null()
        {
            self.last_cursor_serial = serial;
            let cw = usize::from((*cur).width);
            let ch = usize::from((*cur).height);
            let raw = std::slice::from_raw_parts((*cur).pixels, cw * ch);
            let mut rgba = Vec::with_capacity(cw * ch * 4);
            for &argb in raw {
                let p = argb as u32;
                let a = ((p >> 24) & 0xFF) as u8;
                let r = ((p >> 16) & 0xFF) as u8;
                let g = ((p >> 8) & 0xFF) as u8;
                let b = (p & 0xFF) as u8;
                rgba.extend_from_slice(&[r, g, b, a]);
            }
            let shape_hash = *blake3::hash(&rgba).as_bytes();
            Some(CursorShapeData {
                shape_hash,
                hotspot_x: (*cur).xhot,
                hotspot_y: (*cur).yhot,
                width: (*cur).width,
                height: (*cur).height,
                rgba_pixels: rgba,
            })
        } else {
            None
        };
        let _ = (self.api.x_free)(cur as *mut c_void);

        if shape.is_none() && self.last_cursor_pos == Some((cx, cy)) {
            return None;
        }
        self.last_cursor_pos = Some((cx, cy));
        Some(CursorUpdate {
            x: cx.clamp(0, m.pixel_w.saturating_sub(1) as i32),
            y: cy.clamp(0, m.pixel_h.saturating_sub(1) as i32),
            visible,
            shape,
        })
    }
}

// ============================================================================
// Unified LinuxCapturer Dispatcher
// ============================================================================

enum LinuxCaptureBackend {
    Wlr(WlrCapturer),
    Portal(PortalPipewireCapturer),
    X11(X11Capturer),
}

pub struct LinuxCapturer {
    backend: LinuxCaptureBackend,
    reacquire_gen: u64,
    cached_name: String,
    cached_dims: (u32, u32),
    cached_rect: (i32, i32, i32, i32),
    cached_index: u32,
}

impl LinuxCapturer {
    pub fn open_monitor(monitor_index: u32) -> anyhow::Result<Self> {
        Self::open_internal(monitor_index, None)
    }

    pub fn open_device(device_name: &str) -> anyhow::Result<Self> {
        Self::open_internal(0, Some(device_name))
    }

    fn open_internal(monitor_index: u32, preferred_name: Option<&str>) -> anyhow::Result<Self> {
        let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var_os("NIRI_SOCKET").is_some();

        // 1. Wayland wlr-screencopy (zero-popup native path for Arch Linux + Niri / Sway / Hyprland)
        if is_wayland {
            match WlrCapturer::open(monitor_index, preferred_name) {
                Ok(wlr) => {
                    let info = wlr.info();
                    return Ok(Self {
                        cached_name: info.name,
                        cached_dims: (info.pixel_w, info.pixel_h),
                        cached_rect: (
                            info.x,
                            info.y,
                            info.x + info.logical_w,
                            info.y + info.logical_h,
                        ),
                        cached_index: info.index,
                        backend: LinuxCaptureBackend::Wlr(wlr),
                        reacquire_gen: 1,
                    });
                }
                Err(err) => {
                    tracing::debug!("wlr-screencopy unavailable ({err:#}); trying ScreenCast Portal");
                }
            }

            // 2. Universal Wayland xdg-desktop-portal ScreenCast + PipeWire (Ubuntu GNOME / KDE)
            match PortalPipewireCapturer::open() {
                Ok(portal) => {
                    let dims = (portal.width, portal.height);
                    return Ok(Self {
                        cached_name: "PORTAL-PIPEWIRE".into(),
                        cached_dims: dims,
                        cached_rect: (0, 0, dims.0 as i32, dims.1 as i32),
                        cached_index: 0,
                        backend: LinuxCaptureBackend::Portal(portal),
                        reacquire_gen: 1,
                    });
                }
                Err(err) => {
                    tracing::warn!("Wayland ScreenCast Portal unavailable ({err:#}); trying X11 fallback");
                }
            }
        }

        // 3. X11 fallback (Ubuntu Xorg / Arch X11)
        let x11 = X11Capturer::open(monitor_index)
            .context("all Linux screen capture backends (wlr-screencopy, ScreenCast Portal, X11) failed")?;
        let info = x11.info();
        Ok(Self {
            cached_name: info.name,
            cached_dims: (info.pixel_w, info.pixel_h),
            cached_rect: (
                info.x,
                info.y,
                info.x + info.logical_w,
                info.y + info.logical_h,
            ),
            cached_index: info.index,
            backend: LinuxCaptureBackend::X11(x11),
            reacquire_gen: 1,
        })
    }

    pub fn dimensions(&self) -> (u32, u32) {
        self.cached_dims
    }

    pub fn device_name(&self) -> Option<&str> {
        Some(self.cached_name.as_str())
    }

    pub fn monitor_index(&self) -> u32 {
        self.cached_index
    }

    pub fn desktop_rect(&self) -> (i32, i32, i32, i32) {
        self.cached_rect
    }

    pub fn reacquire_generation(&self) -> u64 {
        self.reacquire_gen
    }

    pub fn switch_monitor_in_place(&mut self, monitor_index: u32) -> anyhow::Result<()> {
        match &mut self.backend {
            LinuxCaptureBackend::Wlr(wlr) => {
                wlr.switch_index(monitor_index)?;
                let info = wlr.info();
                self.cached_name = info.name;
                self.cached_dims = (info.pixel_w, info.pixel_h);
                self.cached_rect = (
                    info.x,
                    info.y,
                    info.x + info.logical_w,
                    info.y + info.logical_h,
                );
                self.cached_index = info.index;
                self.reacquire_gen = self.reacquire_gen.wrapping_add(1);
            }
            LinuxCaptureBackend::X11(x11) => {
                if !x11.monitors.is_empty() {
                    x11.active_index = (monitor_index as usize).min(x11.monitors.len() - 1);
                    let info = x11.info();
                    self.cached_name = info.name;
                    self.cached_dims = (info.pixel_w, info.pixel_h);
                    self.cached_rect = (
                        info.x,
                        info.y,
                        info.x + info.logical_w,
                        info.y + info.logical_h,
                    );
                    self.cached_index = info.index;
                    self.reacquire_gen = self.reacquire_gen.wrapping_add(1);
                }
            }
            LinuxCaptureBackend::Portal(_) => {}
        }
        Ok(())
    }

    pub fn switch_device_in_place(&mut self, device_name: &str) -> anyhow::Result<()> {
        if let LinuxCaptureBackend::Wlr(wlr) = &mut self.backend {
            wlr.switch_name(device_name)?;
            let info = wlr.info();
            self.cached_name = info.name;
            self.cached_dims = (info.pixel_w, info.pixel_h);
            self.cached_rect = (
                info.x,
                info.y,
                info.x + info.logical_w,
                info.y + info.logical_h,
            );
            self.cached_index = info.index;
            self.reacquire_gen = self.reacquire_gen.wrapping_add(1);
        }
        Ok(())
    }

    pub fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        let tick = match &mut self.backend {
            LinuxCaptureBackend::Wlr(wlr) => wlr.poll_next(timeout_ms)?,
            LinuxCaptureBackend::Portal(p) => p.poll_next(timeout_ms)?,
            LinuxCaptureBackend::X11(x) => x.poll_next(timeout_ms)?,
        };
        if let Some(ref f) = tick.frame {
            self.cached_dims = (f.width, f.height);
        }
        Ok(tick)
    }
}
