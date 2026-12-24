//! Native Linux screen capture for Arch Linux (Wayland + `niri` / wlroots), Ubuntu GNOME/KDE
//! Wayland (`xdg-desktop-portal` `ScreenCast` + PipeWire via runtime-`dlopen`ed GStreamer
//! `pipewiresrc`), and X11 (`libX11` + `libXrandr` + `libXfixes` cursor).

#![allow(non_camel_case_types, dead_code)]

use crate::dirty_area::{rects_area_permille, TileDirtyTracker};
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use wayland_client::protocol::{wl_buffer, wl_output, wl_registry, wl_shm, wl_shm_pool};
use wayland_client::{delegate_noop, Connection, Dispatch, EventQueue, QueueHandle, WEnum};
use wayland_protocols::ext::image_capture_source::v1::client::{
    ext_image_capture_source_v1, ext_output_image_capture_source_manager_v1,
};
use wayland_protocols::ext::image_copy_capture::v1::client::{
    ext_image_copy_capture_frame_v1, ext_image_copy_capture_manager_v1,
    ext_image_copy_capture_session_v1,
};
use wayland_protocols::xdg::xdg_output::zv1::client::{zxdg_output_manager_v1, zxdg_output_v1};
use wayland_protocols_wlr::screencopy::v1::client::{
    zwlr_screencopy_frame_v1, zwlr_screencopy_manager_v1,
};

static PORTAL_REQ_SEQ: AtomicU64 = AtomicU64::new(1);
static PORTAL_CANCEL_UNTIL: OnceLock<std::sync::Mutex<Option<Instant>>> = OnceLock::new();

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

pub struct DisplayWakeGuard;

impl DisplayWakeGuard {
    pub fn activate() -> Self {
        pulse_display_wake();
        Self
    }
}

/// Wakes DPMS-sleeping Linux Wayland/X11 displays (`niri msg action power-on-monitors`,
/// `hyprctl dispatch dpms on`, `swaymsg 'output * power on'`, or `xset dpms force on`) so remote
/// connections immediately receive compositor frames without waiting for local physical input.
pub fn pulse_display_wake() {
    if std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty()) {
        let _ = Command::new("niri")
            .args(["msg", "action", "power-on-monitors"])
            .status();
        return;
    }
    if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some_and(|v| !v.is_empty()) {
        let _ = Command::new("hyprctl")
            .args(["dispatch", "dpms", "on"])
            .status();
        return;
    }
    if std::env::var_os("SWAYSOCK").is_some_and(|v| !v.is_empty()) {
        let _ = Command::new("swaymsg")
            .args(["output", "*", "power", "on"])
            .status();
        return;
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_none()
        && std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
    {
        let _ = Command::new("xset")
            .args(["dpms", "force", "on"])
            .status();
    }
}

fn current_linux_boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_active_vdd_names(raw: &str, live_boot_id: Option<&str>) -> Vec<String> {
    if let Some(recorded_boot) = raw.lines().find_map(|line| {
        let (k, v) = line.trim().split_once('=')?;
        let val = v.trim();
        (k.trim() == "boot_id" && !val.is_empty()).then_some(val)
    }) {
        if let Some(live) = live_boot_id.filter(|s| !s.is_empty()) {
            if recorded_boot != live {
                return Vec::new();
            }
        }
    }

    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |name: &str| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
    };

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("boot_id=") || t.starts_with("pid=") {
            continue;
        }
        if let Some(rest) = t.strip_prefix("drm:") {
            if let Some((_, conn)) = rest.split_once(':') {
                push_unique(conn);
            }
        } else if let Some(rest) = t.strip_prefix("vkms_cfg:") {
            if let Some((_, name)) = rest.split_once(':') {
                push_unique(name);
            }
        } else if let Some(rest) = t.strip_prefix("x11:") {
            if let Some((name, _)) = rest.split_once(':') {
                push_unique(name);
            }
        } else if let Some(name) = t
            .strip_prefix("vkms_mod:")
            .or_else(|| t.strip_prefix("niri:"))
            .or_else(|| t.strip_prefix("niri_off:"))
            .or_else(|| t.strip_prefix("hypr:"))
            .or_else(|| t.strip_prefix("sway:"))
            .or_else(|| t.strip_prefix("portal_vdd:"))
            .or_else(|| t.strip_prefix("name:"))
        {
            push_unique(name);
        }
    }
    out
}

fn load_active_vdd_names() -> Vec<String> {
    let mut candidates = Vec::with_capacity(2);
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
    {
        candidates.push(runtime_dir.join("aetherdesk").join("linux_active_vdd.txt"));
    }
    let data_base = std::env::var_os("XDG_DATA_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
        .unwrap_or_else(std::env::temp_dir);
    let legacy = data_base.join("aetherdesk").join("linux_active_vdd.txt");
    if !candidates.contains(&legacy) {
        candidates.push(legacy);
    }

    let live_boot = current_linux_boot_id();
    for path in candidates {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let names = parse_active_vdd_names(&raw, live_boot.as_deref());
            if !names.is_empty() {
                return names;
            }
        }
    }
    Vec::new()
}

fn is_virtual_display_name(name: &str, active_vdds: &[String]) -> bool {
    let l = name.to_ascii_lowercase();
    l.starts_with("aethervdd")
        || l.starts_with("headless-")
        || l.starts_with("virtual")
        || active_vdds.iter().any(|v| v.eq_ignore_ascii_case(name))
}

#[derive(Deserialize)]
struct NiriOutput {
    name: String,
    #[serde(default)]
    model: String,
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
    let active_vdds = load_active_vdd_names();
    // Strictly filter to outputs Niri actually enabled and mapped as a Wayland `wl_output`
    // (`current_mode.is_some() && logical.is_some()`). Never treat unmapped/failed DRM outputs
    // (such as a dead `vkms` `Virtual-1` on NVIDIA) or `off` monitors as capturable displays!
    let mut entries: Vec<NiriOutput> = map
        .into_values()
        .filter(|o| o.current_mode.is_some() && o.logical.is_some())
        .collect();
    // Keep physical outputs ahead of virtual outputs (matching `aether-vdd`) so Screen 1 always
    // stays index 0 when creating or deleting virtual Screen 2.
    entries.sort_by(|a, b| {
        let av = is_virtual_display_name(&a.name, &active_vdds)
            || a.model.trim().eq_ignore_ascii_case("AetherDesk");
        let bv = is_virtual_display_name(&b.name, &active_vdds)
            || b.model.trim().eq_ignore_ascii_case("AetherDesk");
        av.cmp(&bv).then_with(|| a.name.cmp(&b.name))
    });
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

/// Returns the real count of currently active Wayland/Niri/X11 displays (`0` when all physical
/// monitors are powered off or disconnected, without fabricating a fake fallback display).
pub fn active_output_count() -> u8 {
    if let Some(niri) = list_niri_displays() {
        return niri.len().min(u8::MAX as usize) as u8;
    }
    let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty());
    if is_wayland {
        return probe_wayland_outputs()
            .map(|wl| wl.len().min(u8::MAX as usize) as u8)
            .unwrap_or(0);
    }
    list_x11_displays()
        .map(|x| x.len().min(u8::MAX as usize) as u8)
        .unwrap_or(0)
}

pub fn list_displays() -> Vec<LinuxDisplayInfo> {
    if let Some(niri) = list_niri_displays() {
        if !niri.is_empty() {
            return niri;
        }
    }
    if let Ok(wl) = probe_wayland_outputs() {
        if !wl.is_empty() {
            return wl;
        }
    }
    let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("NIRI_SOCKET").is_some_and(|v| !v.is_empty());
    if !is_wayland {
        if let Some(x11) = list_x11_displays() {
            return x11;
        }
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
// Tier 1A & 1B: Native Wayland `ext-image-copy-capture-v1` (Arch Linux + Niri /
// COSMIC / wlroots 0.19+) and `zwlr_screencopy_manager_v1` (Sway / Hyprland)
// ============================================================================

fn shm_format_priority(fmt: wl_shm::Format) -> Option<u8> {
    match fmt {
        wl_shm::Format::Xrgb8888 => Some(0),
        wl_shm::Format::Argb8888 => Some(1),
        wl_shm::Format::Xbgr8888 => Some(2),
        wl_shm::Format::Abgr8888 => Some(3),
        wl_shm::Format::Bgrx8888 => Some(4),
        wl_shm::Format::Bgra8888 => Some(5),
        wl_shm::Format::Rgbx8888 => Some(6),
        wl_shm::Format::Rgba8888 => Some(7),
        wl_shm::Format::Xrgb2101010 => Some(8),
        wl_shm::Format::Argb2101010 => Some(9),
        wl_shm::Format::Xbgr2101010 => Some(10),
        wl_shm::Format::Abgr2101010 => Some(11),
        _ => None,
    }
}

/// Fast zero-allocation sampled hash directly over the compositor SHM buffer. Every pixel row is
/// covered, with 8 of every 64 bytes sampled per row (1/8th of pixels), so localized updates can no
/// longer hide inside an entirely skipped row. Lets Wayland backends reject identical static frames
/// BEFORE allocating and copying a 15.6 MiB BGRA buffer (cutting idle Linux RAM churn from
/// ~1.5 GiB/s to 0 B/s). Callers must prefer compositor damage rectangles when available and only
/// fall back to this sampler when no damage information is reported.
fn hash_shm_quick(buf: &ShmMemBuf, y_inv: bool) -> Option<(u32, u32, u64)> {
    let even_w = (buf.width & !1) as usize;
    let even_h = (buf.height & !1) as usize;
    if even_w < 2 || even_h < 2 {
        return None;
    }
    let stride = buf.stride as usize;
    let row_bytes = even_w.checked_mul(4)?;
    let required_rows = if y_inv { buf.height as usize } else { even_h };
    let required_bytes = stride.checked_mul(required_rows)?;
    if stride < row_bytes || buf.len < required_bytes || buf.ptr.is_null() {
        return None;
    }
    let mut quick_hash: u64 =
        0x9E37_79B9_7F4A_7C15 ^ (even_w as u64) ^ ((even_h as u64) << 32);
    unsafe {
        for dst_row in 0..even_h {
            let src_row = if y_inv {
                (buf.height as usize - 1).saturating_sub(dst_row)
            } else {
                dst_row
            };
            let src = std::slice::from_raw_parts(buf.ptr.add(src_row * stride), row_bytes);
            for chunk in src.chunks_exact(64) {
                let v = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[32], chunk[33], chunk[34],
                    chunk[35],
                ]);
                quick_hash = quick_hash.rotate_left(7) ^ v;
            }
        }
    }
    Some((even_w as u32, even_h as u32, quick_hash))
}

fn copy_shm_to_bgra(buf: &ShmMemBuf, y_inv: bool) -> Option<(u32, u32, Bytes)> {
    let even_w = (buf.width & !1) as usize;
    let even_h = (buf.height & !1) as usize;
    if even_w < 2 || even_h < 2 {
        return None;
    }
    let stride = buf.stride as usize;
    let row_bytes = even_w.checked_mul(4)?;
    // When `y_inv` is set, row 0 reads from `buf.height - 1`, so require full `buf.height * stride`.
    let required_rows = if y_inv { buf.height as usize } else { even_h };
    let required_bytes = stride.checked_mul(required_rows)?;
    if stride < row_bytes || buf.len < required_bytes || buf.ptr.is_null() {
        return None;
    }

    let mut bgra = vec![0u8; row_bytes * even_h];
    unsafe {
        for dst_row in 0..even_h {
            let src_row = if y_inv {
                (buf.height as usize - 1).saturating_sub(dst_row)
            } else {
                dst_row
            };
            let src = std::slice::from_raw_parts(buf.ptr.add(src_row * stride), row_bytes);
            let dst = &mut bgra[dst_row * row_bytes..(dst_row + 1) * row_bytes];
            match buf.format {
                wl_shm::Format::Argb8888 | wl_shm::Format::Xrgb8888 => {
                    dst.copy_from_slice(src);
                }
                wl_shm::Format::Abgr8888 | wl_shm::Format::Xbgr8888 => {
                    for px in 0..even_w {
                        let o = px * 4;
                        dst[o] = src[o + 2];
                        dst[o + 1] = src[o + 1];
                        dst[o + 2] = src[o];
                        dst[o + 3] = 255;
                    }
                }
                wl_shm::Format::Bgra8888 | wl_shm::Format::Bgrx8888 => {
                    for px in 0..even_w {
                        let o = px * 4;
                        dst[o] = src[o + 3];
                        dst[o + 1] = src[o + 2];
                        dst[o + 2] = src[o + 1];
                        dst[o + 3] = 255;
                    }
                }
                wl_shm::Format::Rgba8888 | wl_shm::Format::Rgbx8888 => {
                    for px in 0..even_w {
                        let o = px * 4;
                        dst[o] = src[o + 1];
                        dst[o + 1] = src[o + 2];
                        dst[o + 2] = src[o + 3];
                        dst[o + 3] = 255;
                    }
                }
                wl_shm::Format::Xrgb2101010 | wl_shm::Format::Argb2101010 => {
                    for px in 0..even_w {
                        let o = px * 4;
                        let p = u32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]);
                        dst[o] = ((p & 0x3FF) >> 2) as u8;
                        dst[o + 1] = (((p >> 10) & 0x3FF) >> 2) as u8;
                        dst[o + 2] = (((p >> 20) & 0x3FF) >> 2) as u8;
                        dst[o + 3] = 255;
                    }
                }
                wl_shm::Format::Xbgr2101010 | wl_shm::Format::Abgr2101010 => {
                    for px in 0..even_w {
                        let o = px * 4;
                        let p = u32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]);
                        dst[o] = (((p >> 20) & 0x3FF) >> 2) as u8;
                        dst[o + 1] = (((p >> 10) & 0x3FF) >> 2) as u8;
                        dst[o + 2] = ((p & 0x3FF) >> 2) as u8;
                        dst[o + 3] = 255;
                    }
                }
                _ => {
                    dst.copy_from_slice(src);
                }
            }
        }
    }
    Some((even_w as u32, even_h as u32, Bytes::from(bgra)))
}

fn poll_wayland_events(
    conn: &Connection,
    queue: &mut EventQueue<WlrState>,
    state: &mut WlrState,
    wait_ms: i32,
) -> anyhow::Result<()> {
    queue.dispatch_pending(state)?;
    // Flush any requests queued by event handlers (e.g. `wlr-screencopy` `frame.copy(...)`)
    // before sleeping on the Wayland socket!
    conn.flush()?;
    if let Some(guard) = queue.prepare_read() {
        let fd = guard.connection_fd().as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms.max(1)) };
        if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
            if let Err(err) = guard.read() {
                let would_block = matches!(
                    &err,
                    wayland_client::backend::WaylandError::Io(io_err)
                        if io_err.kind() == std::io::ErrorKind::WouldBlock
                );
                if !would_block {
                    return Err(err.into());
                }
            }
        } else {
            drop(guard);
        }
        queue.dispatch_pending(state)?;
        let _ = conn.flush();
    }
    Ok(())
}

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
    screencopy_version: u32,
    ext_source_mgr:
        Option<ext_output_image_capture_source_manager_v1::ExtOutputImageCaptureSourceManagerV1>,
    ext_capture_mgr: Option<ext_image_copy_capture_manager_v1::ExtImageCopyCaptureManagerV1>,
    outputs: Vec<WlOutputRecord>,
    shm_buf: Option<ShmMemBuf>,
    wlr_pending_fmt: Option<(wl_shm::Format, u32, u32, u32)>,
    frame_copied: bool,
    frame_ready: bool,
    frame_failed: bool,
    frame_y_invert: bool,
    frame_damage_rects: Vec<(i32, i32, i32, i32)>,
    ext_buf_w: u32,
    ext_buf_h: u32,
    ext_best_fmt: Option<wl_shm::Format>,
    ext_constraints_done: bool,
    ext_constraints_dirty: bool,
    ext_stopped: bool,
    ext_failure_reason: Option<ext_image_copy_capture_frame_v1::FailureReason>,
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
delegate_noop!(WlrState: ignore ext_output_image_capture_source_manager_v1::ExtOutputImageCaptureSourceManagerV1);
delegate_noop!(WlrState: ignore ext_image_capture_source_v1::ExtImageCaptureSourceV1);
delegate_noop!(WlrState: ignore ext_image_copy_capture_manager_v1::ExtImageCopyCaptureManagerV1);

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
                    let ver = version.min(3);
                    state.screencopy_version = ver;
                    state.screencopy_mgr = Some(
                        reg.bind::<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1, _, _>(
                            name,
                            ver,
                            qh,
                            (),
                        ),
                    );
                }
                "ext_output_image_capture_source_manager_v1" => {
                    state.ext_source_mgr = Some(
                        reg.bind::<ext_output_image_capture_source_manager_v1::ExtOutputImageCaptureSourceManagerV1, _, _>(
                            name,
                            version.min(1),
                            qh,
                            (),
                        ),
                    );
                }
                "ext_image_copy_capture_manager_v1" => {
                    state.ext_capture_mgr = Some(
                        reg.bind::<ext_image_copy_capture_manager_v1::ExtImageCopyCaptureManagerV1, _, _>(
                            name,
                            version.min(1),
                            qh,
                            (),
                        ),
                    );
                }
                "wl_output" => {
                    let out = reg.bind::<wl_output::WlOutput, _, _>(name, version.min(4), qh, name);
                    let xdg_output = state
                        .xdg_mgr
                        .as_ref()
                        .map(|m| m.get_xdg_output(&out, qh, name));
                    let idx = state.outputs.len();
                    state.outputs.push(WlOutputRecord {
                        global_name: name,
                        output: out,
                        xdg_output,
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
        } else if let wl_registry::Event::GlobalRemove { name } = event {
            state.outputs.retain(|o| o.global_name != name);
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

impl Dispatch<ext_image_copy_capture_session_v1::ExtImageCopyCaptureSessionV1, ()> for WlrState {
    fn event(
        state: &mut Self,
        _: &ext_image_copy_capture_session_v1::ExtImageCopyCaptureSessionV1,
        event: ext_image_copy_capture_session_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            ext_image_copy_capture_session_v1::Event::BufferSize { width, height } => {
                if state.ext_buf_w != width || state.ext_buf_h != height {
                    state.ext_buf_w = width;
                    state.ext_buf_h = height;
                    state.ext_constraints_dirty = true;
                }
            }
            ext_image_copy_capture_session_v1::Event::ShmFormat { format } => {
                if let WEnum::Value(fmt) = format {
                    if let Some(prio) = shm_format_priority(fmt) {
                        let better = match state.ext_best_fmt.and_then(shm_format_priority) {
                            None => true,
                            Some(cur) => prio < cur,
                        };
                        if better {
                            state.ext_best_fmt = Some(fmt);
                            state.ext_constraints_dirty = true;
                        }
                    }
                }
            }
            ext_image_copy_capture_session_v1::Event::Done => {
                state.ext_constraints_done = true;
            }
            ext_image_copy_capture_session_v1::Event::Stopped => {
                state.ext_stopped = true;
            }
            _ => {}
        }
    }
}

impl Dispatch<ext_image_copy_capture_frame_v1::ExtImageCopyCaptureFrameV1, ()> for WlrState {
    fn event(
        state: &mut Self,
        _: &ext_image_copy_capture_frame_v1::ExtImageCopyCaptureFrameV1,
        event: ext_image_copy_capture_frame_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            ext_image_copy_capture_frame_v1::Event::Transform { transform } => {
                if let WEnum::Value(t) = transform {
                    state.frame_y_invert =
                        matches!(t, wl_output::Transform::Flipped180 | wl_output::Transform::_180);
                }
            }
            ext_image_copy_capture_frame_v1::Event::Damage {
                x,
                y,
                width,
                height,
            } => {
                if state.frame_damage_rects.len() < 512 && width > 0 && height > 0 {
                    state.frame_damage_rects.push((x, y, width, height));
                }
            }
            ext_image_copy_capture_frame_v1::Event::Ready => {
                state.frame_ready = true;
            }
            ext_image_copy_capture_frame_v1::Event::Failed { reason } => {
                state.frame_failed = true;
                if let WEnum::Value(r) = reason {
                    state.ext_failure_reason = Some(r);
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
                    if let Some(prio) = shm_format_priority(fmt) {
                        let better = match state
                            .wlr_pending_fmt
                            .and_then(|(cur_fmt, _, _, _)| shm_format_priority(cur_fmt))
                        {
                            None => true,
                            Some(cur) => prio < cur,
                        };
                        if better {
                            state.wlr_pending_fmt = Some((fmt, width, height, stride));
                        }
                        // Protocol v1/v2 has no `BufferDone`; copy immediately on first supported format.
                        if state.screencopy_version < 3 {
                            if let Some((f, w, h, s)) = state.wlr_pending_fmt.take() {
                                if state.ensure_shm_buffer(qh, f, w, h, s) {
                                    if let Some(ref buf) = state.shm_buf {
                                        frame.copy(&buf.buffer);
                                        state.frame_copied = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            zwlr_screencopy_frame_v1::Event::BufferDone => {
                if !state.frame_copied {
                    if let Some((f, w, h, s)) = state.wlr_pending_fmt.take() {
                        if state.ensure_shm_buffer(qh, f, w, h, s) {
                            if let Some(ref buf) = state.shm_buf {
                                frame.copy(&buf.buffer);
                                state.frame_copied = true;
                                return;
                            }
                        }
                    }
                    state.frame_failed = true;
                }
            }
            zwlr_screencopy_frame_v1::Event::Flags { flags } => {
                if let WEnum::Value(f) = flags {
                    state.frame_y_invert =
                        f.contains(zwlr_screencopy_frame_v1::Flags::YInvert);
                }
            }
            zwlr_screencopy_frame_v1::Event::Damage {
                x,
                y,
                width,
                height,
            } => {
                if state.frame_damage_rects.len() < 512 && width > 0 && height > 0 {
                    state.frame_damage_rects.push((
                        x as i32,
                        y as i32,
                        width as i32,
                        height as i32,
                    ));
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

fn connect_wlr_state() -> anyhow::Result<(
    Connection,
    EventQueue<WlrState>,
    wl_registry::WlRegistry,
    WlrState,
)> {
    let conn = Connection::connect_to_env().context("connect Wayland display")?;
    let mut queue = conn.new_event_queue();
    let qh = queue.handle();
    let display = conn.display();
    let mut state = WlrState {
        shm: None,
        xdg_mgr: None,
        screencopy_mgr: None,
        screencopy_version: 0,
        ext_source_mgr: None,
        ext_capture_mgr: None,
        outputs: Vec::new(),
        shm_buf: None,
        wlr_pending_fmt: None,
        frame_copied: false,
        frame_ready: false,
        frame_failed: false,
        frame_y_invert: false,
        frame_damage_rects: Vec::with_capacity(32),
        ext_buf_w: 0,
        ext_buf_h: 0,
        ext_best_fmt: None,
        ext_constraints_done: false,
        ext_constraints_dirty: false,
        ext_stopped: false,
        ext_failure_reason: None,
    };
    let registry = display.get_registry(&qh, ());
    queue.roundtrip(&mut state)?;
    if let Some(ref xdg) = state.xdg_mgr {
        for o in &mut state.outputs {
            if o.xdg_output.is_none() {
                o.xdg_output = Some(xdg.get_xdg_output(&o.output, &qh, o.global_name));
            }
        }
    }
    queue.roundtrip(&mut state)?;
    let active_vdds = load_active_vdd_names();
    state.outputs.sort_by(|a, b| {
        is_virtual_display_name(&a.name, &active_vdds)
            .cmp(&is_virtual_display_name(&b.name, &active_vdds))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok((conn, queue, registry, state))
}

struct ExtImageCopyCapturer {
    conn: Connection,
    queue: EventQueue<WlrState>,
    _registry: wl_registry::WlRegistry,
    state: WlrState,
    active_index: usize,
    source: Option<ext_image_capture_source_v1::ExtImageCaptureSourceV1>,
    session: Option<ext_image_copy_capture_session_v1::ExtImageCopyCaptureSessionV1>,
    pending_frame: Option<ext_image_copy_capture_frame_v1::ExtImageCopyCaptureFrameV1>,
    pending_since: Option<Instant>,
    started_at: Instant,
    opened_at: Instant,
    last_frame_hash: u64,
    last_emit_at: Instant,
    frames_produced: u64,
    wake_pulsed: bool,
    appears_powered_off: bool,
    dirty_tracker: TileDirtyTracker,
}

impl Drop for ExtImageCopyCapturer {
    fn drop(&mut self) {
        if let Some(f) = self.pending_frame.take() {
            f.destroy();
        }
        if let Some(s) = self.session.take() {
            s.destroy();
        }
        if let Some(src) = self.source.take() {
            src.destroy();
        }
        let _ = self.conn.flush();
    }
}

impl ExtImageCopyCapturer {
    fn open(monitor_index: u32, preferred_name: Option<&str>) -> anyhow::Result<Self> {
        let (conn, queue, registry, state) = connect_wlr_state()?;
        if state.ext_capture_mgr.is_none() || state.ext_source_mgr.is_none() || state.shm.is_none() {
            anyhow::bail!("compositor does not advertise ext-image-copy-capture-v1");
        }
        if state.outputs.is_empty() {
            anyhow::bail!("no Wayland wl_output found");
        }
        let active_index = preferred_name
            .and_then(|n| state.outputs.iter().position(|o| o.name.eq_ignore_ascii_case(n)))
            .unwrap_or_else(|| (monitor_index as usize).min(state.outputs.len() - 1));
        let mut cap = Self {
            conn,
            queue,
            _registry: registry,
            state,
            active_index,
            source: None,
            session: None,
            pending_frame: None,
            pending_since: None,
            started_at: Instant::now(),
            opened_at: Instant::now(),
            last_frame_hash: 0,
            last_emit_at: Instant::now() - Duration::from_secs(10),
            frames_produced: 0,
            wake_pulsed: false,
            appears_powered_off: false,
            dirty_tracker: TileDirtyTracker::default(),
        };
        cap.recreate_session()?;
        let info = cap.info();
        tracing::info!(
            "Linux Wayland ext-image-copy-capture-v1 active on {} ({}x{}, fmt={:?})",
            info.name,
            cap.state.ext_buf_w,
            cap.state.ext_buf_h,
            cap.state.ext_best_fmt
        );
        Ok(cap)
    }

    fn recreate_session(&mut self) -> anyhow::Result<()> {
        if let Some(f) = self.pending_frame.take() {
            f.destroy();
        }
        self.pending_since = None;
        if let Some(s) = self.session.take() {
            s.destroy();
        }
        if let Some(src) = self.source.take() {
            src.destroy();
        }
        self.state.shm_buf = None;
        self.state.ext_buf_w = 0;
        self.state.ext_buf_h = 0;
        self.state.ext_best_fmt = None;
        self.state.ext_constraints_done = false;
        self.state.ext_constraints_dirty = false;
        self.state.ext_stopped = false;
        self.state.frame_ready = false;
        self.state.frame_failed = false;
        self.state.ext_failure_reason = None;
        self.last_frame_hash = 0;

        let qh = self.queue.handle();
        let src_mgr = self
            .state
            .ext_source_mgr
            .as_ref()
            .context("ext_output_image_capture_source_manager_v1 missing")?;
        let cap_mgr = self
            .state
            .ext_capture_mgr
            .as_ref()
            .context("ext_image_copy_capture_manager_v1 missing")?;
        let out_obj = self.state.outputs[self.active_index].output.clone();
        let source = src_mgr.create_source(&out_obj, &qh, ());
        let session = cap_mgr.create_session(
            &source,
            ext_image_copy_capture_manager_v1::Options::empty(),
            &qh,
            (),
        );
        self.source = Some(source);
        self.session = Some(session);

        self.queue.roundtrip(&mut self.state)?;
        let deadline = Instant::now() + Duration::from_millis(400);
        while !self.state.ext_constraints_done && !self.state.ext_stopped {
            if Instant::now() >= deadline {
                break;
            }
            poll_wayland_events(&self.conn, &mut self.queue, &mut self.state, 20)?;
        }
        if self.state.ext_stopped {
            anyhow::bail!("ext-image-copy-capture session stopped immediately");
        }
        let Some(fmt) = self.state.ext_best_fmt else {
            anyhow::bail!("ext-image-copy-capture advertised no supported SHM format");
        };
        if self.state.ext_buf_w < 2 || self.state.ext_buf_h < 2 {
            anyhow::bail!(
                "ext-image-copy-capture invalid buffer size {}x{}",
                self.state.ext_buf_w,
                self.state.ext_buf_h
            );
        }
        let w = self.state.ext_buf_w;
        let h = self.state.ext_buf_h;
        if !self.state.ensure_shm_buffer(&qh, fmt, w, h, w * 4) {
            anyhow::bail!("failed to allocate Wayland SHM buffer ({w}x{h})");
        }
        self.state.ext_constraints_dirty = false;
        self.state.outputs[self.active_index].pixel_w = w & !1;
        self.state.outputs[self.active_index].pixel_h = h & !1;
        Ok(())
    }

    fn info(&self) -> LinuxDisplayInfo {
        let o = &self.state.outputs[self.active_index];
        let pw = if self.state.ext_buf_w >= 2 {
            self.state.ext_buf_w & !1
        } else {
            o.pixel_w.max(2) & !1
        };
        let ph = if self.state.ext_buf_h >= 2 {
            self.state.ext_buf_h & !1
        } else {
            o.pixel_h.max(2) & !1
        };
        LinuxDisplayInfo {
            index: self.active_index as u32,
            name: o.name.clone(),
            x: o.x,
            y: o.y,
            logical_w: o.logical_w.max(1),
            logical_h: o.logical_h.max(1),
            pixel_w: pw,
            pixel_h: ph,
        }
    }

    fn refresh_outputs(&mut self) {
        let cur_global = self
            .state
            .outputs
            .get(self.active_index)
            .map(|o| o.global_name);
        let _ = self.queue.roundtrip(&mut self.state);
        let qh = self.queue.handle();
        if let Some(ref xdg_mgr) = self.state.xdg_mgr {
            for rec in &mut self.state.outputs {
                if rec.xdg_output.is_none() {
                    rec.xdg_output = Some(xdg_mgr.get_xdg_output(&rec.output, &qh, rec.global_name));
                }
            }
        }
        let _ = self.queue.roundtrip(&mut self.state);
        let active_vdds = load_active_vdd_names();
        self.state.outputs.sort_by(|a, b| {
            is_virtual_display_name(&a.name, &active_vdds)
                .cmp(&is_virtual_display_name(&b.name, &active_vdds))
                .then_with(|| a.name.cmp(&b.name))
        });
        if let Some(gid) = cur_global {
            if let Some(pos) = self.state.outputs.iter().position(|o| o.global_name == gid) {
                self.active_index = pos;
            }
        }
        if !self.state.outputs.is_empty() && self.active_index >= self.state.outputs.len() {
            self.active_index = 0;
        }
    }

    fn switch_index(&mut self, index: u32) -> anyhow::Result<()> {
        self.refresh_outputs();
        if (index as usize) >= self.state.outputs.len() {
            if let Ok(fresh) = Self::open(index, None) {
                if fresh.state.outputs.len() > self.state.outputs.len() {
                    *self = fresh;
                    return Ok(());
                }
            }
        }
        if !self.state.outputs.is_empty() {
            let next = (index as usize).min(self.state.outputs.len() - 1);
            if next != self.active_index || self.state.ext_stopped {
                self.active_index = next;
                self.recreate_session()?;
            }
            self.last_frame_hash = 0;
            self.last_emit_at = Instant::now() - Duration::from_secs(10);
        }
        Ok(())
    }

    fn switch_name(&mut self, name: &str) -> anyhow::Result<()> {
        self.refresh_outputs();
        if let Some(pos) = self
            .state
            .outputs
            .iter()
            .position(|o| o.name.eq_ignore_ascii_case(name))
        {
            if pos != self.active_index || self.state.ext_stopped {
                self.active_index = pos;
                self.recreate_session()?;
            }
            self.last_frame_hash = 0;
            self.last_emit_at = Instant::now() - Duration::from_secs(10);
            self.frames_produced = 0;
            self.wake_pulsed = false;
            self.appears_powered_off = false;
            self.opened_at = Instant::now();
            return Ok(());
        }
        // Re-open a fresh Wayland connection + registry in case a hot-plugged output arrived on
        // a newly bound global not yet visible on the existing connection.
        if let Ok(fresh) = Self::open(0, Some(name)) {
            if fresh.info().name.eq_ignore_ascii_case(name) {
                *self = fresh;
                return Ok(());
            }
        }
        anyhow::bail!("Wayland output {name} not registered yet");
    }

    fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        if self.state.ext_stopped {
            anyhow::bail!("ext-image-copy-capture session stopped by compositor");
        }
        let qh = self.queue.handle();

        if self.pending_frame.is_none() {
            if self.state.ext_constraints_dirty || self.state.shm_buf.is_none() {
                if let Some(fmt) = self.state.ext_best_fmt {
                    let w = self.state.ext_buf_w;
                    let h = self.state.ext_buf_h;
                    if w >= 2 && h >= 2 && self.state.ensure_shm_buffer(&qh, fmt, w, h, w * 4) {
                        self.state.ext_constraints_dirty = false;
                        self.state.outputs[self.active_index].pixel_w = w & !1;
                        self.state.outputs[self.active_index].pixel_h = h & !1;
                    }
                }
            }
            let Some(ref session) = self.session else {
                anyhow::bail!("ext-image-copy-capture session missing");
            };
            let Some(ref buf) = self.state.shm_buf else {
                return Ok(CaptureTick {
                    frame: None,
                    cursor: None,
                });
            };
            self.state.frame_ready = false;
            self.state.frame_failed = false;
            self.state.frame_y_invert = false;
            self.state.frame_damage_rects.clear();
            self.state.ext_failure_reason = None;

            let frame = session.create_frame(&qh, ());
            frame.attach_buffer(&buf.buffer);
            frame.damage_buffer(0, 0, buf.width as i32, buf.height as i32);
            frame.capture();
            self.conn.flush()?;
            self.pending_frame = Some(frame);
            self.pending_since = Some(Instant::now());
        }

        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms.clamp(4, 50)));
        while !self.state.frame_ready && !self.state.frame_failed && !self.state.ext_stopped {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait_ms = deadline.saturating_duration_since(now).as_millis().min(20) as i32;
            poll_wayland_events(&self.conn, &mut self.queue, &mut self.state, wait_ms)?;
        }

        if self.state.ext_stopped {
            if let Some(f) = self.pending_frame.take() {
                f.destroy();
            }
            self.pending_since = None;
            let _ = self.conn.flush();
            self.appears_powered_off = true;
            anyhow::bail!("ext-image-copy-capture session stopped");
        }

        if self.state.frame_failed {
            if let Some(f) = self.pending_frame.take() {
                f.destroy();
            }
            self.pending_since = None;
            let _ = self.conn.flush();
            let reason = self.state.ext_failure_reason.take();
            if reason == Some(ext_image_copy_capture_frame_v1::FailureReason::BufferConstraints) {
                self.state.ext_constraints_dirty = true;
                let _ = self.queue.roundtrip(&mut self.state);
            } else if reason == Some(ext_image_copy_capture_frame_v1::FailureReason::Stopped) {
                self.appears_powered_off = true;
                anyhow::bail!("ext-image-copy-capture frame stopped");
            }
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        }

        if !self.state.frame_ready {
            // Keep the in-flight frame alive across short poll ticks so slow vsyncs are not
            // cancelled right before completing; only cancel if genuinely wedged (>300 ms).
            if self
                .pending_since
                .is_some_and(|t| t.elapsed() >= Duration::from_millis(300))
            {
                if let Some(f) = self.pending_frame.take() {
                    f.destroy();
                }
                self.pending_since = None;
                let _ = self.conn.flush();
            }
            if self.frames_produced == 0 {
                let elapsed = self.opened_at.elapsed();
                if !self.wake_pulsed && elapsed >= Duration::from_millis(1200) {
                    self.wake_pulsed = true;
                    pulse_display_wake();
                } else if self.wake_pulsed && elapsed >= Duration::from_millis(3200) {
                    self.appears_powered_off = true;
                }
            }
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        }

        if let Some(f) = self.pending_frame.take() {
            f.destroy();
        }
        self.pending_since = None;
        let _ = self.conn.flush();

        let Some(ref buf) = self.state.shm_buf else {
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        };
        let Some((_, _, quick_hash)) = hash_shm_quick(buf, self.state.frame_y_invert) else {
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        };

        // Compositor damage is authoritative: when present, never let the sampled hash veto the
        // frame (it can miss small localized updates). The hash is only a fallback for frames
        // that carry no damage information.
        let has_damage = !self.state.frame_damage_rects.is_empty();
        if has_damage && quick_hash == self.last_frame_hash {
            // Diagnostic only, zero behavior change: the compositor reports this frame as dirty
            // but our own sampled hash disagrees. Expected occasionally for a real, very
            // localized change the sampler still misses; frequent hits while the desktop is
            // genuinely idle would instead mean this compositor sends spurious damage and the
            // idle-skip optimization below is being bypassed more than intended for this
            // session -- grep for this line if idle Linux CPU/bandwidth ever regresses.
            tracing::trace!(
                "linux_capture: compositor damage present but sampled hash unchanged; \
                 processing frame anyway"
            );
        }
        let idle_elapsed = self.last_emit_at.elapsed();
        if !has_damage
            && quick_hash == self.last_frame_hash
            && idle_elapsed < Duration::from_secs(2)
        {
            let sleep_ms = if idle_elapsed >= Duration::from_millis(250) {
                24
            } else {
                8
            };
            std::thread::sleep(Duration::from_millis(sleep_ms));
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        }
        let Some((even_w, even_h, bgra)) = copy_shm_to_bgra(buf, self.state.frame_y_invert) else {
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        };
        self.last_frame_hash = quick_hash;
        self.last_emit_at = Instant::now();
        self.frames_produced = self.frames_produced.saturating_add(1);
        self.appears_powered_off = false;
        self.state.outputs[self.active_index].pixel_w = even_w;
        self.state.outputs[self.active_index].pixel_h = even_h;

        let stride = (even_w as usize) * 4;
        let dirty_area_permille = if !self.state.frame_damage_rects.is_empty() {
            let p = rects_area_permille(&self.state.frame_damage_rects, even_w, even_h).max(1);
            let _ = self
                .dirty_tracker
                .compute_bgra_dirty_permille(&bgra, even_w, even_h, stride);
            p
        } else {
            self.dirty_tracker
                .compute_bgra_dirty_permille(&bgra, even_w, even_h, stride)
                .max(1)
        };
        Ok(CaptureTick {
            frame: Some(CapturedDesktopFrame {
                width: even_w,
                height: even_h,
                stride,
                bgra_bytes: bgra,
                captured_at: Instant::now(),
                timestamp_us: self.started_at.elapsed().as_micros() as u64,
                dirty_area_permille,
            }),
            cursor: None,
        })
    }
}

fn probe_wayland_outputs() -> anyhow::Result<Vec<LinuxDisplayInfo>> {
    let (_conn, _queue, _reg, state) = connect_wlr_state()?;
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
    _registry: wl_registry::WlRegistry,
    state: WlrState,
    active_index: usize,
    started_at: Instant,
    opened_at: Instant,
    last_frame_hash: u64,
    last_emit_at: Instant,
    frames_produced: u64,
    wake_pulsed: bool,
    appears_powered_off: bool,
    dirty_tracker: TileDirtyTracker,
}

impl WlrCapturer {
    fn open(monitor_index: u32, preferred_name: Option<&str>) -> anyhow::Result<Self> {
        let (conn, queue, registry, state) = connect_wlr_state()?;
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
            _registry: registry,
            state,
            active_index,
            started_at: Instant::now(),
            opened_at: Instant::now(),
            last_frame_hash: 0,
            last_emit_at: Instant::now() - Duration::from_secs(1),
            frames_produced: 0,
            wake_pulsed: false,
            appears_powered_off: false,
            dirty_tracker: TileDirtyTracker::default(),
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

    fn refresh_outputs(&mut self) {
        let cur_global = self
            .state
            .outputs
            .get(self.active_index)
            .map(|o| o.global_name);
        let _ = self.queue.roundtrip(&mut self.state);
        let qh = self.queue.handle();
        if let Some(ref xdg_mgr) = self.state.xdg_mgr {
            for rec in &mut self.state.outputs {
                if rec.xdg_output.is_none() {
                    rec.xdg_output = Some(xdg_mgr.get_xdg_output(&rec.output, &qh, rec.global_name));
                }
            }
        }
        let _ = self.queue.roundtrip(&mut self.state);
        let active_vdds = load_active_vdd_names();
        self.state.outputs.sort_by(|a, b| {
            is_virtual_display_name(&a.name, &active_vdds)
                .cmp(&is_virtual_display_name(&b.name, &active_vdds))
                .then_with(|| a.name.cmp(&b.name))
        });
        if let Some(gid) = cur_global {
            if let Some(pos) = self.state.outputs.iter().position(|o| o.global_name == gid) {
                self.active_index = pos;
            }
        }
        if !self.state.outputs.is_empty() && self.active_index >= self.state.outputs.len() {
            self.active_index = 0;
        }
    }

    fn switch_index(&mut self, index: u32) -> anyhow::Result<()> {
        self.refresh_outputs();
        if !self.state.outputs.is_empty() {
            self.active_index = (index as usize).min(self.state.outputs.len() - 1);
            self.last_frame_hash = 0;
            self.last_emit_at = Instant::now() - Duration::from_secs(10);
        }
        Ok(())
    }

    fn switch_name(&mut self, name: &str) -> anyhow::Result<()> {
        self.refresh_outputs();
        if let Some(pos) = self
            .state
            .outputs
            .iter()
            .position(|o| o.name.eq_ignore_ascii_case(name))
        {
            self.active_index = pos;
            self.last_frame_hash = 0;
            self.last_emit_at = Instant::now() - Duration::from_secs(10);
            self.frames_produced = 0;
            self.wake_pulsed = false;
            self.appears_powered_off = false;
            self.opened_at = Instant::now();
            return Ok(());
        }
        if let Ok(fresh) = Self::open(0, Some(name)) {
            if fresh.info().name.eq_ignore_ascii_case(name) {
                *self = fresh;
                return Ok(());
            }
        }
        anyhow::bail!("Wayland output {name} not registered yet");
    }

    fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        let qh = self.queue.handle();
        let Some(ref mgr) = self.state.screencopy_mgr else {
            anyhow::bail!("zwlr_screencopy_manager_v1 missing");
        };
        let out_obj = self.state.outputs[self.active_index].output.clone();
        self.state.wlr_pending_fmt = None;
        self.state.frame_copied = false;
        self.state.frame_ready = false;
        self.state.frame_failed = false;
        self.state.frame_y_invert = false;
        self.state.frame_damage_rects.clear();

        // overlay_cursor = 0 so the Viewer renders its crisp 0ms native cursor with zero double cursor!
        let frame_obj = mgr.capture_output(0, &out_obj, &qh, ());
        self._conn.flush()?;
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms.max(25)));
        while !self.state.frame_ready && !self.state.frame_failed {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait_ms = deadline.saturating_duration_since(now).as_millis().min(20) as i32;
            poll_wayland_events(&self._conn, &mut self.queue, &mut self.state, wait_ms)?;
        }
        frame_obj.destroy();
        let _ = self._conn.flush();

        if !self.state.frame_ready || self.state.frame_failed {
            if self.frames_produced == 0 {
                let elapsed = self.opened_at.elapsed();
                if !self.wake_pulsed && elapsed >= Duration::from_millis(1200) {
                    self.wake_pulsed = true;
                    pulse_display_wake();
                } else if self.wake_pulsed && elapsed >= Duration::from_millis(3200) {
                    self.appears_powered_off = true;
                }
            }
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
        let Some((_, _, quick_hash)) = hash_shm_quick(buf, self.state.frame_y_invert) else {
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        };

        // Compositor damage is authoritative: when present, never let the sampled hash veto the
        // frame (it can miss small localized updates). The hash is only a fallback for frames
        // that carry no damage information.
        let has_damage = !self.state.frame_damage_rects.is_empty();
        if has_damage && quick_hash == self.last_frame_hash {
            // Diagnostic only, zero behavior change: the compositor reports this frame as dirty
            // but our own sampled hash disagrees. Expected occasionally for a real, very
            // localized change the sampler still misses; frequent hits while the desktop is
            // genuinely idle would instead mean this compositor sends spurious damage and the
            // idle-skip optimization below is being bypassed more than intended for this
            // session -- grep for this line if idle Linux CPU/bandwidth ever regresses.
            tracing::trace!(
                "linux_capture: compositor damage present but sampled hash unchanged; \
                 processing frame anyway"
            );
        }
        let idle_elapsed = self.last_emit_at.elapsed();
        if !has_damage
            && quick_hash == self.last_frame_hash
            && idle_elapsed < Duration::from_secs(2)
        {
            let sleep_ms = if idle_elapsed >= Duration::from_millis(250) {
                24
            } else {
                8
            };
            std::thread::sleep(Duration::from_millis(sleep_ms));
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        }
        let Some((even_w, even_h, bgra)) = copy_shm_to_bgra(buf, self.state.frame_y_invert) else {
            return Ok(CaptureTick {
                frame: None,
                cursor: None,
            });
        };
        self.last_frame_hash = quick_hash;
        self.last_emit_at = Instant::now();
        self.frames_produced = self.frames_produced.saturating_add(1);
        self.appears_powered_off = false;
        self.state.outputs[self.active_index].pixel_w = even_w;
        self.state.outputs[self.active_index].pixel_h = even_h;

        let stride = (even_w as usize) * 4;
        let dirty_area_permille = if !self.state.frame_damage_rects.is_empty() {
            let p = rects_area_permille(&self.state.frame_damage_rects, even_w, even_h).max(1);
            let _ = self
                .dirty_tracker
                .compute_bgra_dirty_permille(&bgra, even_w, even_h, stride);
            p
        } else {
            self.dirty_tracker
                .compute_bgra_dirty_permille(&bgra, even_w, even_h, stride)
                .max(1)
        };
        Ok(CaptureTick {
            frame: Some(CapturedDesktopFrame {
                width: even_w,
                height: even_h,
                stride,
                bgra_bytes: bgra,
                captured_at: Instant::now(),
                timestamp_us: self.started_at.elapsed().as_micros() as u64,
                dirty_area_permille,
            }),
            cursor: None,
        })
    }
}

// ============================================================================
// Tier 2: xdg-desktop-portal ScreenCast + PipeWire via runtime GStreamer `pipewiresrc`
// (Ubuntu GNOME / KDE Wayland universal path with `persist_mode = 2` restore_token)
// ============================================================================

const PORTAL_VIRTUAL_DEVICE_NAME: &str = "PORTAL-VIRTUAL-1";

fn portal_restore_token_path(virtual_monitor: bool) -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
        .unwrap_or_else(std::env::temp_dir);
    let fname = if virtual_monitor {
        "screencast_virtual_restore_token.txt"
    } else {
        "screencast_restore_token.txt"
    };
    base.join("aetherdesk").join(fname)
}

fn read_portal_virtual_requested_mode() -> Option<(u32, u32, u32)> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let raw = std::fs::read_to_string(base.join("aetherdesk").join("portal_virtual_mode.json"))
        .ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let w = (val.get("width")?.as_u64()? as u32).clamp(640, 7680) & !1;
    let h = (val.get("height")?.as_u64()? as u32).clamp(480, 4320) & !1;
    let hz = (val.get("refresh_hz").and_then(|v| v.as_u64()).unwrap_or(60) as u32).clamp(24, 240);
    Some((w, h, hz))
}

const GST_MAP_READ: c_int = 1;

#[repr(C)]
struct GstMapInfo {
    memory: *mut c_void,
    flags: c_int,
    data: *mut u8,
    size: usize,
    maxsize: usize,
    user_data: [*mut c_void; 4],
    _gst_reserved: [*mut c_void; 4],
}

impl Default for GstMapInfo {
    fn default() -> Self {
        Self {
            memory: ptr::null_mut(),
            flags: 0,
            data: ptr::null_mut(),
            size: 0,
            maxsize: 0,
            user_data: [ptr::null_mut(); 4],
            _gst_reserved: [ptr::null_mut(); 4],
        }
    }
}

struct GstPipewireApi {
    _gst: *mut c_void,
    _app: *mut c_void,
    gst_init_check: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char, *mut *mut c_void) -> c_int,
    gst_parse_launch: unsafe extern "C" fn(*const c_char, *mut *mut c_void) -> *mut c_void,
    gst_bin_get_by_name: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,
    gst_element_set_state: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    gst_element_get_state:
        unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int, u64) -> c_int,
    gst_element_get_bus: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gst_bus_pop_filtered: unsafe extern "C" fn(*mut c_void, c_uint) -> *mut c_void,
    gst_app_sink_try_pull_sample: unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void,
    gst_sample_get_buffer: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gst_sample_get_caps: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    gst_caps_get_structure: unsafe extern "C" fn(*mut c_void, c_uint) -> *mut c_void,
    gst_structure_get_int: unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_int) -> c_int,
    gst_buffer_get_size: unsafe extern "C" fn(*mut c_void) -> usize,
    gst_buffer_extract: unsafe extern "C" fn(*mut c_void, usize, *mut c_void, usize) -> usize,
    gst_buffer_map: unsafe extern "C" fn(*mut c_void, *mut GstMapInfo, c_int) -> c_int,
    gst_buffer_unmap: unsafe extern "C" fn(*mut c_void, *mut GstMapInfo),
    gst_object_unref: unsafe extern "C" fn(*mut c_void),
    gst_mini_object_unref: unsafe extern "C" fn(*mut c_void),
    g_error_free: Option<unsafe extern "C" fn(*mut c_void)>,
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
            let g_error_free: Option<unsafe extern "C" fn(*mut c_void)> = {
                let p = libc::dlsym(gst, b"g_error_free\0".as_ptr() as *const c_char);
                if p.is_null() {
                    None
                } else {
                    Some(std::mem::transmute(p))
                }
            };
            let init: unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char, *mut *mut c_void) -> c_int =
                sym!(gst, "gst_init_check");
            let mut err: *mut c_void = ptr::null_mut();
            if init(ptr::null_mut(), ptr::null_mut(), &mut err) == 0 {
                if !err.is_null() {
                    if let Some(free_fn) = g_error_free {
                        free_fn(err);
                    }
                }
                return None;
            }
            if !err.is_null() {
                if let Some(free_fn) = g_error_free {
                    free_fn(err);
                }
            }
            Some(GstPipewireApi {
                _gst: gst,
                _app: app,
                gst_init_check: init,
                gst_parse_launch: sym!(gst, "gst_parse_launch"),
                gst_bin_get_by_name: sym!(gst, "gst_bin_get_by_name"),
                gst_element_set_state: sym!(gst, "gst_element_set_state"),
                gst_element_get_state: sym!(gst, "gst_element_get_state"),
                gst_element_get_bus: sym!(gst, "gst_element_get_bus"),
                gst_bus_pop_filtered: sym!(gst, "gst_bus_pop_filtered"),
                gst_app_sink_try_pull_sample: sym!(app, "gst_app_sink_try_pull_sample"),
                gst_sample_get_buffer: sym!(gst, "gst_sample_get_buffer"),
                gst_sample_get_caps: sym!(gst, "gst_sample_get_caps"),
                gst_caps_get_structure: sym!(gst, "gst_caps_get_structure"),
                gst_structure_get_int: sym!(gst, "gst_structure_get_int"),
                gst_buffer_get_size: sym!(gst, "gst_buffer_get_size"),
                gst_buffer_extract: sym!(gst, "gst_buffer_extract"),
                gst_buffer_map: sym!(gst, "gst_buffer_map"),
                gst_buffer_unmap: sym!(gst, "gst_buffer_unmap"),
                gst_object_unref: sym!(gst, "gst_object_unref"),
                gst_mini_object_unref: sym!(gst, "gst_mini_object_unref"),
                g_error_free,
            })
        })
        .as_ref()
    }
}

struct PortalPipewireCapturer {
    api: &'static GstPipewireApi,
    // CRITICAL: `xdg-desktop-portal` binds the ScreenCast session lifetime to the D-Bus
    // connection that called `CreateSession`! Dropping `zbus::Connection` immediately closes the
    // portal session and tears down Niri/GNOME/KDE's PipeWire stream before frame #1 arrives.
    _portal_conn: zbus::Connection,
    _portal_rt: tokio::runtime::Runtime,
    _pw_fd: OwnedFd,
    pipeline: *mut c_void,
    appsink: *mut c_void,
    bus: *mut c_void,
    width: u32,
    height: u32,
    is_virtual: bool,
    started_at: Instant,
    dirty_tracker: TileDirtyTracker,
}

unsafe impl Send for PortalPipewireCapturer {}

impl Drop for PortalPipewireCapturer {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.api.gst_element_set_state)(self.pipeline, 1); // GST_STATE_NULL
            if !self.bus.is_null() {
                (self.api.gst_object_unref)(self.bus);
            }
            (self.api.gst_object_unref)(self.appsink);
            (self.api.gst_object_unref)(self.pipeline);
        }
    }
}

impl PortalPipewireCapturer {
    unsafe fn launch_pipewire_pipeline(
        api: &'static GstPipewireApi,
        raw_fd: c_int,
        node_id: u32,
        preferred_mode: Option<(u32, u32, u32)>,
    ) -> anyhow::Result<(*mut c_void, *mut c_void, *mut c_void)> {
        // Avoid `videorate drop-only=true` which chokes on Niri/GNOME/KDE's `framerate=0/1`
        // damage-driven PipeWire screencasts. First negotiate direct `BGRA`/`BGRx` WITHOUT CPU
        // `videoconvert` (eliminating an entire 33 MB/frame 4K copy), then fall back to
        // `videoconvert` or GPU DMABuf download (`glupload ! glcolorconvert ! gldownload`).
        let mut candidates = Vec::with_capacity(9);
        if let Some((w, h, hz)) = preferred_mode {
            // Negotiating explicit `width x height @ fps` caps tells KDE Plasma 6.5+/6.8+ KWin
            // and GNOME Mutter's VIRTUAL ScreenCast producer what size to assign the virtual display.
            candidates.push(format!(
                "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true keepalive-time=1000 ! video/x-raw,format={{BGRA,BGRx}},width={w},height={h},framerate={hz}/1 ! appsink name=sink max-buffers=1 drop=true sync=false"
            ));
            candidates.push(format!(
                "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true ! video/x-raw,format={{BGRA,BGRx}},width={w},height={h} ! appsink name=sink max-buffers=1 drop=true sync=false"
            ));
            candidates.push(format!(
                "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true keepalive-time=1000 ! video/x-raw,width={w},height={h},framerate={hz}/1 ! videoconvert ! video/x-raw,format=BGRA ! appsink name=sink max-buffers=1 drop=true sync=false"
            ));
            candidates.push(format!(
                "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true ! video/x-raw,width={w},height={h} ! videoconvert ! video/x-raw,format=BGRA ! appsink name=sink max-buffers=1 drop=true sync=false"
            ));
        }
        candidates.push(format!(
            "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true keepalive-time=1000 ! video/x-raw,format={{BGRA,BGRx}} ! appsink name=sink max-buffers=1 drop=true sync=false"
        ));
        candidates.push(format!(
            "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true ! video/x-raw,format={{BGRA,BGRx}} ! appsink name=sink max-buffers=1 drop=true sync=false"
        ));
        candidates.push(format!(
            "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true keepalive-time=1000 ! video/x-raw ! videoconvert ! video/x-raw,format=BGRA ! appsink name=sink max-buffers=1 drop=true sync=false"
        ));
        candidates.push(format!(
            "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true ! video/x-raw ! videoconvert ! video/x-raw,format=BGRA ! appsink name=sink max-buffers=1 drop=true sync=false"
        ));
        candidates.push(format!(
            "pipewiresrc fd={raw_fd} path={node_id} do-timestamp=true ! video/x-raw(memory:DMABuf) ! glupload ! glcolorconvert ! gldownload ! video/x-raw,format=BGRA ! appsink name=sink max-buffers=1 drop=true sync=false"
        ));

        let mut last_err = String::new();
        for desc in &candidates {
            let Ok(c_desc) = CString::new(desc.as_str()) else {
                continue;
            };
            let mut err: *mut c_void = ptr::null_mut();
            let pipeline = (api.gst_parse_launch)(c_desc.as_ptr(), &mut err);
            if !err.is_null() {
                if let Some(free_fn) = api.g_error_free {
                    free_fn(err);
                }
            }
            if pipeline.is_null() {
                last_err = format!("gst_parse_launch failed ({desc})");
                continue;
            }
            let appsink =
                (api.gst_bin_get_by_name)(pipeline, b"sink\0".as_ptr() as *const c_char);
            if appsink.is_null() {
                let _ = (api.gst_element_set_state)(pipeline, 1);
                (api.gst_object_unref)(pipeline);
                last_err = "pipewiresrc appsink missing".into();
                continue;
            }
            let bus = (api.gst_element_get_bus)(pipeline);
            if (api.gst_element_set_state)(pipeline, 4) == 0 {
                let _ = (api.gst_element_set_state)(pipeline, 1);
                if !bus.is_null() {
                    (api.gst_object_unref)(bus);
                }
                (api.gst_object_unref)(appsink);
                (api.gst_object_unref)(pipeline);
                last_err = format!("pipewiresrc rejected PLAYING ({desc})");
                continue;
            }
            let mut cur_st: c_int = 0;
            let mut pend_st: c_int = 0;
            let state_rc =
                (api.gst_element_get_state)(pipeline, &mut cur_st, &mut pend_st, 2_500_000_000);
            let bus_err = if !bus.is_null() {
                let msg = (api.gst_bus_pop_filtered)(bus, 3); // EOS (1) | ERROR (2)
                if !msg.is_null() {
                    (api.gst_mini_object_unref)(msg);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if state_rc == 0 || bus_err {
                let _ = (api.gst_element_set_state)(pipeline, 1);
                if !bus.is_null() {
                    (api.gst_object_unref)(bus);
                }
                (api.gst_object_unref)(appsink);
                (api.gst_object_unref)(pipeline);
                last_err = format!("pipewiresrc negotiation failed ({desc})");
                continue;
            }
            return Ok((pipeline, appsink, bus));
        }
        anyhow::bail!("all GStreamer pipewiresrc pipelines failed ({last_err})")
    }

    fn open() -> anyhow::Result<Self> {
        Self::open_with_source(false, None)
    }

    fn open_with_source(
        virtual_monitor: bool,
        preferred_mode: Option<(u32, u32, u32)>,
    ) -> anyhow::Result<Self> {
        let cancel_lock = PORTAL_CANCEL_UNTIL.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(g) = cancel_lock.lock() {
            if g.is_some_and(|until| Instant::now() < until) {
                anyhow::bail!("ScreenCast Portal dialog was recently cancelled by user");
            }
        }
        let api = GstPipewireApi::load()
            .context("GStreamer 1.0 (`libgstreamer-1.0.so.0` + `gst-plugin-pipewire`) not installed")?;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("create tokio runtime for ScreenCast portal")?;

        let (portal_conn, pw_fd, node_id, dims) =
            rt.block_on(Self::negotiate_portal_screencast(virtual_monitor))?;
        let raw_fd = pw_fd.as_raw_fd();
        unsafe {
            let (pipeline, appsink, bus) =
                Self::launch_pipewire_pipeline(api, raw_fd, node_id, preferred_mode)?;
            let eff_dims = preferred_mode
                .map(|(w, h, _)| (w, h))
                .filter(|&(w, h)| virtual_monitor && w >= 640 && h >= 480)
                .unwrap_or(dims);
            tracing::info!(
                "Linux Wayland ScreenCast Portal + PipeWire active (virtual={virtual_monitor}, node_id={node_id}, {}x{})",
                eff_dims.0,
                eff_dims.1
            );
            Ok(Self {
                api,
                _portal_conn: portal_conn,
                _portal_rt: rt,
                _pw_fd: pw_fd,
                pipeline,
                appsink,
                bus,
                width: eff_dims.0,
                height: eff_dims.1,
                is_virtual: virtual_monitor,
                started_at: Instant::now(),
                dirty_tracker: TileDirtyTracker::default(),
            })
        }
    }

    async fn negotiate_portal_screencast(
        virtual_monitor: bool,
    ) -> anyhow::Result<(zbus::Connection, OwnedFd, u32, (u32, u32))> {
        let token_path = portal_restore_token_path(virtual_monitor);
        let saved_token = std::fs::read_to_string(&token_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        match Self::negotiate_portal_screencast_once(saved_token.as_deref(), virtual_monitor).await {
            Ok(res) => Ok(res),
            Err(err) if saved_token.is_some() => {
                tracing::warn!(
                    "ScreenCast Portal with saved restore_token failed ({err:#}); clearing token and retrying"
                );
                let _ = std::fs::remove_file(&token_path);
                Self::negotiate_portal_screencast_once(None, virtual_monitor).await
            }
            Err(err) => Err(err),
        }
    }

    async fn negotiate_portal_screencast_once(
        saved_token: Option<&str>,
        virtual_monitor: bool,
    ) -> anyhow::Result<(zbus::Connection, OwnedFd, u32, (u32, u32))> {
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
        let seq = PORTAL_REQ_SEQ.fetch_add(1, Ordering::Relaxed);
        let sess_tok = format!("aether_sc_sess_{pid}_{seq}");

        // 1. CreateSession (pre-subscribe to Request::Response before invoking method)
        let tok1 = format!("aether_sc_c_{pid}_{seq}");
        let mut opts1: HashMap<&str, Value<'_>> = HashMap::new();
        opts1.insert("handle_token", Value::from(tok1.as_str()));
        opts1.insert("session_handle_token", Value::from(sess_tok));
        let (code1, res1) =
            call_portal_request(&conn, &proxy, &tok1, "CreateSession", &(opts1,)).await?;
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

        // 2. SelectSources (MONITOR = 1 or GNOME/KDE Plasma 6.5+ VIRTUAL = 4, cursor_mode = 1 Hidden, persist_mode = 2)
        let source_types = if virtual_monitor { 4u32 } else { 1u32 };
        let tok2 = format!("aether_sc_s_{pid}_{seq}");
        let mut opts2: HashMap<&str, Value<'_>> = HashMap::new();
        opts2.insert("handle_token", Value::from(tok2.as_str()));
        opts2.insert("types", Value::from(source_types));
        opts2.insert("multiple", Value::from(false));
        opts2.insert("cursor_mode", Value::from(1u32));
        opts2.insert("persist_mode", Value::from(2u32));
        if let Some(tok) = saved_token {
            opts2.insert("restore_token", Value::from(tok));
        }
        let sel_res =
            call_portal_request(&conn, &proxy, &tok2, "SelectSources", &(&session_path, opts2))
                .await;
        let code2 = match sel_res {
            Ok((0, _)) => 0,
            Ok((code, _)) => {
                // Retry SelectSources without optional `cursor_mode` for minimal portal backends.
                let tok2b = format!("aether_sc_sb_{pid}_{seq}");
                let mut opts2b: HashMap<&str, Value<'_>> = HashMap::new();
                opts2b.insert("handle_token", Value::from(tok2b.as_str()));
                opts2b.insert("types", Value::from(source_types));
                opts2b.insert("multiple", Value::from(false));
                opts2b.insert("persist_mode", Value::from(2u32));
                call_portal_request(&conn, &proxy, &tok2b, "SelectSources", &(&session_path, opts2b))
                    .await
                    .map(|(c, _)| c)
                    .unwrap_or(code)
            }
            Err(e) => return Err(e),
        };
        if code2 != 0 {
            anyhow::bail!("ScreenCast SelectSources rejected (code={code2})");
        }

        // 3. Start
        let tok3 = format!("aether_sc_st_{pid}_{seq}");
        let mut opts3: HashMap<&str, Value<'_>> = HashMap::new();
        opts3.insert("handle_token", Value::from(tok3.as_str()));
        let (code3, res3) =
            call_portal_request(&conn, &proxy, &tok3, "Start", &(&session_path, "", opts3)).await?;
        if code3 != 0 {
            if code3 == 1 {
                let cancel_lock = PORTAL_CANCEL_UNTIL.get_or_init(|| std::sync::Mutex::new(None));
                if let Ok(mut g) = cancel_lock.lock() {
                    *g = Some(Instant::now() + Duration::from_secs(15));
                }
            }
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
            let p = portal_restore_token_path(virtual_monitor);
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
        let (node_id, dims) =
            parsed_stream.context("ScreenCast returned empty or unparseable stream list")?;

        // 4. OpenPipeWireRemote (keep `conn` alive so the portal session stays open!)
        let empty_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let zfd: ZOwnedFd = proxy
            .call("OpenPipeWireRemote", &(&session_path, empty_opts))
            .await?;
        let owned_fd: OwnedFd = zfd.into();
        Ok((conn, owned_fd, node_id, dims))
    }

    fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        unsafe {
            if !self.bus.is_null() {
                let msg = (self.api.gst_bus_pop_filtered)(self.bus, 3); // EOS | ERROR
                if !msg.is_null() {
                    (self.api.gst_mini_object_unref)(msg);
                    anyhow::bail!("PipeWire ScreenCast GStreamer pipeline emitted ERROR/EOS");
                }
            }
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
            let mut raw_w = self.width;
            let mut raw_h = self.height;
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
                        raw_w = w as u32;
                        raw_h = h as u32;
                        self.width = raw_w & !1;
                        self.height = raw_h & !1;
                    }
                }
            }
            let buf = (self.api.gst_sample_get_buffer)(sample);
            let even_w = self.width as usize;
            let even_h = self.height as usize;
            let dst_stride = even_w * 4;
            let need = dst_stride * even_h;
            let frame_opt = if !buf.is_null() && need > 0 {
                let mut map = GstMapInfo::default();
                if (self.api.gst_buffer_map)(buf, &mut map, GST_MAP_READ) != 0 {
                    let out = if !map.data.is_null() {
                        let mapped = std::slice::from_raw_parts(map.data, map.size);
                        let src_stride = (raw_w as usize) * 4;
                        if raw_w == self.width && raw_h == self.height && mapped.len() >= need {
                            let dirty_area_permille = self
                                .dirty_tracker
                                .compute_bgra_dirty_permille(
                                    &mapped[..need],
                                    self.width,
                                    self.height,
                                    dst_stride,
                                )
                                .max(1);
                            let mut raw = Vec::with_capacity(need);
                            raw.extend_from_slice(&mapped[..need]);
                            Some(CapturedDesktopFrame {
                                width: self.width,
                                height: self.height,
                                stride: dst_stride,
                                bgra_bytes: Bytes::from(raw),
                                captured_at: Instant::now(),
                                timestamp_us: self.started_at.elapsed().as_micros() as u64,
                                dirty_area_permille,
                            })
                        } else if src_stride >= dst_stride && mapped.len() >= src_stride * even_h {
                            // Single-pass row crop straight out of mapped GstBuffer (0 intermediate `tmp` Vec).
                            let mut raw = vec![0u8; need];
                            for r in 0..even_h {
                                raw[r * dst_stride..(r + 1) * dst_stride].copy_from_slice(
                                    &mapped[r * src_stride..r * src_stride + dst_stride],
                                );
                            }
                            let dirty_area_permille = self
                                .dirty_tracker
                                .compute_bgra_dirty_permille(
                                    &raw,
                                    self.width,
                                    self.height,
                                    dst_stride,
                                )
                                .max(1);
                            Some(CapturedDesktopFrame {
                                width: self.width,
                                height: self.height,
                                stride: dst_stride,
                                bgra_bytes: Bytes::from(raw),
                                captured_at: Instant::now(),
                                timestamp_us: self.started_at.elapsed().as_micros() as u64,
                                dirty_area_permille,
                            })
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    (self.api.gst_buffer_unmap)(buf, &mut map);
                    out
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
            // Install a process-wide non-fatal X11 error handler once so transient `BadMatch`
            // during monitor resize/unplug returns NULL from `XGetImage` instead of aborting!
            let set_err_ptr = libc::dlsym(x11, b"XSetErrorHandler\0".as_ptr() as *const c_char);
            if !set_err_ptr.is_null() {
                type XErrFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
                type SetErrFn = unsafe extern "C" fn(Option<XErrFn>) -> *mut c_void;
                unsafe extern "C" fn x11_nonfatal_error_handler(
                    _dpy: *mut c_void,
                    _ev: *mut c_void,
                ) -> c_int {
                    0
                }
                let set_err: SetErrFn = std::mem::transmute(set_err_ptr);
                let _ = set_err(Some(x11_nonfatal_error_handler));
            }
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
    dirty_tracker: TileDirtyTracker,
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
                dirty_tracker: TileDirtyTracker::default(),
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
                let img_w = (*img).width;
                let img_h = (*img).height;
                let bpl_raw = (*img).bytes_per_line;
                let bpp = (*img).bits_per_pixel;
                let row_bytes = (w as usize).checked_mul(4);
                let out = if bpp == 32
                    && !(*img).data.is_null()
                    && img_w >= w as c_int
                    && img_h >= h as c_int
                    && bpl_raw > 0
                    && row_bytes.is_some_and(|rb| (bpl_raw as usize) >= rb)
                {
                    let bpl = bpl_raw as usize;
                    let row_bytes = row_bytes.unwrap();
                    let mut bgra = vec![0u8; row_bytes * (h as usize)];
                    for r in 0..(h as usize) {
                        ptr::copy_nonoverlapping(
                            ((*img).data as *const u8).add(r * bpl),
                            bgra.as_mut_ptr().add(r * row_bytes),
                            row_bytes,
                        );
                    }
                    let dirty_area_permille = self
                        .dirty_tracker
                        .compute_bgra_dirty_permille(&bgra, w, h, row_bytes)
                        .max(1);
                    Some(CapturedDesktopFrame {
                        width: w,
                        height: h,
                        stride: row_bytes,
                        bgra_bytes: Bytes::from(bgra),
                        captured_at: Instant::now(),
                        timestamp_us: self.started_at.elapsed().as_micros() as u64,
                        dirty_area_permille,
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
    ExtImageCopy(ExtImageCopyCapturer),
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

        if is_wayland {
            let want_portal_virtual = preferred_name
                .is_some_and(|n| n.eq_ignore_ascii_case(PORTAL_VIRTUAL_DEVICE_NAME));
            if want_portal_virtual {
                let req_mode = read_portal_virtual_requested_mode();
                let portal = PortalPipewireCapturer::open_with_source(true, req_mode)?;
                let dims = (portal.width, portal.height);
                return Ok(Self {
                    cached_name: PORTAL_VIRTUAL_DEVICE_NAME.into(),
                    cached_dims: dims,
                    cached_rect: (0, 0, dims.0 as i32, dims.1 as i32),
                    cached_index: 1,
                    backend: LinuxCaptureBackend::Portal(portal),
                    reacquire_gen: 1,
                });
            }

            // 1A. Modern Wayland `ext-image-copy-capture-v1` (zero-popup native path for Arch
            // Linux + Niri / COSMIC / wlroots 0.19+ with zero GStreamer/PipeWire dependency).
            let ext_err = match ExtImageCopyCapturer::open(monitor_index, preferred_name) {
                Ok(ext) => {
                    let info = ext.info();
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
                        backend: LinuxCaptureBackend::ExtImageCopy(ext),
                        reacquire_gen: 1,
                    });
                }
                Err(err) => {
                    tracing::info!(
                        "ext-image-copy-capture-v1 unavailable ({err:#}); trying wlr-screencopy"
                    );
                    format!("{err:#}")
                }
            };

            // 1B. Legacy Wayland `zwlr_screencopy_manager_v1` (Sway / Hyprland / River).
            let wlr_err = match WlrCapturer::open(monitor_index, preferred_name) {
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
                    tracing::info!("wlr-screencopy unavailable ({err:#}); trying ScreenCast Portal");
                    format!("{err:#}")
                }
            };

            // If both native Wayland capture protocols report 0 `wl_output`s (all physical
            // monitors powered off or disconnected), fail fast rather than blocking 20+ seconds
            // on an invisible `xdg-desktop-portal` ScreenCast picker dialog!
            if ext_err.contains("no Wayland wl_output found")
                || wlr_err.contains("no Wayland wl_output found")
            {
                anyhow::bail!(
                    "no Wayland wl_output found (all monitors powered off or disconnected)"
                );
            }

            // 2. Universal Wayland xdg-desktop-portal ScreenCast + PipeWire (Niri / GNOME / KDE).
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
                Err(portal_err) => {
                    // NEVER silently fall back to X11/XWayland (`xwayland-satellite`) on a Wayland
                    // session: `XGetImage(root)` on XWayland always returns a blank black image!
                    anyhow::bail!(
                        "Wayland screen capture failed (ext-image-copy: {ext_err}; wlr-screencopy: {wlr_err}; portal-pipewire: {portal_err:#})"
                    );
                }
            }
        }

        // 3. Native X11 capture (Ubuntu Xorg / Arch X11)
        let x11 = X11Capturer::open(monitor_index)
            .context("Linux X11 screen capture failed")?;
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
            LinuxCaptureBackend::ExtImageCopy(ext) => {
                ext.switch_index(monitor_index)?;
                let info = ext.info();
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
            LinuxCaptureBackend::Portal(cur) => {
                let want_virtual =
                    monitor_index > 0 && read_portal_virtual_requested_mode().is_some();
                if cur.is_virtual != want_virtual {
                    let req_mode = if want_virtual {
                        read_portal_virtual_requested_mode()
                    } else {
                        None
                    };
                    if let Ok(fresh) =
                        PortalPipewireCapturer::open_with_source(want_virtual, req_mode)
                    {
                        let dims = (fresh.width, fresh.height);
                        self.cached_name = if want_virtual {
                            PORTAL_VIRTUAL_DEVICE_NAME.into()
                        } else {
                            "PORTAL-PIPEWIRE".into()
                        };
                        self.cached_dims = dims;
                        self.cached_rect = (0, 0, dims.0 as i32, dims.1 as i32);
                        self.cached_index = u32::from(want_virtual);
                        self.backend = LinuxCaptureBackend::Portal(fresh);
                        self.reacquire_gen = self.reacquire_gen.wrapping_add(1);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn switch_device_in_place(&mut self, device_name: &str) -> anyhow::Result<()> {
        match &mut self.backend {
            LinuxCaptureBackend::ExtImageCopy(ext) => {
                ext.switch_name(device_name)?;
                let info = ext.info();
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
            LinuxCaptureBackend::Wlr(wlr) => {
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
            LinuxCaptureBackend::X11(x11) => {
                if let Some(fresh) = list_x11_displays() {
                    if !fresh.is_empty() {
                        x11.monitors = fresh;
                        x11.active_index = x11.active_index.min(x11.monitors.len() - 1);
                    }
                }
                if let Some(pos) = x11
                    .monitors
                    .iter()
                    .position(|m| m.name.eq_ignore_ascii_case(device_name))
                {
                    x11.active_index = pos;
                } else if x11.monitors.len() >= 2 {
                    x11.active_index = x11.monitors.len() - 1;
                } else {
                    x11.active_index = 0;
                }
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
            LinuxCaptureBackend::Portal(_) => {
                let want_virtual = device_name.eq_ignore_ascii_case(PORTAL_VIRTUAL_DEVICE_NAME);
                let req_mode = if want_virtual {
                    read_portal_virtual_requested_mode()
                } else {
                    None
                };
                if let Ok(fresh) = PortalPipewireCapturer::open_with_source(want_virtual, req_mode) {
                    let dims = (fresh.width, fresh.height);
                    self.cached_name = if want_virtual {
                        PORTAL_VIRTUAL_DEVICE_NAME.into()
                    } else {
                        "PORTAL-PIPEWIRE".into()
                    };
                    self.cached_dims = dims;
                    self.cached_rect = (0, 0, dims.0 as i32, dims.1 as i32);
                    self.cached_index = u32::from(want_virtual);
                    self.backend = LinuxCaptureBackend::Portal(fresh);
                    self.reacquire_gen = self.reacquire_gen.wrapping_add(1);
                }
            }
        }
        Ok(())
    }

    pub fn display_appears_powered_off(&self) -> bool {
        match &self.backend {
            LinuxCaptureBackend::ExtImageCopy(ext) => ext.appears_powered_off,
            LinuxCaptureBackend::Wlr(wlr) => wlr.appears_powered_off,
            LinuxCaptureBackend::Portal(_) | LinuxCaptureBackend::X11(_) => false,
        }
    }

    pub fn clear_display_powered_off_flag(&mut self) {
        match &mut self.backend {
            LinuxCaptureBackend::ExtImageCopy(ext) => {
                ext.appears_powered_off = false;
            }
            LinuxCaptureBackend::Wlr(wlr) => {
                wlr.appears_powered_off = false;
            }
            LinuxCaptureBackend::Portal(_) | LinuxCaptureBackend::X11(_) => {}
        }
    }

    pub fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        let tick = match &mut self.backend {
            LinuxCaptureBackend::ExtImageCopy(ext) => ext.poll_next(timeout_ms)?,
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

#[cfg(test)]
mod tests {
    use super::parse_active_vdd_names;

    #[test]
    fn parses_all_active_vdd_prefixes_and_rejects_stale_boot_id() {
        let raw = "\
boot_id=boot-aaa
pid=1234
drm:0:HDMI-A-1
vkms_cfg:aether-vdd-1:Virtual-1
vkms_mod:Virtual-2
x11:HDMI-1:Aether_1920x1080_60
niri:AetherVDD-1
niri_off:DP-2
hypr:AetherVDD-2
sway:HEADLESS-1
portal_vdd:PORTAL-VIRTUAL-1
name:Legacy-1
";
        assert_eq!(
            parse_active_vdd_names(raw, Some("boot-aaa")),
            vec![
                "HDMI-A-1",
                "Virtual-1",
                "Virtual-2",
                "HDMI-1",
                "AetherVDD-1",
                "DP-2",
                "AetherVDD-2",
                "HEADLESS-1",
                "PORTAL-VIRTUAL-1",
                "Legacy-1",
            ]
        );
        assert!(parse_active_vdd_names(raw, Some("boot-bbb")).is_empty());
    }
}
