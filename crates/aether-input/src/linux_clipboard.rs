//! Native Linux Wayland (`zwlr_data_control_v1`) lazy clipboard provider.
//!
//! Offers `"image/png"` (for lazy remote screenshots/images) or `"text/uri-list"` +
//! `"x-special/gnome-copied-files"` (for lazy remote files) WITHOUT pulling a single payload byte
//! until another application (Nautilus, Dolphin, Thunar, Chromium, Firefox, GIMP, etc.) actually
//! invokes `Ctrl+V` / Paste and triggers `zwlr_data_control_source_v1::Event::Send { mime_type, fd }`.
//!
//! Tracks `is_owning` directly from Wayland `Event::Cancelled` so AetherDesk's own clipboard
//! poller skips reading while we own the selection (preventing self-triggered downloads and loops).

use crate::clipboard::LazyClipboardProvider;
use std::{
    fs::File,
    io::Write,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
};
use wayland_client::{
    delegate_noop, event_created_child,
    protocol::{wl_registry, wl_seat},
    Connection, Dispatch, QueueHandle,
};
use wayland_protocols_wlr::data_control::v1::client::{
    zwlr_data_control_device_v1::{self, ZwlrDataControlDeviceV1},
    zwlr_data_control_manager_v1::ZwlrDataControlManagerV1,
    zwlr_data_control_offer_v1::ZwlrDataControlOfferV1,
    zwlr_data_control_source_v1::{self, ZwlrDataControlSourceV1},
};

enum WaylandLazyPayload {
    Image {
        offer_id: u64,
        provider: Arc<dyn LazyClipboardProvider>,
        cached_png: Arc<Mutex<Option<Arc<Vec<u8>>>>>,
    },
    Files {
        offer_id: u64,
        provider: Arc<dyn LazyClipboardProvider>,
        cached_paths: Arc<Mutex<Option<Arc<Vec<PathBuf>>>>>,
    },
}

enum WaylandLazyCmd {
    SetImage {
        offer_id: u64,
        provider: Arc<dyn LazyClipboardProvider>,
    },
    SetFiles {
        offer_id: u64,
        provider: Arc<dyn LazyClipboardProvider>,
    },
    Clear,
    Shutdown,
}

fn percent_encode_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() + 16);
    out.push_str("file://");
    for b in raw.as_bytes() {
        let ch = *b;
        let safe = ch.is_ascii_alphanumeric()
            || matches!(ch, b'/' | b'-' | b'_' | b'.' | b'~' | b':');
        if safe {
            out.push(ch as char);
        } else {
            out.push_str(&format!("%{ch:02X}"));
        }
    }
    out
}

fn format_uri_list(paths: &[PathBuf]) -> Vec<u8> {
    let mut s = String::new();
    for p in paths {
        s.push_str(&percent_encode_file_uri(p));
        s.push_str("\r\n");
    }
    s.into_bytes()
}

fn format_gnome_copied_files(paths: &[PathBuf]) -> Vec<u8> {
    let mut s = String::from("copy");
    for p in paths {
        s.push('\n');
        s.push_str(&percent_encode_file_uri(p));
    }
    s.into_bytes()
}

struct WaylandLazyState {
    seat: Option<wl_seat::WlSeat>,
    manager: Option<ZwlrDataControlManagerV1>,
    device: Option<ZwlrDataControlDeviceV1>,
    active_source: Option<ZwlrDataControlSourceV1>,
    active_payload: Option<Arc<WaylandLazyPayload>>,
    is_owning: Arc<AtomicBool>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for WaylandLazyState {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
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
            if interface == "wl_seat" && state.seat.is_none() {
                state.seat = Some(registry.bind::<wl_seat::WlSeat, _, _>(name, version.min(2), qh, ()));
            } else if interface == "zwlr_data_control_manager_v1" && state.manager.is_none() {
                state.manager = Some(registry.bind::<ZwlrDataControlManagerV1, _, _>(
                    name,
                    version.min(2),
                    qh,
                    (),
                ));
            }
        }
    }
}

delegate_noop!(WaylandLazyState: ignore wl_seat::WlSeat);
delegate_noop!(WaylandLazyState: ignore ZwlrDataControlManagerV1);
delegate_noop!(WaylandLazyState: ignore ZwlrDataControlOfferV1);

impl Dispatch<ZwlrDataControlDeviceV1, ()> for WaylandLazyState {
    fn event(
        _state: &mut Self,
        _proxy: &ZwlrDataControlDeviceV1,
        event: zwlr_data_control_device_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zwlr_data_control_device_v1::Event::DataOffer { id } = event {
            id.destroy();
        }
    }

    event_created_child!(WaylandLazyState, ZwlrDataControlDeviceV1, [
        zwlr_data_control_device_v1::EVT_DATA_OFFER_OPCODE => (ZwlrDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ZwlrDataControlSourceV1, ()> for WaylandLazyState {
    fn event(
        state: &mut Self,
        source: &ZwlrDataControlSourceV1,
        event: zwlr_data_control_source_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_data_control_source_v1::Event::Send { mime_type, fd } => {
                let Some(payload) = state.active_payload.as_ref().map(Arc::clone) else {
                    drop(fd);
                    return;
                };
                serve_wayland_fd_async(mime_type, fd, payload);
            }
            zwlr_data_control_source_v1::Event::Cancelled => {
                if state.active_source.as_ref() == Some(source) {
                    state.active_source = None;
                    state.active_payload = None;
                    state.is_owning.store(false, Ordering::Release);
                }
                source.destroy();
            }
            _ => {}
        }
    }
}

fn serve_wayland_fd_async(mime_type: String, fd: OwnedFd, payload: Arc<WaylandLazyPayload>) {
    let _ = thread::Builder::new()
        .name("aether-wl-clip-send".into())
        .spawn(move || {
            let mut file = File::from(fd);
            match &*payload {
                WaylandLazyPayload::Image {
                    offer_id,
                    provider,
                    cached_png,
                } => {
                    if mime_type != "image/png" {
                        return;
                    }
                    let existing = cached_png.lock().ok().and_then(|g| g.clone());
                    let png = match existing {
                        Some(p) => Ok(p),
                        None => provider.pull_image(*offer_id).map(|(_, _, bytes)| {
                            let arc = Arc::new(bytes);
                            if let Ok(mut g) = cached_png.lock() {
                                *g = Some(Arc::clone(&arc));
                            }
                            arc
                        }),
                    };
                    if let Ok(bytes) = png {
                        let _ = file.write_all(&bytes);
                    }
                }
                WaylandLazyPayload::Files {
                    offer_id,
                    provider,
                    cached_paths,
                } => {
                    let existing = cached_paths.lock().ok().and_then(|g| g.clone());
                    let paths = match existing {
                        Some(p) => Ok(p),
                        None => provider.pull_files_to_cache(*offer_id).map(|v| {
                            let arc = Arc::new(v);
                            if let Ok(mut g) = cached_paths.lock() {
                                *g = Some(Arc::clone(&arc));
                            }
                            arc
                        }),
                    };
                    if let Ok(list) = paths {
                        if !list.is_empty() {
                            let bytes = if mime_type == "x-special/gnome-copied-files" {
                                format_gnome_copied_files(&list)
                            } else {
                                format_uri_list(&list)
                            };
                            let _ = file.write_all(&bytes);
                        }
                    }
                }
            }
        });
}

fn create_wake_pipe() -> Option<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    unsafe {
        for &fd in &fds {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Some((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

/// Handle to a background Wayland `zwlr_data_control_v1` lazy clipboard server.
/// Returns `None` cleanly on X11 or Wayland compositors without `wlr-data-control`.
pub(crate) struct LinuxWaylandLazyClipboard {
    cmd_tx: mpsc::Sender<WaylandLazyCmd>,
    wake_wr: OwnedFd,
    is_owning: Arc<AtomicBool>,
}

impl LinuxWaylandLazyClipboard {
    pub fn try_spawn() -> Option<Self> {
        if std::env::var_os("WAYLAND_DISPLAY").is_none_or(|v| v.is_empty()) {
            return None;
        }
        let conn = Connection::connect_to_env().ok()?;
        let (wake_rd, wake_wr) = create_wake_pipe()?;
        let (cmd_tx, cmd_rx) = mpsc::channel::<WaylandLazyCmd>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);
        let is_owning = Arc::new(AtomicBool::new(false));
        let is_owning_bg = Arc::clone(&is_owning);

        thread::Builder::new()
            .name("aether-wl-lazy-clip".into())
            .spawn(move || {
                let mut event_queue = conn.new_event_queue::<WaylandLazyState>();
                let qh = event_queue.handle();
                let _registry = conn.display().get_registry(&qh, ());

                let mut state = WaylandLazyState {
                    seat: None,
                    manager: None,
                    device: None,
                    active_source: None,
                    active_payload: None,
                    is_owning: is_owning_bg,
                };
                if event_queue.roundtrip(&mut state).is_err() {
                    let _ = ready_tx.send(false);
                    return;
                }
                let (Some(seat), Some(mgr)) = (state.seat.clone(), state.manager.clone()) else {
                    let _ = ready_tx.send(false);
                    return;
                };
                state.device = Some(mgr.get_data_device(&seat, &qh, ()));
                if event_queue.roundtrip(&mut state).is_err() {
                    let _ = ready_tx.send(false);
                    return;
                }
                let _ = ready_tx.send(true);

                let mut drain_buf = [0u8; 64];
                loop {
                    while let Ok(cmd) = cmd_rx.try_recv() {
                        match cmd {
                            WaylandLazyCmd::SetImage { offer_id, provider } => {
                                if let (Some(mgr), Some(dev)) =
                                    (state.manager.as_ref(), state.device.as_ref())
                                {
                                    if let Some(old) = state.active_source.take() {
                                        old.destroy();
                                    }
                                    let src = mgr.create_data_source(&qh, ());
                                    src.offer("image/png".to_string());
                                    dev.set_selection(Some(&src));
                                    state.active_source = Some(src);
                                    state.active_payload = Some(Arc::new(
                                        WaylandLazyPayload::Image {
                                            offer_id,
                                            provider,
                                            cached_png: Arc::new(Mutex::new(None)),
                                        },
                                    ));
                                    state.is_owning.store(true, Ordering::Release);
                                }
                            }
                            WaylandLazyCmd::SetFiles { offer_id, provider } => {
                                if let (Some(mgr), Some(dev)) =
                                    (state.manager.as_ref(), state.device.as_ref())
                                {
                                    if let Some(old) = state.active_source.take() {
                                        old.destroy();
                                    }
                                    let src = mgr.create_data_source(&qh, ());
                                    src.offer("text/uri-list".to_string());
                                    src.offer("x-special/gnome-copied-files".to_string());
                                    dev.set_selection(Some(&src));
                                    state.active_source = Some(src);
                                    state.active_payload = Some(Arc::new(
                                        WaylandLazyPayload::Files {
                                            offer_id,
                                            provider,
                                            cached_paths: Arc::new(Mutex::new(None)),
                                        },
                                    ));
                                    state.is_owning.store(true, Ordering::Release);
                                }
                            }
                            WaylandLazyCmd::Clear => {
                                if let Some(old) = state.active_source.take() {
                                    if let Some(dev) = state.device.as_ref() {
                                        dev.set_selection(None);
                                    }
                                    old.destroy();
                                }
                                state.active_payload = None;
                                state.is_owning.store(false, Ordering::Release);
                            }
                            WaylandLazyCmd::Shutdown => {
                                if let Some(old) = state.active_source.take() {
                                    old.destroy();
                                }
                                state.is_owning.store(false, Ordering::Release);
                                return;
                            }
                        }
                    }

                    if event_queue.dispatch_pending(&mut state).is_err() {
                        break;
                    }
                    if conn.flush().is_err() {
                        break;
                    }
                    let Some(read_guard) = event_queue.prepare_read() else {
                        continue;
                    };
                    let wl_fd = read_guard.connection_fd().as_raw_fd();
                    let mut pfds = [
                        libc::pollfd {
                            fd: wl_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_rd.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 250) };
                    if rc < 0 {
                        drop(read_guard);
                        continue;
                    }
                    if (pfds[1].revents & libc::POLLIN) != 0 {
                        loop {
                            let n = unsafe {
                                libc::read(
                                    wake_rd.as_raw_fd(),
                                    drain_buf.as_mut_ptr().cast(),
                                    drain_buf.len(),
                                )
                            };
                            if n <= 0 {
                                break;
                            }
                        }
                    }
                    if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                        if let Err(err) = read_guard.read() {
                            let would_block = matches!(
                                &err,
                                wayland_client::backend::WaylandError::Io(io_err)
                                    if io_err.kind() == std::io::ErrorKind::WouldBlock
                            );
                            if !would_block {
                                break;
                            }
                        }
                        if event_queue.dispatch_pending(&mut state).is_err() {
                            break;
                        }
                    } else {
                        drop(read_guard);
                    }
                }
                state.is_owning.store(false, Ordering::Release);
            })
            .ok()?;

        match ready_rx.recv_timeout(std::time::Duration::from_millis(800)) {
            Ok(true) => Some(Self {
                cmd_tx,
                wake_wr,
                is_owning,
            }),
            _ => None,
        }
    }

    fn wake(&self) {
        let b = [1u8; 1];
        unsafe {
            let _ = libc::write(self.wake_wr.as_raw_fd(), b.as_ptr().cast(), 1);
        }
    }

    pub fn is_owning(&self) -> bool {
        self.is_owning.load(Ordering::Acquire)
    }

    pub fn set_lazy_image(&self, offer_id: u64, provider: Arc<dyn LazyClipboardProvider>) {
        let _ = self
            .cmd_tx
            .send(WaylandLazyCmd::SetImage { offer_id, provider });
        self.wake();
    }

    pub fn set_lazy_files(&self, offer_id: u64, provider: Arc<dyn LazyClipboardProvider>) {
        let _ = self
            .cmd_tx
            .send(WaylandLazyCmd::SetFiles { offer_id, provider });
        self.wake();
    }

    pub fn clear(&self) {
        let _ = self.cmd_tx.send(WaylandLazyCmd::Clear);
        self.wake();
    }
}

impl Drop for LinuxWaylandLazyClipboard {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(WaylandLazyCmd::Shutdown);
        self.wake();
    }
}
