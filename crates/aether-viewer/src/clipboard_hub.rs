//! Multi-device global virtual clipboard broker (`ClipboardHub`).
//!
//! Unifies local Viewer OS clipboard + all connected remote Host sessions (`Host A`, `Host B`, ...)
//! under a single control-plane metadata source of truth:
//! - Copying files/images on any endpoint NEVER transfers payload bytes until a cross-endpoint
//!   paste actually happens (0 bytes wasted during in-host or in-viewer local copy/paste).
//! - Focus boundary: while the Viewer window is focused on Host A, remote copies stay inside
//!   `ClipboardHub` without overwriting local OS clipboard or triggering `Win+V`/Ditto; blurring
//!   the Viewer window registers lazy OS placeholders (Windows OLE `IDataObject`/`IStream`, macOS
//!   `NSPasteboardItemDataProvider` + conditional Accessibility `Cmd+V` tap, Linux Wayland
//!   `zwlr_data_control_v1`).
//! - Seamless `Ctrl+V`/`Cmd+V` inside any remote viewport automatically materializes or streams
//!   the latest image/files from Local Viewer OR another remote Host A into the target Host B
//!   (zero-disk chunk relay for Host A -> Host B!) before completing the paste.

use aether_input::{
    clipboard_staging_root, ClipboardBridge, ClipboardItem, LazyClipboardProvider,
    LazyFileRangeReader,
};
use aether_net::{
    clipboard_lazy::{
        pull_clipboard_files_to_cache, pull_clipboard_image, relay_clipboard_file_range_stream,
        relay_clipboard_files_between_peers, relay_clipboard_image_between_peers,
        relay_clipboard_pull_files_stream, serve_clipboard_pull_file_range,
        serve_clipboard_pull_files, serve_clipboard_pull_image, LocalClipboardOfferStore,
        RemoteFileRangeStream,
    },
    PeerBiStreamDispatch, QuicConnection,
};
use aether_proto::{
    ClipboardOfferMeta, ControlMessage, InputEvent, LazyClipboardFileMeta, CAP_CLIPBOARD_LAZY,
    CAP_CLIPBOARD_MEDIA, CAP_CLIPBOARD_SYNC, CAP_FILE_TRANSFER, MAX_CLIPBOARD_FILE_BATCH_BYTES,
    MAX_CLIPBOARD_FILE_BATCH_ITEMS,
};
use aether_render::{ViewportEvent, ViewportProxy};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Weak,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc::UnboundedSender, Notify};

const RELAY_OFFER_ID_BASE: u64 = 1u64 << 40;
const MAX_RELAY_OFFER_MAPPINGS: usize = 24;

#[derive(Clone)]
pub(crate) struct ClipboardSessionEndpoint {
    pub session_id: u64,
    pub conn: QuicConnection,
    pub ctrl_tx: UnboundedSender<ControlMessage>,
    pub input_tx: UnboundedSender<InputEvent>,
    pub granted_caps: u32,
    pub hud_note: Arc<Mutex<Option<(String, Instant)>>>,
    pub hud_notify: Arc<Notify>,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OfferSource {
    LocalViewer,
    RemoteHost { session_id: u64 },
}

#[derive(Debug, Clone)]
pub(crate) enum GlobalOfferContent {
    Text(String),
    Image {
        offer_id: u64,
        width: u32,
        height: u32,
        est_bytes: u64,
    },
    Files {
        offer_id: u64,
        entries: Vec<LazyClipboardFileMeta>,
        total_bytes: u64,
        top_level_count: u32,
    },
}

#[derive(Debug, Clone)]
struct GlobalClipboardOffer {
    hub_gen: u64,
    source: OfferSource,
    content: GlobalOfferContent,
    announced_to: HashSet<u64>,
    materialized_on: HashSet<u64>,
    applied_to_local_viewer: bool,
}

struct ClipboardHubState {
    sessions: HashMap<u64, ClipboardSessionEndpoint>,
    latest: Option<GlobalClipboardOffer>,
    next_hub_gen: u64,
    next_relay_offer_id: u64,
    relay_offer_map: HashMap<u64, (u64, u64)>,
    relay_offer_order: VecDeque<u64>,
    active_paste_cancel: Option<Arc<AtomicBool>>,
}

impl Default for ClipboardHubState {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            latest: None,
            next_hub_gen: 1,
            next_relay_offer_id: RELAY_OFFER_ID_BASE,
            relay_offer_map: HashMap::new(),
            relay_offer_order: VecDeque::new(),
            active_paste_cancel: None,
        }
    }
}

pub(crate) struct ClipboardHub {
    rt: tokio::runtime::Handle,
    sync_enabled: Arc<AtomicBool>,
    window_focused: Arc<AtomicBool>,
    active_session_id: Arc<AtomicU64>,
    staging_root: PathBuf,
    local_store: LocalClipboardOfferStore,
    local_bridge: Mutex<Option<ClipboardBridge>>,
    proxy: ViewportProxy,
    state: Mutex<ClipboardHubState>,
    #[cfg(target_os = "macos")]
    mac_cmdv_tap: Mutex<Option<aether_input::mac_clipboard::MacCmdVPasteInterceptor>>,
}

struct HubLazyProvider {
    hub: Weak<ClipboardHub>,
    src_session_id: u64,
}

struct HubLazyRangeReader {
    rt: tokio::runtime::Handle,
    stream: RemoteFileRangeStream,
}

impl LazyFileRangeReader for HubLazyRangeReader {
    fn read_range(&mut self, offset: u64, len: u32) -> anyhow::Result<Vec<u8>> {
        self.rt.block_on(self.stream.read_range(offset, len))
    }
}

impl LazyClipboardProvider for HubLazyProvider {
    fn pull_image(&self, offer_id: u64) -> anyhow::Result<(u32, u32, Vec<u8>)> {
        let hub = self
            .hub
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("ClipboardHub closed"))?;
        let conn = hub
            .session_conn(self.src_session_id)
            .ok_or_else(|| anyhow::anyhow!("remote session disconnected"))?;
        hub.rt.block_on(pull_clipboard_image(&conn, offer_id))
    }

    fn open_file_range_reader(
        &self,
        offer_id: u64,
        entry_index: u32,
        _file_size: u64,
    ) -> anyhow::Result<Box<dyn LazyFileRangeReader>> {
        let hub = self
            .hub
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("ClipboardHub closed"))?;
        let conn = hub
            .session_conn(self.src_session_id)
            .ok_or_else(|| anyhow::anyhow!("remote session disconnected"))?;
        let stream = hub
            .rt
            .block_on(RemoteFileRangeStream::open(&conn, offer_id, entry_index))?;
        Ok(Box::new(HubLazyRangeReader {
            rt: hub.rt.clone(),
            stream,
        }))
    }

    fn pull_files_to_cache(&self, offer_id: u64) -> anyhow::Result<Vec<PathBuf>> {
        let hub = self
            .hub
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("ClipboardHub closed"))?;
        let conn = hub
            .session_conn(self.src_session_id)
            .ok_or_else(|| anyhow::anyhow!("remote session disconnected"))?;
        let cancel = AtomicBool::new(false);
        let res = hub.rt.block_on(pull_clipboard_files_to_cache(
            &conn,
            offer_id,
            &hub.staging_root,
            &cancel,
            |_, _| {},
        ))?;
        match res {
            Some((paths, _)) => Ok(paths),
            None => anyhow::bail!("clipboard file pull cancelled"),
        }
    }
}

fn format_bytes_short(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn format_remote_files_hint(top_level_count: u32, total_bytes: u64) -> String {
    format!(
        "拉取远端文件 ({top_level_count} 项 · {})",
        format_bytes_short(total_bytes)
    )
}

impl ClipboardHub {
    pub fn new(
        rt: tokio::runtime::Handle,
        sync_enabled: Arc<AtomicBool>,
        proxy: ViewportProxy,
    ) -> Arc<Self> {
        let staging_root = clipboard_staging_root();
        let hub = Arc::new(Self {
            rt: rt.clone(),
            sync_enabled: Arc::clone(&sync_enabled),
            window_focused: Arc::new(AtomicBool::new(true)),
            active_session_id: Arc::new(AtomicU64::new(0)),
            staging_root: staging_root.clone(),
            local_store: LocalClipboardOfferStore::new(),
            local_bridge: Mutex::new(None),
            proxy,
            state: Mutex::new(ClipboardHubState::default()),
            #[cfg(target_os = "macos")]
            mac_cmdv_tap: Mutex::new(aether_input::mac_clipboard::MacCmdVPasteInterceptor::try_start()),
        });

        let weak = Arc::downgrade(&hub);
        match ClipboardBridge::spawn_rich_with_controls(
            staging_root,
            true,
            true,
            Some(Arc::clone(&hub.window_focused)),
            None,
            Some(Arc::clone(&sync_enabled)),
            move |item| {
                let Some(h) = weak.upgrade() else {
                    return false;
                };
                h.on_local_clipboard_item(item);
                true
            },
        ) {
            Ok(bridge) => {
                *hub.local_bridge.lock() = Some(bridge);
                tracing::info!("Viewer ClipboardHub local OS clipboard bridge ready (lazy mode)");
            }
            Err(err) => {
                tracing::warn!("Viewer ClipboardHub local OS clipboard unavailable: {err:#}");
            }
        }

        hub
    }

    fn session_conn(&self, session_id: u64) -> Option<QuicConnection> {
        self.state
            .lock()
            .sessions
            .get(&session_id)
            .map(|s| s.conn.clone())
    }

    fn show_active_hud_note(&self, text: String) {
        let active_sid = self.active_session_id.load(Ordering::Acquire);
        let target = {
            let g = self.state.lock();
            g.sessions
                .get(&active_sid)
                .or_else(|| g.sessions.values().next())
                .map(|s| (Arc::clone(&s.hud_note), Arc::clone(&s.hud_notify)))
        };
        if let Some((note, wake)) = target {
            *note.lock() = Some((text, Instant::now()));
            wake.notify_one();
        }
    }

    fn set_remote_hint(&self, hint: Option<String>) {
        let _ = self
            .proxy
            .send_event(ViewportEvent::SetRemoteClipboardHint(hint));
    }

    fn disarm_mac_paste_tap(&self) {
        #[cfg(target_os = "macos")]
        if let Some(ref tap) = *self.mac_cmdv_tap.lock() {
            tap.disarm();
        }
    }

    pub fn register_session(&self, ep: ClipboardSessionEndpoint, is_active: bool) {
        let sid = ep.session_id;
        let lazy_cap = (ep.granted_caps & CAP_CLIPBOARD_LAZY) != 0;
        let enabled = self.sync_enabled.load(Ordering::Acquire);
        tracing::info!(
            "ClipboardHub registered session {sid} ({}) lazy_cap={lazy_cap} sync_enabled={enabled}",
            ep.label
        );
        if lazy_cap {
            let _ = ep
                .ctrl_tx
                .send(ControlMessage::SetClipboardPolicy { enabled });
        }
        {
            let mut g = self.state.lock();
            g.sessions.insert(sid, ep);
        }
        if is_active {
            self.active_session_id.store(sid, Ordering::Release);
            if self.window_focused.load(Ordering::Acquire) {
                self.sync_latest_metadata_to_session(sid);
            }
        }
    }

    pub fn unregister_session(&self, session_id: u64) {
        let clear_local_lazy = {
            let mut g = self.state.lock();
            g.sessions.remove(&session_id);
            let stale = g.latest.as_ref().is_some_and(|o| {
                o.source
                    == OfferSource::RemoteHost {
                        session_id,
                    }
            });
            if stale {
                g.latest = None;
                true
            } else {
                false
            }
        };
        if clear_local_lazy {
            self.set_remote_hint(None);
            self.disarm_mac_paste_tap();
            if let Some(ref b) = *self.local_bridge.lock() {
                b.clear_remote_lazy_clipboard();
            }
        }
    }

    /// Updates global `"共享剪贴板"` enablement across Viewer AND every connected Host.
    pub fn set_sync_enabled(&self, enabled: bool) {
        self.sync_enabled.store(enabled, Ordering::Release);
        let targets: Vec<UnboundedSender<ControlMessage>> = {
            let mut g = self.state.lock();
            if !enabled {
                if let Some(c) = g.active_paste_cancel.take() {
                    c.store(true, Ordering::Release);
                }
                g.latest = None;
            }
            g.sessions
                .values()
                .filter(|s| (s.granted_caps & CAP_CLIPBOARD_LAZY) != 0)
                .map(|s| s.ctrl_tx.clone())
                .collect()
        };
        for tx in targets {
            let _ = tx.send(ControlMessage::SetClipboardPolicy { enabled });
        }
        if !enabled {
            self.set_remote_hint(None);
            self.disarm_mac_paste_tap();
            if let Some(ref b) = *self.local_bridge.lock() {
                b.clear_remote_lazy_clipboard();
            }
        } else if let Some(ref b) = *self.local_bridge.lock() {
            b.recheck_now();
        }
    }

    fn on_local_clipboard_item(&self, item: ClipboardItem) {
        if !self.sync_enabled.load(Ordering::Acquire) {
            return;
        }
        match item {
            ClipboardItem::OversizedNotice(msg) => {
                self.show_active_hud_note(msg);
            }
            ClipboardItem::Text(text) => {
                self.set_remote_hint(None);
                self.disarm_mac_paste_tap();
                {
                    let mut g = self.state.lock();
                    let gen = g.next_hub_gen;
                    g.next_hub_gen = gen.wrapping_add(1);
                    g.latest = Some(GlobalClipboardOffer {
                        hub_gen: gen,
                        source: OfferSource::LocalViewer,
                        content: GlobalOfferContent::Text(text),
                        announced_to: HashSet::new(),
                        materialized_on: HashSet::new(),
                        applied_to_local_viewer: true,
                    });
                }
                if self.window_focused.load(Ordering::Acquire) {
                    let active_sid = self.active_session_id.load(Ordering::Acquire);
                    if active_sid != 0 {
                        self.sync_latest_metadata_to_session(active_sid);
                    }
                }
            }
            ClipboardItem::ImagePng {
                width,
                height,
                png_bytes,
            } => {
                let (offer_id, meta) = self.local_store.register_image(width, height, png_bytes);
                let ClipboardOfferMeta::Image { est_bytes, .. } = meta else {
                    return;
                };
                self.set_remote_hint(None);
                self.disarm_mac_paste_tap();
                {
                    let mut g = self.state.lock();
                    let gen = g.next_hub_gen;
                    g.next_hub_gen = gen.wrapping_add(1);
                    g.latest = Some(GlobalClipboardOffer {
                        hub_gen: gen,
                        source: OfferSource::LocalViewer,
                        content: GlobalOfferContent::Image {
                            offer_id,
                            width,
                            height,
                            est_bytes,
                        },
                        announced_to: HashSet::new(),
                        materialized_on: HashSet::new(),
                        applied_to_local_viewer: true,
                    });
                }
                if self.window_focused.load(Ordering::Acquire) {
                    let active_sid = self.active_session_id.load(Ordering::Acquire);
                    if active_sid != 0 {
                        self.sync_latest_metadata_to_session(active_sid);
                    }
                }
            }
            ClipboardItem::Files(paths) => {
                // Stat-only metadata registration: ZERO file-content reads, ZERO network bytes!
                let reg = match self.local_store.register_files_from_roots(&paths) {
                    Ok(Some(pair)) => pair,
                    Ok(None) => return,
                    Err(err) => {
                        self.show_active_hud_note(err.to_string());
                        return;
                    }
                };
                let (
                    offer_id,
                    ClipboardOfferMeta::Files {
                        entries,
                        total_bytes,
                        top_level_count,
                    },
                ) = reg
                else {
                    return;
                };
                self.set_remote_hint(None);
                self.disarm_mac_paste_tap();
                {
                    let mut g = self.state.lock();
                    let gen = g.next_hub_gen;
                    g.next_hub_gen = gen.wrapping_add(1);
                    g.latest = Some(GlobalClipboardOffer {
                        hub_gen: gen,
                        source: OfferSource::LocalViewer,
                        content: GlobalOfferContent::Files {
                            offer_id,
                            entries,
                            total_bytes,
                            top_level_count,
                        },
                        announced_to: HashSet::new(),
                        materialized_on: HashSet::new(),
                        applied_to_local_viewer: true,
                    });
                }
                if self.window_focused.load(Ordering::Acquire) {
                    let active_sid = self.active_session_id.load(Ordering::Acquire);
                    if active_sid != 0 {
                        self.sync_latest_metadata_to_session(active_sid);
                    }
                }
            }
        }
    }

    /// Called when a remote Host sends `ControlMessage::ClipboardText`.
    pub fn on_remote_text(self: &Arc<Self>, src_sid: u64, text: String) {
        if !self.sync_enabled.load(Ordering::Acquire) || text.is_empty() {
            return;
        }
        {
            let mut g = self.state.lock();
            let gen = g.next_hub_gen;
            g.next_hub_gen = gen.wrapping_add(1);
            let mut mat = HashSet::new();
            mat.insert(src_sid);
            g.latest = Some(GlobalClipboardOffer {
                hub_gen: gen,
                source: OfferSource::RemoteHost {
                    session_id: src_sid,
                },
                content: GlobalOfferContent::Text(text),
                announced_to: mat.clone(),
                materialized_on: mat,
                applied_to_local_viewer: false,
            });
        }
        self.set_remote_hint(None);
        self.disarm_mac_paste_tap();
        if !self.window_focused.load(Ordering::Acquire) {
            self.apply_latest_remote_to_local_viewer_on_blur();
        }
    }

    /// Called when a remote Host sends a lightweight `ControlMessage::ClipboardOfferAnnounce`.
    /// Zero payload bytes have been transferred yet!
    pub fn on_remote_offer_announce(
        self: &Arc<Self>,
        src_sid: u64,
        offer_id: u64,
        meta: ClipboardOfferMeta,
    ) {
        if !self.sync_enabled.load(Ordering::Acquire) {
            return;
        }
        let hint = match &meta {
            ClipboardOfferMeta::Files {
                top_level_count,
                total_bytes,
                ..
            } => Some(format_remote_files_hint(*top_level_count, *total_bytes)),
            ClipboardOfferMeta::Image { .. } => None,
        };
        let content = match meta {
            ClipboardOfferMeta::Image {
                width,
                height,
                est_bytes,
            } => GlobalOfferContent::Image {
                offer_id,
                width,
                height,
                est_bytes,
            },
            ClipboardOfferMeta::Files {
                entries,
                total_bytes,
                top_level_count,
            } => GlobalOfferContent::Files {
                offer_id,
                entries,
                total_bytes,
                top_level_count,
            },
        };
        {
            let mut g = self.state.lock();
            let gen = g.next_hub_gen;
            g.next_hub_gen = gen.wrapping_add(1);
            let mut mat = HashSet::new();
            mat.insert(src_sid);
            g.latest = Some(GlobalClipboardOffer {
                hub_gen: gen,
                source: OfferSource::RemoteHost {
                    session_id: src_sid,
                },
                content,
                announced_to: mat.clone(),
                materialized_on: mat,
                applied_to_local_viewer: false,
            });
        }
        self.set_remote_hint(hint);
        if !self.window_focused.load(Ordering::Acquire) {
            self.apply_latest_remote_to_local_viewer_on_blur();
        }
    }

    /// Legacy Host fallback: if an older Host (`< v0.2.163`) pushes an eager `ClipboardImage` or
    /// `ClipboardFiles`, apply it to the local Viewer OS clipboard only if enabled.
    pub fn on_legacy_remote_image(&self, png_bytes: Vec<u8>, width: u32, height: u32) {
        if !self.sync_enabled.load(Ordering::Acquire) {
            return;
        }
        if let Some(bridge) = self.local_bridge.lock().clone() {
            let _ = self.rt.spawn_blocking(move || {
                bridge.apply_remote_image_png(png_bytes);
            });
            self.show_active_hud_note(format!(
                "远端剪贴板图片已同步 ({width}x{height})，可直接 Ctrl+V"
            ));
        }
    }

    pub fn on_legacy_remote_files(&self, top_level_paths: Vec<PathBuf>) {
        if !self.sync_enabled.load(Ordering::Acquire) || top_level_paths.is_empty() {
            return;
        }
        let count = top_level_paths.len();
        if let Some(bridge) = self.local_bridge.lock().clone() {
            let _ = self.rt.spawn_blocking(move || {
                bridge.apply_remote_files(top_level_paths);
            });
            self.show_active_hud_note(format!("远端剪贴板已就绪 ({count} 项文件)，可直接 Ctrl+V"));
        }
    }

    /// Viewer window lost focus -> user is switching to local Desktop / Explorer / Finder / WeChat.
    /// Registers lazy OS placeholders (0 bytes transferred until actually pasted!).
    pub fn on_window_blurred(self: &Arc<Self>) {
        self.window_focused.store(false, Ordering::Release);
        if let Some(ref b) = *self.local_bridge.lock() {
            b.set_remote_window_focused(false);
        }
        self.apply_latest_remote_to_local_viewer_on_blur();
    }

    /// Viewer window regained focus -> syncs any local copy metadata into the active Host.
    pub fn on_window_focused(&self) {
        self.window_focused.store(true, Ordering::Release);
        self.disarm_mac_paste_tap();
        if let Some(ref b) = *self.local_bridge.lock() {
            b.set_remote_window_focused(true);
            if self.sync_enabled.load(Ordering::Acquire) {
                b.recheck_now();
            }
        }
        let active_sid = self.active_session_id.load(Ordering::Acquire);
        if active_sid != 0 {
            self.sync_latest_metadata_to_session(active_sid);
        }
    }

    /// Switched active tab from Host A to Host B -> announces `latest` metadata to Host B.
    pub fn on_active_session_changed(&self, new_sid: u64) {
        self.active_session_id.store(new_sid, Ordering::Release);
        if self.window_focused.load(Ordering::Acquire) {
            self.disarm_mac_paste_tap();
            self.sync_latest_metadata_to_session(new_sid);
        }
    }

    fn apply_latest_remote_to_local_viewer_on_blur(self: &Arc<Self>) {
        if !self.sync_enabled.load(Ordering::Acquire) {
            return;
        }
        let to_apply = {
            let mut g = self.state.lock();
            let Some(ref mut latest) = g.latest else {
                return;
            };
            if latest.applied_to_local_viewer {
                return;
            }
            let OfferSource::RemoteHost { session_id } = latest.source else {
                return;
            };
            latest.applied_to_local_viewer = true;
            (session_id, latest.content.clone())
        };

        let (src_sid, content) = to_apply;
        let Some(bridge) = self.local_bridge.lock().clone() else {
            return;
        };

        match content {
            GlobalOfferContent::Text(text) => {
                bridge.apply_remote(text);
            }
            GlobalOfferContent::Image { offer_id, .. } => {
                let provider: Arc<dyn LazyClipboardProvider> = Arc::new(HubLazyProvider {
                    hub: Arc::downgrade(self),
                    src_session_id: src_sid,
                });
                // Windows (OLE), macOS (NSPasteboardItemDataProvider), Linux Wayland
                // (`zwlr_data_control_v1`) register lazily (0 bytes until paste!).
                // On Linux X11 without Wayland, pull on window blur (respecting "仅在切出/切入窗口同步").
                #[cfg(target_os = "linux")]
                let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
                #[cfg(not(target_os = "linux"))]
                let is_wayland = true;

                if is_wayland {
                    bridge.register_remote_lazy_image(offer_id, provider);
                } else {
                    let hub_c = Arc::clone(self);
                    self.rt.spawn(async move {
                        if let Some(conn) = hub_c.session_conn(src_sid) {
                            if let Ok((_, _, png_bytes)) =
                                pull_clipboard_image(&conn, offer_id).await
                            {
                                let _ = tokio::task::spawn_blocking(move || {
                                    bridge.apply_remote_image_png(png_bytes);
                                })
                                .await;
                            }
                        }
                    });
                }
            }
            GlobalOfferContent::Files {
                offer_id, entries, ..
            } => {
                let provider: Arc<dyn LazyClipboardProvider> = Arc::new(HubLazyProvider {
                    hub: Arc::downgrade(self),
                    src_session_id: src_sid,
                });
                // Windows -> OLE CFSTR_FILEDESCRIPTORW + CFSTR_FILECONTENTS IStream (up to 8 GiB!).
                // Linux Wayland -> zwlr_data_control_v1 lazy text/uri-list.
                bridge.register_remote_lazy_files(offer_id, entries, provider);

                // macOS -> arm conditional Accessibility Cmd+V interceptor for Finder/WeChat/Chrome!
                #[cfg(target_os = "macos")]
                {
                    if let Some(ref tap) = *self.mac_cmdv_tap.lock() {
                        let hub_mac = Arc::clone(self);
                        tap.arm(Arc::new(move || {
                            hub_mac.execute_macos_cmdv_pull_and_repaste(src_sid, offer_id);
                        }));
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn execute_macos_cmdv_pull_and_repaste(self: &Arc<Self>, src_sid: u64, offer_id: u64) {
        let Some(conn) = self.session_conn(src_sid) else {
            return;
        };
        let Some(bridge) = self.local_bridge.lock().clone() else {
            return;
        };
        self.show_active_hud_note("正在按需拉取远端剪贴板文件...".into());
        let cancel = AtomicBool::new(false);
        let res = self.rt.block_on(pull_clipboard_files_to_cache(
            &conn,
            offer_id,
            &self.staging_root,
            &cancel,
            |_, _| {},
        ));
        match res {
            Ok(Some((paths, _))) if !paths.is_empty() => {
                bridge.apply_remote_files(paths);
                self.set_remote_hint(None);
                std::thread::sleep(Duration::from_millis(30));
                aether_input::mac_clipboard::inject_synthetic_cmd_v_macos();
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!("macOS Cmd+V lazy file pull failed: {err:#}");
                self.show_active_hud_note(format!("拉取远端剪贴板文件失败: {err}"));
            }
        }
    }

    /// Announces lightweight metadata (or sends lightweight text) of `latest` to `dst_sid`.
    /// Never pushes heavy image/file payload bytes here!
    fn sync_latest_metadata_to_session(&self, dst_sid: u64) {
        if !self.sync_enabled.load(Ordering::Acquire) {
            return;
        }
        let msg_and_tx: Option<(UnboundedSender<ControlMessage>, ControlMessage)> = {
            let mut g = self.state.lock();
            let Some(ep) = g.sessions.get(&dst_sid) else {
                return;
            };
            let caps = ep.granted_caps;
            let ctrl_tx = ep.ctrl_tx.clone();
            if (caps & CAP_CLIPBOARD_SYNC) == 0 {
                return;
            }
            let Some(ref mut latest) = g.latest else {
                return;
            };
            if matches!(latest.source, OfferSource::RemoteHost { session_id } if session_id == dst_sid)
            {
                return;
            }
            match &latest.content {
                GlobalOfferContent::Text(text) => {
                    if latest.materialized_on.contains(&dst_sid) {
                        return;
                    }
                    latest.announced_to.insert(dst_sid);
                    latest.materialized_on.insert(dst_sid);
                    Some((ctrl_tx, ControlMessage::ClipboardText { text: text.clone() }))
                }
                GlobalOfferContent::Image {
                    offer_id,
                    width,
                    height,
                    est_bytes,
                } => {
                    if (caps & CAP_CLIPBOARD_LAZY) == 0
                        || (caps & CAP_CLIPBOARD_MEDIA) == 0
                        || latest.announced_to.contains(&dst_sid)
                    {
                        return;
                    }
                    let src_offer_id = *offer_id;
                    let src = latest.source.clone();
                    let w = *width;
                    let h = *height;
                    let eb = *est_bytes;
                    latest.announced_to.insert(dst_sid);
                    let wire_offer_id = match src {
                        OfferSource::LocalViewer => src_offer_id,
                        OfferSource::RemoteHost { session_id: src_sid } => {
                            let rid = g.next_relay_offer_id;
                            g.next_relay_offer_id = rid.wrapping_add(1);
                            g.relay_offer_map.insert(rid, (src_sid, src_offer_id));
                            g.relay_offer_order.push_back(rid);
                            while g.relay_offer_order.len() > MAX_RELAY_OFFER_MAPPINGS {
                                if let Some(old) = g.relay_offer_order.pop_front() {
                                    g.relay_offer_map.remove(&old);
                                }
                            }
                            rid
                        }
                    };
                    Some((
                        ctrl_tx,
                        ControlMessage::ClipboardOfferAnnounce {
                            offer_id: wire_offer_id,
                            meta: ClipboardOfferMeta::Image {
                                width: w,
                                height: h,
                                est_bytes: eb,
                            },
                        },
                    ))
                }
                GlobalOfferContent::Files {
                    offer_id,
                    entries,
                    total_bytes,
                    top_level_count,
                } => {
                    if (caps & CAP_CLIPBOARD_LAZY) == 0
                        || (caps & CAP_CLIPBOARD_MEDIA) == 0
                        || (caps & CAP_FILE_TRANSFER) == 0
                        || latest.announced_to.contains(&dst_sid)
                    {
                        return;
                    }
                    let src_offer_id = *offer_id;
                    let src = latest.source.clone();
                    let ent = entries.clone();
                    let tb = *total_bytes;
                    let tlc = *top_level_count;
                    latest.announced_to.insert(dst_sid);
                    let wire_offer_id = match src {
                        OfferSource::LocalViewer => src_offer_id,
                        OfferSource::RemoteHost { session_id: src_sid } => {
                            let rid = g.next_relay_offer_id;
                            g.next_relay_offer_id = rid.wrapping_add(1);
                            g.relay_offer_map.insert(rid, (src_sid, src_offer_id));
                            g.relay_offer_order.push_back(rid);
                            while g.relay_offer_order.len() > MAX_RELAY_OFFER_MAPPINGS {
                                if let Some(old) = g.relay_offer_order.pop_front() {
                                    g.relay_offer_map.remove(&old);
                                }
                            }
                            rid
                        }
                    };
                    Some((
                        ctrl_tx,
                        ControlMessage::ClipboardOfferAnnounce {
                            offer_id: wire_offer_id,
                            meta: ClipboardOfferMeta::Files {
                                entries: ent,
                                total_bytes: tb,
                                top_level_count: tlc,
                            },
                        },
                    ))
                }
            }
        };

        if let Some((tx, msg)) = msg_and_tx {
            let _ = tx.send(msg);
        }
    }

    /// Called on every `KeyScanCode` inside a remote session's input stream.
    /// Returns `true` if the `V` keyDown was intercepted to materialize un-pushed image/files
    /// from Local Viewer OR another remote Host A into `target_sid` before completing paste!
    #[allow(clippy::too_many_arguments)]
    pub fn maybe_intercept_remote_paste(
        self: &Arc<Self>,
        target_sid: u64,
        ctrl_down: bool,
        meta_down: bool,
        alt_down: bool,
        shift_down: bool,
        scan_code: u16,
        pressed: bool,
    ) -> bool {
        // Esc (0x01) cancels any in-flight on-demand clipboard paste push.
        if scan_code == 0x01 && pressed {
            let cancelled = {
                let mut g = self.state.lock();
                if let Some(c) = g.active_paste_cancel.take() {
                    c.store(true, Ordering::Release);
                    true
                } else {
                    false
                }
            };
            if cancelled {
                self.show_active_hud_note("已取消剪贴板按需同步".into());
            }
            return false;
        }

        // KeyV = PS/2 scan code 0x2F, pressed without Alt/Shift, with Ctrl or Cmd/Win.
        if scan_code != 0x2F || !pressed || alt_down || shift_down || (!ctrl_down && !meta_down) {
            return false;
        }
        if !self.sync_enabled.load(Ordering::Acquire) {
            return false;
        }

        let plan = {
            let mut g = self.state.lock();
            let Some(dst_ep) = g.sessions.get(&target_sid).cloned() else {
                return false;
            };
            if (dst_ep.granted_caps & CAP_CLIPBOARD_MEDIA) == 0 {
                return false;
            }
            let Some(ref latest) = g.latest else {
                return false;
            };
            if matches!(latest.source, OfferSource::RemoteHost { session_id } if session_id == target_sid)
                || latest.materialized_on.contains(&target_sid)
            {
                return false;
            }
            let hub_gen = latest.hub_gen;
            match &latest.content {
                GlobalOfferContent::Text(_) => return false,
                GlobalOfferContent::Image {
                    offer_id,
                    width,
                    height,
                    ..
                } => {
                    let offer_id = *offer_id;
                    let width = *width;
                    let height = *height;
                    let src_conn = match latest.source {
                        OfferSource::LocalViewer => None,
                        OfferSource::RemoteHost { session_id } => {
                            g.sessions.get(&session_id).map(|s| s.conn.clone())
                        }
                    };
                    if matches!(latest.source, OfferSource::RemoteHost { .. }) && src_conn.is_none()
                    {
                        return false;
                    }
                    let cancel = Arc::new(AtomicBool::new(false));
                    if let Some(prev) = g.active_paste_cancel.replace(Arc::clone(&cancel)) {
                        prev.store(true, Ordering::Release);
                    }
                    PastePlan::Image {
                        hub_gen,
                        offer_id,
                        width,
                        height,
                        src_conn,
                        dst_ep,
                        cancel,
                    }
                }
                GlobalOfferContent::Files {
                    offer_id,
                    entries,
                    total_bytes,
                    ..
                } => {
                    if (dst_ep.granted_caps & CAP_FILE_TRANSFER) == 0 {
                        return false;
                    }
                    let offer_id = *offer_id;
                    let total_bytes = *total_bytes;
                    // Batches larger than the 512 MiB / 128-item `CF_HDROP` staging cap rely on
                    // the Host's Windows OLE `CFSTR_FILECONTENTS` placeholder (already announced on
                    // focus!), so pass `Ctrl+V` straight through to Host Explorer for 8 GiB streaming!
                    if entries.len() > MAX_CLIPBOARD_FILE_BATCH_ITEMS
                        || total_bytes > MAX_CLIPBOARD_FILE_BATCH_BYTES
                    {
                        if (dst_ep.granted_caps & CAP_CLIPBOARD_LAZY) != 0 {
                            return false;
                        }
                        drop(g);
                        self.show_active_hud_note(
                            "文件超过 512MB/128项 剪贴板缓存上限，请拖入窗口或用[文件]传输".into(),
                        );
                        return false;
                    }
                    let src_conn = match latest.source {
                        OfferSource::LocalViewer => None,
                        OfferSource::RemoteHost { session_id } => {
                            g.sessions.get(&session_id).map(|s| s.conn.clone())
                        }
                    };
                    if matches!(latest.source, OfferSource::RemoteHost { .. }) && src_conn.is_none()
                    {
                        return false;
                    }
                    let cancel = Arc::new(AtomicBool::new(false));
                    if let Some(prev) = g.active_paste_cancel.replace(Arc::clone(&cancel)) {
                        prev.store(true, Ordering::Release);
                    }
                    PastePlan::Files {
                        hub_gen,
                        offer_id,
                        total_bytes,
                        src_conn,
                        dst_ep,
                        cancel,
                    }
                }
            }
        };

        let hub = Arc::clone(self);
        let use_meta = meta_down && !ctrl_down;
        self.rt.spawn(async move {
            hub.execute_deferred_remote_paste(plan, target_sid, use_meta)
                .await;
        });
        true
    }

    async fn execute_deferred_remote_paste(
        self: Arc<Self>,
        plan: PastePlan,
        target_sid: u64,
        use_meta: bool,
    ) {
        let (hub_gen, dst_ep, cancel, ok) = match plan {
            PastePlan::Image {
                hub_gen,
                offer_id,
                width,
                height,
                src_conn,
                dst_ep,
                cancel,
            } => {
                *dst_ep.hud_note.lock() = Some((
                    format!("正在按需同步粘贴图片 ({width}x{height})..."),
                    Instant::now(),
                ));
                dst_ep.hud_notify.notify_one();
                let res = if let Some(src) = src_conn {
                    relay_clipboard_image_between_peers(&src, offer_id, &dst_ep.conn)
                        .await
                        .map(|_| true)
                } else if let Some((w, h, png)) = self.local_store.get_image(offer_id) {
                    let gen = Arc::new(AtomicU64::new(1));
                    aether_net::send_clipboard_image(&dst_ep.conn, w, h, &png, &gen, 1).await
                } else {
                    Err(anyhow::anyhow!("本地剪贴板图片已失效"))
                };
                match res {
                    Ok(true) => (hub_gen, dst_ep, cancel, true),
                    Ok(false) => (hub_gen, dst_ep, cancel, false),
                    Err(err) => {
                        *dst_ep.hud_note.lock() =
                            Some((format!("剪贴板图片同步失败: {err}"), Instant::now()));
                        dst_ep.hud_notify.notify_one();
                        (hub_gen, dst_ep, cancel, false)
                    }
                }
            }
            PastePlan::Files {
                hub_gen,
                offer_id,
                total_bytes,
                src_conn,
                dst_ep,
                cancel,
            } => {
                if total_bytes >= 512 * 1024 {
                    *dst_ep.hud_note.lock() = Some((
                        format!(
                            "正在按需同步粘贴文件 ({})... (按 Esc 取消)",
                            format_bytes_short(total_bytes)
                        ),
                        Instant::now(),
                    ));
                    dst_ep.hud_notify.notify_one();
                }
                let note_p = Arc::clone(&dst_ep.hud_note);
                let wake_p = Arc::clone(&dst_ep.hud_notify);
                let mut last_pct = u64::MAX;
                let res = if let Some(src) = src_conn {
                    relay_clipboard_files_between_peers(
                        &src,
                        offer_id,
                        &dst_ep.conn,
                        &cancel,
                        move |sent, total| {
                            if total >= 512 * 1024 {
                                let pct = (sent * 100 / total.max(1)) / 10 * 10;
                                if pct != last_pct {
                                    last_pct = pct;
                                    *note_p.lock() = Some((
                                        format!("跨设备文件粘贴同步中 {pct}%... (按 Esc 取消)"),
                                        Instant::now(),
                                    ));
                                    wake_p.notify_one();
                                }
                            }
                        },
                    )
                    .await
                    .map(|opt| opt.is_some())
                } else if let Some(stored) = self.local_store.get_files(offer_id) {
                    let active_gen = Arc::new(AtomicU64::new(1));
                    let cancel_w = Arc::clone(&cancel);
                    let gen_w = Arc::clone(&active_gen);
                    let watcher = tokio::spawn(async move {
                        while !cancel_w.load(Ordering::Acquire) {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }
                        gen_w.store(2, Ordering::Release);
                    });
                    let send_res = aether_net::send_clipboard_files(
                        &dst_ep.conn,
                        &stored.roots,
                        &active_gen,
                        1,
                        move |sent, total| {
                            if total >= 512 * 1024 {
                                let pct = (sent * 100 / total.max(1)) / 10 * 10;
                                if pct != last_pct {
                                    last_pct = pct;
                                    *note_p.lock() = Some((
                                        format!("剪贴板文件粘贴同步中 {pct}%... (按 Esc 取消)"),
                                        Instant::now(),
                                    ));
                                    wake_p.notify_one();
                                }
                            }
                        },
                    )
                    .await;
                    watcher.abort();
                    send_res.map(|opt| opt.is_some())
                } else {
                    Err(anyhow::anyhow!("本地剪贴板文件已失效"))
                };
                match res {
                    Ok(true) => (hub_gen, dst_ep, cancel, true),
                    Ok(false) => (hub_gen, dst_ep, cancel, false),
                    Err(err) => {
                        *dst_ep.hud_note.lock() =
                            Some((format!("剪贴板文件同步失败: {err}"), Instant::now()));
                        dst_ep.hud_notify.notify_one();
                        (hub_gen, dst_ep, cancel, false)
                    }
                }
            }
        };

        {
            let mut g = self.state.lock();
            if g.active_paste_cancel
                .as_ref()
                .is_some_and(|c| Arc::ptr_eq(c, &cancel))
            {
                g.active_paste_cancel = None;
            }
            if ok {
                if let Some(ref mut latest) = g.latest {
                    if latest.hub_gen == hub_gen {
                        latest.materialized_on.insert(target_sid);
                    }
                }
            }
        }

        if !ok || cancel.load(Ordering::Acquire) {
            return;
        }

        // Allow Host's `apply_remote_files` / `apply_remote_image_png` a brief window to finish
        // `SetClipboardData` before sending the deferred paste chord.
        tokio::time::sleep(Duration::from_millis(45)).await;

        let still_on_target = self.window_focused.load(Ordering::Acquire)
            && self.active_session_id.load(Ordering::Acquire) == target_sid;
        if still_on_target {
            let (mod_sc, mod_ext) = if use_meta { (0x5Bu16, true) } else { (0x1Du16, false) };
            let _ = dst_ep.input_tx.send(InputEvent::KeyScanCode {
                scan_code: mod_sc,
                extended: mod_ext,
                pressed: true,
            });
            let _ = dst_ep.input_tx.send(InputEvent::KeyScanCode {
                scan_code: 0x2F,
                extended: false,
                pressed: true,
            });
            tokio::time::sleep(Duration::from_millis(18)).await;
            let _ = dst_ep.input_tx.send(InputEvent::KeyScanCode {
                scan_code: 0x2F,
                extended: false,
                pressed: false,
            });
            let _ = dst_ep.input_tx.send(InputEvent::KeyScanCode {
                scan_code: mod_sc,
                extended: mod_ext,
                pressed: false,
            });
            *dst_ep.hud_note.lock() = Some(("剪贴板内容已同步并自动粘贴".into(), Instant::now()));
            dst_ep.hud_notify.notify_one();
        } else {
            *dst_ep.hud_note.lock() = Some((
                "剪贴板内容已同步至远端，切回后可直接 Ctrl+V".into(),
                Instant::now(),
            ));
            dst_ep.hud_notify.notify_one();
        }
    }

    /// Triggered by the non-intrusive Control Center pill `"拉取远端文件..."` (for pasting into
    /// Windows WeChat/QQ/Chrome or unprivileged macOS Finder / Linux X11).
    pub fn trigger_manual_pull_to_local(self: &Arc<Self>) {
        if !self.sync_enabled.load(Ordering::Acquire) {
            return;
        }
        let target = {
            let g = self.state.lock();
            match g.latest.as_ref() {
                Some(GlobalClipboardOffer {
                    source: OfferSource::RemoteHost { session_id },
                    content:
                        GlobalOfferContent::Files {
                            offer_id,
                            total_bytes,
                            top_level_count,
                            ..
                        },
                    ..
                }) => Some((*session_id, *offer_id, *total_bytes, *top_level_count)),
                _ => None,
            }
        };
        let Some((src_sid, offer_id, total_bytes, top_level_count)) = target else {
            self.show_active_hud_note("当前没有待拉取的远端剪贴板文件".into());
            return;
        };
        let Some(conn) = self.session_conn(src_sid) else {
            self.show_active_hud_note("远端会话已断开，无法拉取剪贴板文件".into());
            return;
        };
        let Some(bridge) = self.local_bridge.lock().clone() else {
            self.show_active_hud_note("本机剪贴板不可用".into());
            return;
        };
        let hub = Arc::clone(self);
        self.show_active_hud_note(format!(
            "正在拉取远端剪贴板文件 ({top_level_count} 项 · {})...",
            format_bytes_short(total_bytes)
        ));
        self.rt.spawn(async move {
            let cancel = AtomicBool::new(false);
            let hub_p = Arc::clone(&hub);
            let mut last_pct = u64::MAX;
            match pull_clipboard_files_to_cache(
                &conn,
                offer_id,
                &hub.staging_root,
                &cancel,
                move |done, total| {
                    if total >= 512 * 1024 {
                        let pct = (done * 100 / total.max(1)) / 10 * 10;
                        if pct != last_pct {
                            last_pct = pct;
                            hub_p.show_active_hud_note(format!("拉取远端剪贴板文件 {pct}%..."));
                        }
                    }
                },
            )
            .await
            {
                Ok(Some((paths, _))) if !paths.is_empty() => {
                    let count = paths.len();
                    let _ = tokio::task::spawn_blocking(move || {
                        bridge.apply_remote_files(paths);
                    })
                    .await;
                    hub.set_remote_hint(None);
                    hub.show_active_hud_note(format!(
                        "已拉取 {count} 项文件至本机剪贴板，可直接 Ctrl+V 粘贴至微信/资源管理器"
                    ));
                }
                Ok(_) => {}
                Err(err) => {
                    hub.show_active_hud_note(format!("拉取远端剪贴板文件失败: {err}"));
                }
            }
        });
    }

    /// Serves an incoming reverse pull BiStream from a remote Host (`ClipboardPullImage`,
    /// `ClipboardPullFiles`, or `ClipboardPullFileRange` for Host OLE `IStream`!).
    /// Automatically resolves whether `offer_id` lives in `local_store` (Viewer local files) OR
    /// maps to another connected remote Host A (`relay_offer_map`, zero-disk Host A -> Host B!).
    pub async fn serve_incoming_pull_from_host(&self, dispatch: PeerBiStreamDispatch) {
        let allowed = self.sync_enabled.load(Ordering::Acquire);
        match dispatch {
            PeerBiStreamDispatch::ClipboardPullImage { mut tx, rx, offer_id } => {
                let relayed = self.resolve_relay_source(offer_id);
                if let Some((src_conn, src_oid)) = relayed {
                    if !allowed {
                        let _ = aether_net::write_file_frame(
                            &mut tx,
                            &aether_proto::FileTransferFrame::Accept {
                                accepted: false,
                                reason: Some("clipboard sync disabled".into()),
                            },
                        )
                        .await;
                        let _ = tx.finish();
                    } else if let Ok((w, h, png)) = pull_clipboard_image(&src_conn, src_oid).await {
                        let tmp_store = LocalClipboardOfferStore::new();
                        let (tmp_id, _) = tmp_store.register_image(w, h, png);
                        let _ = serve_clipboard_pull_image(tx, rx, &tmp_store, tmp_id, true).await;
                    } else {
                        let _ = aether_net::write_file_frame(
                            &mut tx,
                            &aether_proto::FileTransferFrame::Accept {
                                accepted: false,
                                reason: Some("source host clipboard image expired".into()),
                            },
                        )
                        .await;
                        let _ = tx.finish();
                    }
                } else {
                    let _ =
                        serve_clipboard_pull_image(tx, rx, &self.local_store, offer_id, allowed)
                            .await;
                }
            }
            PeerBiStreamDispatch::ClipboardPullFiles { tx, rx, offer_id } => {
                let relayed = self.resolve_relay_source(offer_id);
                if let Some((src_conn, src_oid)) = relayed {
                    let _ = relay_clipboard_pull_files_stream(
                        &src_conn,
                        src_oid,
                        tx,
                        rx,
                        allowed,
                    )
                    .await;
                } else {
                    let _ =
                        serve_clipboard_pull_files(tx, rx, &self.local_store, offer_id, allowed)
                            .await;
                }
            }
            PeerBiStreamDispatch::ClipboardPullFileRange {
                mut tx,
                rx,
                offer_id,
                entry_index,
                offset,
                len,
            } => {
                let relayed = self.resolve_relay_source(offer_id);
                if let Some((src_conn, src_oid)) = relayed {
                    if allowed {
                        let _ = relay_clipboard_file_range_stream(
                            &src_conn,
                            src_oid,
                            tx,
                            rx,
                            entry_index,
                            offset,
                            len,
                        )
                        .await;
                    } else {
                        let _ = aether_net::write_file_frame(
                            &mut tx,
                            &aether_proto::FileTransferFrame::ClipboardFileRangeData {
                                ok: false,
                                data: Vec::new(),
                                error: Some("clipboard sync disabled".into()),
                            },
                        )
                        .await;
                        let _ = tx.finish();
                    }
                } else {
                    let _ = serve_clipboard_pull_file_range(
                        tx,
                        rx,
                        &self.local_store,
                        offer_id,
                        entry_index,
                        offset,
                        len,
                        allowed,
                    )
                    .await;
                }
            }
            _ => {}
        }
    }

    fn resolve_relay_source(&self, wire_offer_id: u64) -> Option<(QuicConnection, u64)> {
        let g = self.state.lock();
        let &(src_sid, src_offer_id) = g.relay_offer_map.get(&wire_offer_id)?;
        let conn = g.sessions.get(&src_sid)?.conn.clone();
        Some((conn, src_offer_id))
    }
}

enum PastePlan {
    Image {
        hub_gen: u64,
        offer_id: u64,
        width: u32,
        height: u32,
        src_conn: Option<QuicConnection>,
        dst_ep: ClipboardSessionEndpoint,
        cancel: Arc<AtomicBool>,
    },
    Files {
        hub_gen: u64,
        offer_id: u64,
        total_bytes: u64,
        src_conn: Option<QuicConnection>,
        dst_ep: ClipboardSessionEndpoint,
        cancel: Arc<AtomicBool>,
    },
}

/// Pure modifier-state tracker used by `input_send_task` to detect remote `Ctrl+V` / `Cmd+V`.
#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct RemoteModifierState {
    pub ctrl_down: bool,
    pub meta_down: bool,
    pub alt_down: bool,
    pub shift_down: bool,
}

impl RemoteModifierState {
    pub fn update(&mut self, scan_code: u16, extended: bool, pressed: bool) {
        match (scan_code, extended) {
            (0x1D, _) => self.ctrl_down = pressed,
            (0x5B, true) | (0x5C, true) => self.meta_down = pressed,
            (0x38, _) => self.alt_down = pressed,
            (0x2A, false) | (0x36, false) => self.shift_down = pressed,
            _ => {}
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_remote_modifier_state_tracks_ctrl_cmd_alt_shift() {
        let mut st = RemoteModifierState::default();
        st.update(0x1D, false, true);
        assert!(st.ctrl_down && !st.meta_down);
        st.update(0x5B, true, true);
        assert!(st.meta_down);
        st.update(0x1D, false, false);
        assert!(!st.ctrl_down && st.meta_down);
        st.reset();
        assert!(!st.ctrl_down && !st.meta_down && !st.alt_down && !st.shift_down);
    }

    #[test]
    fn test_format_remote_files_hint_human_readable() {
        assert_eq!(format_remote_files_hint(2, 36 * 1024 * 1024), "拉取远端文件 (2 项 · 36.0 MB)");
        assert_eq!(
            format_remote_files_hint(1, 2 * 1024 * 1024 * 1024),
            "拉取远端文件 (1 项 · 2.00 GB)"
        );
    }
}
