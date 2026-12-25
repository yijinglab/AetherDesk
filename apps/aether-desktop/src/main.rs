#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod diagnostics;
mod host_power;
mod presenter;
mod presenter_helpers;
mod privacy_shield;
mod service_tray;
mod updater;
mod viewer_worker;

use aether_capture::DesktopCapturer;
use aether_crypto::{
    generate_6digit_passcode, DeviceIdentity, SavedPeerAuthStore, TrustedPeerStore,
    UnattendedPasscodeStore,
};
use aether_input::{enable_per_monitor_dpi_awareness, is_process_elevated};
#[cfg(not(target_os = "macos"))]
use aether_input::relaunch_as_admin_with_args;
use aether_net::{
    AetherNode, IncomingApprovalRequest, KnownPeerStore, ManualApprovalDecision,
    ManualApprovalHandler,
};
use aether_proto::format_short_code_pretty;
use aether_signal::{build_signal_router, SignalServerState};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Host 本机显示拓扑度量（主屏尺寸 + 显示器数量）的进程级缓存。
///
/// 这两个值只取决于 Host 自己，与入站对端无关。过去每个入站连接都会在 QUIC 握手前
/// 同步查一次（Windows 上是 `GetSystemMetrics` + DXGI 枚举；Linux 上可能还要起一次
/// `niri msg` 子进程），等于让每个未认证连接都能触发一次系统级查询。改为进程级缓存后：
/// - 缓存新鲜时直接读，入站连接不再触发任何阻塞查询；
/// - 刷新由 Host 自己的维护任务按 TTL 执行，多个并发刷新也只有一个真正执行系统查询；
/// - 刷新超时/失败时优先沿用旧值，再退回历史兜底值，保证首次连接行为不比改动前差。
struct ScreenMetricsCacheEntry {
    dims: (u32, u32),
    monitor_count: u8,
    sampled_at: Instant,
}

/// 显示拓扑变化频率很低（插拔显示器、改分辨率、VDD 虚拟屏创建/销毁），20s 的陈旧窗口
/// 足够短；而即便用了旧值，也只影响 Viewer 初始窗口估算，会话开始后 Host 会马上通过
/// `DisplayTopologyChanged` 下发真实拓扑。查询本身在 Windows 上是亚毫秒级系统调用，
/// Linux 上可能是一次合成器 IPC/子进程，20s 的刷新周期把这类开销压到可忽略。
const SCREEN_METRICS_TTL: Duration = Duration::from_secs(20);
const SCREEN_METRICS_FALLBACK: ((u32, u32), u8) = ((1920, 1080), 1);

static SCREEN_METRICS_CACHE: Mutex<Option<ScreenMetricsCacheEntry>> = Mutex::new(None);
static SCREEN_METRICS_REFRESH: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn read_screen_metrics_cache(allow_stale: bool) -> Option<((u32, u32), u8)> {
    let guard = SCREEN_METRICS_CACHE.lock();
    let entry = guard.as_ref()?;
    if allow_stale || entry.sampled_at.elapsed() < SCREEN_METRICS_TTL {
        Some((entry.dims, entry.monitor_count))
    } else {
        None
    }
}

fn refresh_screen_metrics_cache_blocking() -> ((u32, u32), u8) {
    // 串行化刷新：同时进来的一批连接里只有一个真正执行系统查询，其余拿到锁后直接读缓存。
    let _serialize = SCREEN_METRICS_REFRESH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(metrics) = read_screen_metrics_cache(false) {
        return metrics;
    }
    let dims = DesktopCapturer::primary_screen_dimensions();
    let monitor_count = DesktopCapturer::monitor_count();
    *SCREEN_METRICS_CACHE.lock() = Some(ScreenMetricsCacheEntry {
        dims,
        monitor_count,
        sampled_at: Instant::now(),
    });
    (dims, monitor_count)
}

/// Host 自己按 TTL 维护缓存，入站连接在稳态下只读缓存，不再触发任何阻塞查询。
/// 进程内只会启动一个维护任务（headless service 与 GUI host 不会同时运行）。
fn ensure_screen_metrics_cache_maintainer() {
    static START: std::sync::Once = std::sync::Once::new();
    START.call_once(|| {
        tokio::spawn(async {
            loop {
                let _ = tokio::task::spawn_blocking(refresh_screen_metrics_cache_blocking).await;
                tokio::time::sleep(SCREEN_METRICS_TTL).await;
            }
        });
    });
}

async fn screen_metrics_for_incoming_session() -> ((u32, u32), u8) {
    if let Some(metrics) = read_screen_metrics_cache(false) {
        return metrics;
    }
    // 只在维护任务尚未完成首轮刷新（或刷新失败/panic）时兜底同步查一次；等待上限与原先
    // 每个连接上的 400ms 超时一致，超时/panic 时优先用旧值，保证不会比改动前更差。
    match tokio::time::timeout(
        Duration::from_millis(400),
        tokio::task::spawn_blocking(refresh_screen_metrics_cache_blocking),
    )
    .await
    {
        Ok(Ok(metrics)) => metrics,
        _ => read_screen_metrics_cache(true).unwrap_or(SCREEN_METRICS_FALLBACK),
    }
}

#[cfg(target_os = "windows")]
mod win_timer {
    #[link(name = "winmm")]
    extern "system" {
        fn timeBeginPeriod(uPeriod: u32) -> u32;
        fn timeEndPeriod(uPeriod: u32) -> u32;
    }

    pub struct HighResTimerGuard(bool);

    impl HighResTimerGuard {
        pub fn enable_1ms() -> Self {
            // Match Sunshine/Moonlight: request 1ms OS scheduler resolution so 1-2ms sleeps do not
            // quantize to 15.6ms and wreck pacing / input latency.
            let ok = unsafe { timeBeginPeriod(1) == 0 };
            Self(ok)
        }
    }

    impl Drop for HighResTimerGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    let _ = timeEndPeriod(1);
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_timer {
    pub struct HighResTimerGuard;
    impl HighResTimerGuard {
        pub fn enable_1ms() -> Self {
            Self
        }
    }
}

slint::include_modules!();

pub(crate) fn app_data_dir(machine_scope: bool) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if machine_scope {
            let base = std::env::var_os("ProgramData")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));
            return base.join("AetherDesk");
        }
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("AetherDesk")
    }
    #[cfg(target_os = "macos")]
    {
        let _ = machine_scope;
        std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .map(|h| h.join("Library").join("Application Support").join("AetherDesk"))
            .unwrap_or_else(|| PathBuf::from("/Library/Application Support/AetherDesk"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = machine_scope;
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|x| !x.is_empty()) {
            return PathBuf::from(xdg).join("aetherdesk");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home).join(".local").join("share").join("aetherdesk");
        }
        PathBuf::from("/var/lib/aetherdesk")
    }
}

fn identity_key_path() -> PathBuf {
    app_data_dir(false).join("device_identity.dpapi")
}

fn settings_file_path() -> PathBuf {
    app_data_dir(false).join("signal_url.txt")
}

fn relay_settings_file_path() -> PathBuf {
    app_data_dir(false).join("relay_url.txt")
}

fn trusted_peers_path(machine_scope: bool) -> PathBuf {
    app_data_dir(machine_scope).join("trusted_peers.json")
}

fn unattended_passcode_path(machine_scope: bool) -> PathBuf {
    app_data_dir(machine_scope).join("unattended_passcode.dpapi")
}

fn saved_peer_auth_path(machine_scope: bool) -> PathBuf {
    app_data_dir(machine_scope).join("peer_credentials.dpapi")
}

/// User-scoped DPAPI peer credential store: writes strictly to per-user `%LOCALAPPDATA%`
/// (`dwFlags = 0`, user-bound DPAPI) so one local account's saved remote passwords are never
/// mirrored into `CRYPTPROTECT_LOCAL_MACHINE` (`C:\ProgramData`), while keeping read-only fallback
/// to legacy machine-scope entries during migration.
#[derive(Clone)]
struct DualScopeSavedPeerAuth {
    primary: SavedPeerAuthStore,
    legacy_fallback: Option<SavedPeerAuthStore>,
}

impl DualScopeSavedPeerAuth {
    fn new(use_machine_legacy_fallback: bool) -> Self {
        Self {
            primary: SavedPeerAuthStore::with_path(saved_peer_auth_path(false), false),
            legacy_fallback: use_machine_legacy_fallback
                .then(|| SavedPeerAuthStore::with_path(saved_peer_auth_path(true), true)),
        }
    }

    fn last_target(&self) -> Option<String> {
        self.primary.last_target().or_else(|| {
            self.legacy_fallback
                .as_ref()
                .and_then(SavedPeerAuthStore::last_target)
        })
    }

    fn get_passcode(&self, target: &str) -> Option<String> {
        self.primary.get_passcode(target).or_else(|| {
            self.legacy_fallback
                .as_ref()
                .and_then(|s| s.get_passcode(target))
        })
    }

    fn record_connect_attempt(&self, target: &str, passcode: &str) {
        let _ = self.primary.record_connect_attempt(target, passcode);
    }

    fn clear_passcode(&self, target: &str) {
        let _ = self.primary.clear_passcode(target);
        if let Some(ref fb) = self.legacy_fallback {
            let _ = fb.clear_passcode(target);
        }
    }

    fn remove_peer(&self, target: &str) {
        let _ = self.primary.remove_peer(target);
        if let Some(ref fb) = self.legacy_fallback {
            let _ = fb.remove_peer(target);
        }
    }
}

fn machine_identity_key_path() -> PathBuf {
    app_data_dir(true).join("device_identity.dpapi")
}

fn identity_unified_marker_path() -> PathBuf {
    app_data_dir(true).join("identity_unified_v1.marker")
}

fn service_cmd_path() -> PathBuf {
    app_data_dir(true).join("service_host_cmd.json")
}

fn service_status_path() -> PathBuf {
    app_data_dir(true).join("service_host_status.json")
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn write_json_atomic<T: Serialize>(path: &Path, val: &T) {
    let Ok(bytes) = serde_json::to_vec_pretty(val) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if std::fs::write(&tmp, &bytes).is_ok() {
        for _ in 0..3 {
            if std::fs::rename(&tmp, path).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = std::fs::remove_file(&tmp);
    }
    let _ = std::fs::write(path, &bytes);
}

fn read_json_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PendingApprovalIpc {
    pub request_id: u64,
    pub viewer_short_code: String,
    pub viewer_endpoint_hex: String,
    pub auth_method: String,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ServiceHostCommand {
    pub cmd_seq: u64,
    pub active_passcode: String,
    pub auto_rotate_passcode: bool,
    pub disconnect_seq: u64,
    pub signal_url: String,
    pub relay_url: String,
    pub unattended_seq: u64,
    #[serde(default)]
    pub issued_at_unix_ms: u64,
    #[serde(default)]
    pub prepare_update_restart_seq: u64,
    #[serde(default)]
    pub require_manual_approval: bool,
    #[serde(default)]
    pub approval_response_id: u64,
    #[serde(default)]
    pub approval_accepted: bool,
    #[serde(default)]
    pub republish_lease_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ServiceHostStatus {
    pub version: String,
    pub pid: u32,
    pub updated_at_unix_ms: u64,
    pub short_code: String,
    pub direct_ticket: String,
    pub status_text: String,
    pub active_sharing_banner: String,
    pub active_passcode: String,
    pub passcode_rotate_seq: u64,
    #[serde(default)]
    pub pending_approval: Option<PendingApprovalIpc>,
}

fn format_hex_fingerprint(hex_str: &str) -> String {
    let clean: String = hex_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() > 24 {
        format!("{}...{}", &clean[..12], &clean[clean.len() - 8..])
    } else {
        clean
    }
}

enum ActiveApprovalTarget {
    Local(tokio::sync::oneshot::Sender<bool>),
    Service { request_id: u64 },
}

struct ActiveGuiApproval {
    token: u64,
    target: ActiveApprovalTarget,
}

/// Coordinates Host-side secondary confirmation modals inside the Launcher GUI for both
/// in-process interactive Host sessions and `AetherDeskSvc` (`--headless-host`) IPC requests.
struct GuiApprovalPromptController {
    active: Mutex<Option<ActiveGuiApproval>>,
    token_seq: AtomicU64,
    last_answered_service_req_id: AtomicU64,
    ui_weak: slint::Weak<MainWindow>,
    ipc_cmd: Arc<GuiServiceCmdSync>,
}

impl GuiApprovalPromptController {
    fn new(ui_weak: slint::Weak<MainWindow>, ipc_cmd: Arc<GuiServiceCmdSync>) -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(None),
            token_seq: AtomicU64::new(0),
            last_answered_service_req_id: AtomicU64::new(0),
            ui_weak,
            ipc_cmd,
        })
    }

    fn present_local(
        self: &Arc<Self>,
        req: IncomingApprovalRequest,
    ) -> tokio::sync::oneshot::Receiver<bool> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let token = self.token_seq.fetch_add(1, Ordering::AcqRel) + 1;
        *self.active.lock() = Some(ActiveGuiApproval {
            token,
            target: ActiveApprovalTarget::Local(tx),
        });
        let caller_code = format_short_code_pretty(&req.viewer_short_code);
        let caller_pubkey = format_hex_fingerprint(&hex::encode(req.viewer_endpoint_id));
        let auth_method = if req.via_trusted_whitelist {
            "公钥白名单已验证".to_string()
        } else {
            "连接密码已验证".to_string()
        };
        self.open_modal_with_countdown(token, caller_code, caller_pubkey, auth_method, 30);
        rx
    }

    fn present_service_ipc(self: &Arc<Self>, pending: &PendingApprovalIpc) {
        if self.last_answered_service_req_id.load(Ordering::Acquire) == pending.request_id {
            return;
        }
        {
            let guard = self.active.lock();
            if let Some(ActiveGuiApproval {
                target: ActiveApprovalTarget::Service { request_id },
                ..
            }) = guard.as_ref()
            {
                if *request_id == pending.request_id {
                    return;
                }
            }
        }
        let remaining_ms = pending.expires_at_unix_ms.saturating_sub(now_unix_ms());
        if remaining_ms == 0 {
            return;
        }
        let initial_secs = remaining_ms.div_ceil(1000).clamp(1, 30) as i32;
        let token = self.token_seq.fetch_add(1, Ordering::AcqRel) + 1;
        *self.active.lock() = Some(ActiveGuiApproval {
            token,
            target: ActiveApprovalTarget::Service {
                request_id: pending.request_id,
            },
        });
        let caller_code = format_short_code_pretty(&pending.viewer_short_code);
        let caller_pubkey = format_hex_fingerprint(&pending.viewer_endpoint_hex);
        self.open_modal_with_countdown(
            token,
            caller_code,
            caller_pubkey,
            pending.auth_method.clone(),
            initial_secs,
        );
    }

    fn dismiss_service_if_cleared(&self, active_service_req_id: Option<u64>) {
        let should_close = {
            let mut guard = self.active.lock();
            match guard.as_ref() {
                Some(ActiveGuiApproval {
                    target: ActiveApprovalTarget::Service { request_id },
                    ..
                }) if active_service_req_id != Some(*request_id) => {
                    *guard = None;
                    true
                }
                _ => false,
            }
        };
        if should_close {
            let ui_cb = self.ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = ui_cb.upgrade() {
                    w.set_approval_modal_open(false);
                }
            });
        }
    }

    fn respond(&self, accepted: bool) {
        let active = self.active.lock().take();
        let ui_cb = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = ui_cb.upgrade() {
                w.set_approval_modal_open(false);
                w.set_status_text(
                    if accepted {
                        "已接受远程控制请求"
                    } else {
                        "已拒绝远程控制请求"
                    }
                    .into(),
                );
            }
        });
        if let Some(item) = active {
            match item.target {
                ActiveApprovalTarget::Local(tx) => {
                    let _ = tx.send(accepted);
                }
                ActiveApprovalTarget::Service { request_id } => {
                    self.last_answered_service_req_id
                        .store(request_id, Ordering::Release);
                    self.ipc_cmd.update(|c| {
                        c.approval_response_id = request_id;
                        c.approval_accepted = accepted;
                    });
                }
            }
        }
    }

    fn open_modal_with_countdown(
        self: &Arc<Self>,
        token: u64,
        caller_code: String,
        caller_pubkey: String,
        auth_method: String,
        initial_secs: i32,
    ) {
        let ui_open = self.ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = ui_open.upgrade() {
                w.set_approval_caller_code(caller_code.into());
                w.set_approval_caller_pubkey(caller_pubkey.into());
                w.set_approval_auth_method(auth_method.into());
                w.set_approval_remaining_secs(initial_secs);
                w.set_approval_modal_open(true);
                let _ = w.show();
                service_tray::bring_main_window_to_front();
            }
        });

        let ctrl = Arc::clone(self);
        std::thread::spawn(move || {
            for rem in (0..initial_secs).rev() {
                std::thread::sleep(Duration::from_secs(1));
                let still_active = {
                    let guard = ctrl.active.lock();
                    guard.as_ref().is_some_and(|a| a.token == token)
                };
                if !still_active {
                    break;
                }
                if rem == 0 {
                    let expired = {
                        let mut guard = ctrl.active.lock();
                        if guard.as_ref().is_some_and(|a| a.token == token) {
                            guard.take()
                        } else {
                            None
                        }
                    };
                    if let Some(ActiveGuiApproval {
                        target: ActiveApprovalTarget::Service { request_id },
                        ..
                    }) = expired
                    {
                        ctrl.last_answered_service_req_id
                            .store(request_id, Ordering::Release);
                    }
                    let ui_exp = ctrl.ui_weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = ui_exp.upgrade() {
                            w.set_approval_remaining_secs(0);
                            w.set_approval_modal_open(false);
                            w.set_status_text("远程控制二次验证超时，已自动拒绝".into());
                        }
                    });
                    break;
                }
                let ui_tick = ctrl.ui_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = ui_tick.upgrade() {
                        w.set_approval_remaining_secs(rem);
                    }
                });
            }
        });
    }
}

struct GuiServiceCmdSync {
    state: Mutex<ServiceHostCommand>,
}

impl GuiServiceCmdSync {
    fn new(mut initial: ServiceHostCommand) -> Self {
        initial.issued_at_unix_ms = now_unix_ms();
        write_json_atomic(&service_cmd_path(), &initial);
        Self {
            state: Mutex::new(initial),
        }
    }

    fn update(&self, f: impl FnOnce(&mut ServiceHostCommand)) {
        let snapshot = {
            let mut g = self.state.lock();
            g.cmd_seq = g.cmd_seq.wrapping_add(1).max(1);
            g.issued_at_unix_ms = now_unix_ms();
            f(&mut g);
            g.clone()
        };
        write_json_atomic(&service_cmd_path(), &snapshot);
    }
}

fn update_passcode_lease_path(machine_scope: bool) -> PathBuf {
    app_data_dir(machine_scope).join("update_passcode_lease.dpapi")
}

/// Seals the current 6-digit temporary passcode into a one-time, version-bound, short-TTL (120s)
/// DPAPI lease strictly for a verified self-update restart.
fn save_one_time_update_passcode_lease(passcode: &str, target_version: &str) {
    let now_ms = now_unix_ms();
    for machine_scope in [true, false] {
        let path = update_passcode_lease_path(machine_scope);
        if let Ok(sealed) =
            aether_crypto::seal_update_passcode_lease(passcode, target_version, now_ms, machine_scope)
        {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&path, sealed);
        }
    }
}

/// Unconditionally deletes any leftover update passcode lease files on normal launches/exits.
fn clear_one_time_update_passcode_lease() {
    for machine_scope in [true, false] {
        let _ = std::fs::remove_file(update_passcode_lease_path(machine_scope));
    }
}

/// Consumes (reads and immediately deletes) the one-time DPAPI update passcode lease strictly when
/// relaunched with `--after-update`, verifying version match & 120s TTL.
fn consume_one_time_update_passcode_lease() -> Option<String> {
    let now_ms = now_unix_ms();
    let mut restored: Option<String> = None;
    for machine_scope in [true, false] {
        let path = update_passcode_lease_path(machine_scope);
        if let Ok(bytes) = std::fs::read(&path) {
            let _ = std::fs::remove_file(&path);
            if restored.is_none() {
                restored = aether_crypto::unseal_update_passcode_lease(
                    &bytes,
                    env!("CARGO_PKG_VERSION"),
                    now_ms,
                    120_000,
                );
            }
        }
    }
    restored
}

fn update_viewer_lease_path(machine_scope: bool) -> PathBuf {
    app_data_dir(machine_scope).join("update_viewer_relaunch_lease.dpapi")
}

/// Seals active `--internal-viewer` launch specs into a one-time, version-bound, 120s-TTL DPAPI
/// lease strictly for a verified self-update restart so open remote windows automatically reload
/// onto the newly updated binary.
fn save_one_time_update_viewer_lease(
    specs: &[viewer_worker::ViewerLaunchSpec],
    target_version: &str,
) {
    if specs.is_empty() {
        return;
    }
    let Ok(specs_json) = serde_json::to_vec(specs) else {
        return;
    };
    let now_ms = now_unix_ms();
    for machine_scope in [true, false] {
        let path = update_viewer_lease_path(machine_scope);
        if let Ok(sealed) = aether_crypto::seal_update_viewer_relaunch_lease(
            &specs_json,
            target_version,
            now_ms,
            machine_scope,
        ) {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&path, sealed);
        }
    }
}

fn clear_one_time_update_viewer_lease() {
    for machine_scope in [true, false] {
        let _ = std::fs::remove_file(update_viewer_lease_path(machine_scope));
    }
}

fn consume_one_time_update_viewer_lease() -> Vec<viewer_worker::ViewerLaunchSpec> {
    let now_ms = now_unix_ms();
    let mut restored: Option<Vec<viewer_worker::ViewerLaunchSpec>> = None;
    for machine_scope in [true, false] {
        let path = update_viewer_lease_path(machine_scope);
        if let Ok(bytes) = std::fs::read(&path) {
            let _ = std::fs::remove_file(&path);
            if restored.is_none() {
                if let Some(raw_json) = aether_crypto::unseal_update_viewer_relaunch_lease(
                    &bytes,
                    env!("CARGO_PKG_VERSION"),
                    now_ms,
                    120_000,
                ) {
                    restored = serde_json::from_slice(&raw_json).ok();
                }
            }
        }
    }
    restored.unwrap_or_default()
}

fn lookup_peer_alias(store: &KnownPeerStore, target: &str) -> String {
    let Ok(norm) = aether_proto::normalize_short_code(target) else {
        return String::new();
    };
    store
        .list()
        .into_iter()
        .find(|p| p.short_code == norm)
        .map(|p| p.alias.trim().to_string())
        .unwrap_or_default()
}

fn launch_viewer_with_ui_callbacks(
    mut spec: viewer_worker::ViewerLaunchSpec,
    ui_weak: slint::Weak<MainWindow>,
    kp_conn: Arc<KnownPeerStore>,
    pa_conn: Arc<DualScopeSavedPeerAuth>,
) {
    if spec.peer_alias.trim().is_empty() {
        spec.peer_alias = lookup_peer_alias(&kp_conn, &spec.target);
    }
    let target_for_evt = spec.target.clone();
    viewer_worker::spawn_remote_viewer_process(spec, move |event| {
        let ui_cb = ui_weak.clone();
        let kp_cb = kp_conn.clone();
        let pa_cb = pa_conn.clone();
        let target_cb = target_for_evt.clone();
        let _ = slint::invoke_from_event_loop(move || {
            let Some(w) = ui_cb.upgrade() else {
                return;
            };
            match event {
                viewer_worker::ViewerProcessEvent::Connecting { target_label } => {
                    w.set_status_text(format!("正在连接 {target_label}...").into());
                }
                viewer_worker::ViewerProcessEvent::Connected { target_label } => {
                    kp_cb.update_status(&target_cb, "已连接");
                    refresh_known_peers_ui(&w, &kp_cb);
                    w.set_status_text(format!("已连接 {target_label}").into());
                }
                viewer_worker::ViewerProcessEvent::SessionEnded { target_label } => {
                    kp_cb.update_status(&target_cb, "已连接");
                    refresh_known_peers_ui(&w, &kp_cb);
                    w.set_status_text(format!("远控会话已结束 ({target_label})").into());
                }
                viewer_worker::ViewerProcessEvent::WrongPasscode {
                    target_label,
                    was_empty,
                } => {
                    pa_cb.clear_passcode(&target_cb);
                    kp_cb.update_status(&target_cb, "密码错误");
                    refresh_known_peers_ui(&w, &kp_cb);
                    w.set_remote_passcode_input("".into());
                    w.set_status_text(format!("连接密码错误 ({target_label})").into());
                    w.set_connect_error_title("连接密码错误".into());
                    let detail = if was_empty {
                        format!(
                            "无法连接设备 {target_label}：未输入连接密码，且本机公钥尚未加入对方「受信任控制端白名单」。请输入对方连接密码后重试。"
                        )
                    } else {
                        format!(
                            "无法连接设备 {target_label}：连接密码错误或对方临时连接密码已刷新，请核对并重新输入对方最新连接密码。"
                        )
                    };
                    w.set_connect_error_detail(detail.into());
                    w.set_connect_error_open(true);
                }
                viewer_worker::ViewerProcessEvent::ManualApprovalRejected {
                    target_label,
                    timed_out,
                } => {
                    kp_cb.update_status(
                        &target_cb,
                        if timed_out { "确认超时" } else { "对方拒绝" },
                    );
                    refresh_known_peers_ui(&w, &kp_cb);
                    let (title, detail, status) = if timed_out {
                        (
                            "等待对方确认超时",
                            format!(
                                "设备 {target_label} 开启了连接二次验证，30 秒内未确认接受，连接已自动取消。"
                            ),
                            format!("等待设备 {target_label} 二次确认超时"),
                        )
                    } else {
                        (
                            "对方拒绝了远程控制",
                            format!("设备 {target_label} 已手动拒绝本次远程控制请求。"),
                            format!("设备 {target_label} 拒绝了本次远程控制"),
                        )
                    };
                    w.set_status_text(status.into());
                    w.set_connect_error_title(title.into());
                    w.set_connect_error_detail(detail.into());
                    w.set_connect_error_open(true);
                }
                viewer_worker::ViewerProcessEvent::ConnectionFailed {
                    target_label: _,
                    zh_message,
                } => {
                    w.set_status_text(zh_message.clone().into());
                    w.set_connect_error_title("连接失败".into());
                    w.set_connect_error_detail(zh_message.into());
                    w.set_connect_error_open(true);
                }
            }
        });
    });
}

/// Unifies `%LOCALAPPDATA%\AetherDesk` and `C:\ProgramData\AetherDesk` into a single canonical
/// machine-scoped identity & config directory so the interactive GUI, `--internal-viewer`, and
/// `AetherDeskSvc` (`NT AUTHORITY\SYSTEM`) always share the exact same 9-digit Short Code,
/// Ed25519 public key, trusted device whitelist, unattended password, and Signal/Relay endpoints.
pub(crate) fn unify_machine_identity_and_settings() -> anyhow::Result<DeviceIdentity> {
    service_tray::ensure_shared_programdata_acl(&app_data_dir(true));
    let marker = identity_unified_marker_path();
    let user_key = identity_key_path();
    let mach_key = machine_identity_key_path();

    if !marker.exists() {
        let migrated_id = if user_key.exists() {
            DeviceIdentity::load_or_create(&user_key).ok()
        } else if mach_key.exists() {
            DeviceIdentity::load_or_create_with_scope(&mach_key, true).ok()
        } else {
            None
        };
        let id = match migrated_id {
            Some(id) => id,
            None => DeviceIdentity::generate_ephemeral(),
        };
        if id.save_with_scope(&mach_key, true).is_ok() {
            // Migrate user settings, trusted peers, and unattended password into ProgramData
            if let Some(pwd) = UnattendedPasscodeStore::with_path(unattended_passcode_path(false), false).load() {
                let _ = UnattendedPasscodeStore::with_path(unattended_passcode_path(true), true).save(&pwd);
            }
            let user_trusted = TrustedPeerStore::with_path(trusted_peers_path(false)).list();
            let mach_trusted = TrustedPeerStore::with_path(trusted_peers_path(true));
            for entry in user_trusted {
                let _ = mach_trusted.trust_hex(&entry.endpoint_id_hex, entry.alias);
            }
            for fname in [
                "signal_url.txt",
                "relay_url.txt",
                "relay_control_token.txt",
                "auto_rotate_passcode.txt",
                "require_manual_approval.txt",
                "degrade_policy.txt",
            ] {
                let src = app_data_dir(false).join(fname);
                let dst = app_data_dir(true).join(fname);
                if let Ok(raw) = std::fs::read_to_string(&src) {
                    if !raw.trim().is_empty() {
                        let _ = std::fs::write(&dst, raw.trim());
                    }
                }
            }
            let _ = std::fs::write(&marker, "1");
            return Ok(id);
        }
    }

    DeviceIdentity::load_or_create_with_scope(&mach_key, true)
        .or_else(|_| DeviceIdentity::load_or_create(&user_key))
        .map_err(Into::into)
}

fn minimize_tray_settings_path() -> PathBuf {
    app_data_dir(false).join("minimize_to_tray.txt")
}

fn load_saved_minimize_to_tray() -> bool {
    std::fs::read_to_string(minimize_tray_settings_path())
        .ok()
        .map(|s| !matches!(s.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or(true)
}

fn save_minimize_to_tray(enabled: bool) {
    let path = minimize_tray_settings_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, if enabled { "1" } else { "0" });
}

fn read_nonempty_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn load_saved_signal_url() -> Option<String> {
    read_nonempty_trimmed(&app_data_dir(true).join("signal_url.txt"))
        .or_else(|| read_nonempty_trimmed(&settings_file_path()))
}

fn save_signal_url_locally(url: &str) {
    let trimmed = url.trim();
    for path in [settings_file_path(), app_data_dir(true).join("signal_url.txt")] {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, trimmed);
    }
}

pub(crate) fn load_saved_relay_url() -> Option<String> {
    read_nonempty_trimmed(&app_data_dir(true).join("relay_url.txt"))
        .or_else(|| read_nonempty_trimmed(&relay_settings_file_path()))
        .or_else(|| {
            std::env::var("AETHER_RELAY_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn save_relay_url_locally(url: &str) {
    let trimmed = url.trim();
    for path in [relay_settings_file_path(), app_data_dir(true).join("relay_url.txt")] {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, trimmed);
    }
}

fn relay_token_settings_file_path() -> PathBuf {
    app_data_dir(false).join("relay_control_token.txt")
}

pub(crate) fn load_saved_relay_control_token() -> Option<String> {
    if let Ok(raw) = std::fs::read_to_string(app_data_dir(true).join("relay_control_token.txt")) {
        let trimmed = raw.trim().to_string();
        return if trimmed.is_empty() { None } else { Some(trimmed) };
    }
    if let Ok(raw) = std::fs::read_to_string(relay_token_settings_file_path()) {
        let trimmed = raw.trim().to_string();
        return if trimmed.is_empty() { None } else { Some(trimmed) };
    }
    std::env::var("AETHER_RELAY_CONTROL_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn save_relay_control_token_locally(token: &str) {
    let trimmed = token.trim();
    for path in [
        relay_token_settings_file_path(),
        app_data_dir(true).join("relay_control_token.txt"),
    ] {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, trimmed);
    }
}

fn auto_rotate_settings_file_path() -> PathBuf {
    app_data_dir(false).join("auto_rotate_passcode.txt")
}

fn load_saved_auto_rotate_passcode() -> bool {
    std::fs::read_to_string(app_data_dir(true).join("auto_rotate_passcode.txt"))
        .or_else(|_| std::fs::read_to_string(auto_rotate_settings_file_path()))
        .ok()
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn save_auto_rotate_passcode(enabled: bool) {
    let val = if enabled { "1" } else { "0" };
    for path in [
        auto_rotate_settings_file_path(),
        app_data_dir(true).join("auto_rotate_passcode.txt"),
    ] {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, val);
    }
}

fn manual_approval_settings_path(machine_scope: bool) -> PathBuf {
    app_data_dir(machine_scope).join("require_manual_approval.txt")
}

fn load_saved_manual_approval() -> bool {
    std::fs::read_to_string(manual_approval_settings_path(true))
        .or_else(|_| std::fs::read_to_string(manual_approval_settings_path(false)))
        .ok()
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn save_manual_approval(enabled: bool) {
    let val = if enabled { "1" } else { "0" };
    for path in [
        manual_approval_settings_path(false),
        manual_approval_settings_path(true),
    ] {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, val);
    }
}

fn degrade_policy_settings_path() -> PathBuf {
    app_data_dir(false).join("degrade_policy.txt")
}

fn load_saved_fluid_motion() -> bool {
    std::fs::read_to_string(degrade_policy_settings_path())
        .ok()
        .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "fluid" | "true"))
}

fn save_fluid_motion_locally(fluid: bool) {
    let path = degrade_policy_settings_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, if fluid { "fluid" } else { "office" });
}

#[derive(Clone)]
struct ActiveHostSession {
    id: u64,
    stop_flag: Arc<AtomicBool>,
    updating_restart: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    done_notify: Arc<tokio::sync::Notify>,
}

fn fps_from_index(index: i32) -> u8 {
    match index {
        1 => 30,
        2 => 60,
        3 => 90,
        4 => 120,
        _ => 0,
    }
}

fn parse_bitrate_mbps(raw: &str) -> u32 {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return 0;
    }
    trimmed
        .parse::<u32>()
        .ok()
        .map(|v| v.clamp(1, 1000))
        .unwrap_or(0)
}

fn is_plausible_http_url(raw: &str) -> bool {
    let s = raw.trim();
    let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) else {
        return false;
    };
    if s.chars().any(char::is_whitespace) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.ends_with(':') || authority.ends_with('.') {
        return false;
    }
    if let Some((_, port_str)) = authority.rsplit_once(':') {
        if !authority.contains(']') && (port_str.is_empty() || port_str.parse::<u16>().is_err()) {
            return false;
        }
    }
    true
}

async fn apply_signal_and_relay_live(
    node: AetherNode,
    url_str: String,
    relay_str: String,
    ui_inner: slint::Weak<MainWindow>,
) {
    save_signal_url_locally(&url_str);
    save_relay_url_locally(&relay_str);
    let _ = std::fs::create_dir_all(app_data_dir(true));
    let _ = std::fs::write(app_data_dir(true).join("signal_url.txt"), url_str.trim());
    let _ = std::fs::write(app_data_dir(true).join("relay_url.txt"), relay_str.trim());
    if let Err(err) = node.set_custom_relay(Some(relay_str.clone())).await {
        let msg = format!("中继地址无效: {err}");
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = ui_inner.upgrade() {
                w.set_status_text(msg.into());
            }
        });
        return;
    }
    match node.set_signal_server_url(Some(url_str.clone())) {
        Ok(()) => {
            // Brief settle wait so net-report populates the switched relay URL & QAD endpoints.
            tokio::time::sleep(Duration::from_millis(250)).await;
            let res = node.publish_lease_once().await;
            let ticket = node.export_direct_ticket();
            let relay_desc = node.active_relay_summary();
            let msg = match res {
                Ok(()) => format!("已生效: 信令={url_str} | 中继={relay_desc}"),
                Err(err) => {
                    format!("中继已就绪 ({relay_desc})，信令注册失败: {err}")
                }
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = ui_inner.upgrade() {
                    w.set_direct_ticket(ticket.into());
                    w.set_status_text(msg.into());
                }
            });
        }
        Err(err) => {
            let msg = format!("信令地址无效: {err}");
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = ui_inner.upgrade() {
                    w.set_status_text(msg.into());
                }
            });
        }
    }
}

fn refresh_known_peers_ui(ui: &MainWindow, store: &KnownPeerStore) {
    let all = store.list();
    ui.set_total_known_peers(all.len() as i32);
    let recent_items: Vec<KnownPeerItem> = all
        .iter()
        .take(3)
        .map(|p| KnownPeerItem {
            short_code: format_short_code_pretty(&p.short_code).into(),
            alias: p.alias.clone().into(),
            favorite: p.favorite,
            status: p.last_status.clone().into(),
        })
        .collect();
    ui.set_recent_peers(slint::ModelRc::new(slint::VecModel::from(recent_items)));
    let q_raw = ui.get_peer_search_query().to_string();
    let q = q_raw.trim().to_ascii_lowercase();
    let q_digits: String = q.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let fav_only = ui.get_peer_filter_favorites();
    let items: Vec<KnownPeerItem> = all
        .into_iter()
        .filter(|p| !fav_only || p.favorite)
        .filter(|p| {
            if q.is_empty() {
                return true;
            }
            let code_pretty = format_short_code_pretty(&p.short_code).to_ascii_lowercase();
            let code_digits: String = p
                .short_code
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            p.alias.to_ascii_lowercase().contains(&q)
                || code_pretty.contains(&q)
                || (!q_digits.is_empty() && code_digits.contains(&q_digits))
        })
        .map(|p| KnownPeerItem {
            short_code: format_short_code_pretty(&p.short_code).into(),
            alias: p.alias.into(),
            favorite: p.favorite,
            status: p.last_status.into(),
        })
        .collect();
    ui.set_known_peers(slint::ModelRc::new(slint::VecModel::from(items)));
}

fn refresh_trusted_peers_ui(ui: &MainWindow, store: &TrustedPeerStore) {
    let items: Vec<TrustedPeerItem> = store
        .list()
        .into_iter()
        .map(|t| TrustedPeerItem {
            endpoint_id: t.endpoint_id_hex.into(),
            short_code: format_short_code_pretty(&t.short_code).into(),
            alias: t.alias.into(),
        })
        .collect();
    ui.set_trusted_peers(slint::ModelRc::new(slint::VecModel::from(items)));
}

/// Headless SYSTEM-session host worker spawned by the Windows Service (`AetherDeskSvc`)
/// to serve Lock Screen / Winlogon / UAC Secure Desktop sessions with live GUI IPC sync.
fn run_headless_service_host() -> anyhow::Result<()> {
    service_tray::ensure_shared_programdata_acl(&app_data_dir(true));
    service_tray::ensure_software_sas_policy();
    let _ = aether_vdd::VddController::new().cleanup_stale_owned_display();
    let _ = aether_vdd::host::capture_and_save_host_display_profile();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let identity = Arc::new(DeviceIdentity::load_or_create_with_scope(
        &machine_identity_key_path(),
        true,
    )?);
    let trusted_store = Arc::new(TrustedPeerStore::with_path(trusted_peers_path(true)));
    let unattended_store = Arc::new(UnattendedPasscodeStore::with_path(
        unattended_passcode_path(true),
        true,
    ));

    let init_cmd = read_json_file::<ServiceHostCommand>(&service_cmd_path());
    // Adopt GUI's command passcode at service boot ONLY if written within the last 30s (e.g.
    // right after a self-update restart or service start from GUI); cold OS reboots MUST always
    // start with a brand-new temporary passcode.
    let init_passcode = init_cmd
        .as_ref()
        .filter(|c| c.issued_at_unix_ms > 0 && now_unix_ms().saturating_sub(c.issued_at_unix_ms) <= 90_000)
        .map(|c| c.active_passcode.trim().to_string())
        .filter(|p| p.len() == 6 && p.chars().all(|ch| ch.is_ascii_digit()))
        .unwrap_or_else(generate_6digit_passcode);
    let init_auto_rotate = init_cmd
        .as_ref()
        .map(|c| c.auto_rotate_passcode)
        .unwrap_or_else(load_saved_auto_rotate_passcode);
    let init_require_approval = init_cmd
        .as_ref()
        .map(|c| c.require_manual_approval)
        .unwrap_or_else(load_saved_manual_approval);
    let active_passcode = Arc::new(RwLock::new(init_passcode));
    let auto_rotate_passcode = Arc::new(AtomicBool::new(init_auto_rotate));
    let require_manual_approval = Arc::new(AtomicBool::new(init_require_approval));
    let unattended_passcode = Arc::new(RwLock::new(unattended_store.load()));

    let sig_url = init_cmd
        .as_ref()
        .map(|c| c.signal_url.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(load_saved_signal_url);
    let relay_url = init_cmd
        .as_ref()
        .map(|c| c.relay_url.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(load_saved_relay_url);

    rt.block_on(async move {
        let short_code = identity.short_code().to_string();
        let node = AetherNode::bind(identity, sig_url.clone(), relay_url.clone()).await?;
        let _ = tokio::time::timeout(Duration::from_millis(1500), node.endpoint().online()).await;
        let _ = node.publish_lease_once().await;
        let node_repub = node.clone();
        tokio::spawn(async move {
            for delay_ms in [1200u64, 2300u64] {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let _ = node_repub.publish_lease_once().await;
            }
        });

        let active_session: Arc<Mutex<Option<ActiveHostSession>>> = Arc::new(Mutex::new(None));
        #[cfg(unix)]
        {
            let sess_sig = active_session.clone();
            tokio::spawn(async move {
                use tokio::signal::unix::{signal, SignalKind};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                let mut sigint = signal(SignalKind::interrupt()).ok();
                let mut sighup = signal(SignalKind::hangup()).ok();
                tokio::select! {
                    _ = async {
                        match sigterm.as_mut() {
                            Some(s) => {
                                s.recv().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {}
                    _ = async {
                        match sigint.as_mut() {
                            Some(s) => {
                                s.recv().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {}
                    _ = async {
                        match sighup.as_mut() {
                            Some(s) => {
                                s.recv().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {}
                }
                tracing::info!(
                    "headless host received termination signal; tearing down virtual displays"
                );
                let maybe_sess = sess_sig.lock().clone();
                if let Some(sess) = maybe_sess {
                    sess.stop_flag.store(true, Ordering::Relaxed);
                    let deadline = Instant::now() + Duration::from_millis(2000);
                    while !sess.finished.load(Ordering::Acquire) && Instant::now() < deadline {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
                let _ = tokio::task::spawn_blocking(|| {
                    let _ =
                        aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(false);
                })
                .await;
                std::process::exit(0);
            });
        }
        let session_seq = Arc::new(AtomicU64::new(0));
        let svc_approval_seq = Arc::new(AtomicU64::new(
            init_cmd
                .as_ref()
                .map(|c| c.approval_response_id)
                .unwrap_or(0)
                .max(now_unix_ms()),
        ));
        let svc_pending_approval: Arc<Mutex<Option<(u64, tokio::sync::oneshot::Sender<bool>)>>> =
            Arc::new(Mutex::new(None));
        let ipc_status = Arc::new(Mutex::new(ServiceHostStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            updated_at_unix_ms: now_unix_ms(),
            short_code,
            direct_ticket: node.export_direct_ticket(),
            status_text: format!("QUIC 就绪 (SYSTEM 服务 · {})", node.active_relay_summary()),
            active_sharing_banner: String::new(),
            active_passcode: active_passcode.read().clone(),
            passcode_rotate_seq: 0,
            pending_approval: None,
        }));
        {
            let snap = ipc_status.lock().clone();
            write_json_atomic(&service_status_path(), &snap);
        }

        // Background IPC coordinator: consumes GUI commands every 100ms & publishes fresh status every 1s
        let node_ipc = node.clone();
        let pass_ipc = active_passcode.clone();
        let auto_rot_ipc = auto_rotate_passcode.clone();
        let req_appr_ipc = require_manual_approval.clone();
        let pending_appr_ipc = svc_pending_approval.clone();
        let unatt_ipc = unattended_passcode.clone();
        let unatt_store_ipc = unattended_store.clone();
        let sess_ipc = active_session.clone();
        let status_ipc = ipc_status.clone();
        let mut last_cmd_seq = init_cmd.as_ref().map(|c| c.cmd_seq).unwrap_or(0);
        let mut last_disconnect_seq = init_cmd.as_ref().map(|c| c.disconnect_seq).unwrap_or(0);
        let mut last_unatt_seq = init_cmd.as_ref().map(|c| c.unattended_seq).unwrap_or(0);
        let mut last_update_restart_seq = init_cmd
            .as_ref()
            .map(|c| c.prepare_update_restart_seq)
            .unwrap_or(0);
        let mut last_approval_resp_id = init_cmd
            .as_ref()
            .map(|c| c.approval_response_id)
            .unwrap_or(0);
        let mut last_republish_seq = init_cmd
            .as_ref()
            .map(|c| c.republish_lease_seq)
            .unwrap_or(0);
        let mut last_sig = sig_url.unwrap_or_default();
        let mut last_rel = relay_url.unwrap_or_default();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            let mut ticks: u64 = 0;
            let idle_vdd_reclaim_busy = Arc::new(AtomicBool::new(false));
            loop {
                tick.tick().await;
                ticks = ticks.wrapping_add(1);
                let mut status_dirty = ticks % 10 == 0;

                if ticks % 30 == 0
                    && sess_ipc.lock().is_none()
                    && !idle_vdd_reclaim_busy.swap(true, Ordering::AcqRel)
                {
                    let busy_flag = idle_vdd_reclaim_busy.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = aether_vdd::VddController::new().reclaim_idle_managed_vdd();
                        busy_flag.store(false, Ordering::Release);
                    });
                }

                if let Some(cmd) = read_json_file::<ServiceHostCommand>(&service_cmd_path()) {
                    if cmd.cmd_seq != last_cmd_seq {
                        last_cmd_seq = cmd.cmd_seq;
                        let p = cmd.active_passcode.trim();
                        if p.len() == 6 && p.chars().all(|ch| ch.is_ascii_digit()) {
                            *pass_ipc.write() = p.to_string();
                            status_ipc.lock().active_passcode = p.to_string();
                        }
                        auto_rot_ipc.store(cmd.auto_rotate_passcode, Ordering::Relaxed);
                        req_appr_ipc.store(cmd.require_manual_approval, Ordering::Relaxed);
                        if cmd.approval_response_id != 0
                            && cmd.approval_response_id != last_approval_resp_id
                        {
                            last_approval_resp_id = cmd.approval_response_id;
                            let matched = {
                                let mut g = pending_appr_ipc.lock();
                                if g.as_ref()
                                    .is_some_and(|(id, _)| *id == cmd.approval_response_id)
                                {
                                    g.take()
                                } else {
                                    None
                                }
                            };
                            if let Some((_, tx)) = matched {
                                let _ = tx.send(cmd.approval_accepted);
                                status_ipc.lock().pending_approval = None;
                                status_dirty = true;
                            }
                        }
                        if cmd.unattended_seq != last_unatt_seq {
                            last_unatt_seq = cmd.unattended_seq;
                            *unatt_ipc.write() = unatt_store_ipc.load();
                        }
                        if cmd.prepare_update_restart_seq != last_update_restart_seq {
                            last_update_restart_seq = cmd.prepare_update_restart_seq;
                            if let Some(sess) = sess_ipc.lock().as_ref() {
                                sess.updating_restart.store(true, Ordering::Relaxed);
                                sess.stop_flag.store(true, Ordering::Relaxed);
                            }
                            status_dirty = true;
                        }
                        if cmd.disconnect_seq != last_disconnect_seq {
                            last_disconnect_seq = cmd.disconnect_seq;
                            if let Some(sess) = sess_ipc.lock().as_ref() {
                                sess.stop_flag.store(true, Ordering::Relaxed);
                            }
                            status_ipc.lock().active_sharing_banner.clear();
                            status_dirty = true;
                        }
                        if cmd.republish_lease_seq != last_republish_seq {
                            last_republish_seq = cmd.republish_lease_seq;
                            node_ipc.refresh_transport_after_session().await;
                            let _ = tokio::time::timeout(
                                Duration::from_millis(1500),
                                node_ipc.endpoint().online(),
                            )
                            .await;
                            let _ = node_ipc.publish_lease_once().await;
                            let node_follow = node_ipc.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(1000)).await;
                                let _ = node_follow.publish_lease_once().await;
                            });
                            status_dirty = true;
                        }
                        let new_sig = cmd.signal_url.trim().to_string();
                        let new_rel = cmd.relay_url.trim().to_string();
                        if new_sig != last_sig || new_rel != last_rel {
                            last_sig = new_sig.clone();
                            last_rel = new_rel.clone();
                            let rel_res = node_ipc
                                .set_custom_relay(if new_rel.is_empty() {
                                    None
                                } else {
                                    Some(new_rel.clone())
                                })
                                .await;
                            let sig_res = node_ipc.set_signal_server_url(if new_sig.is_empty() {
                                None
                            } else {
                                Some(new_sig.clone())
                            });
                            if rel_res.is_ok() && sig_res.is_ok() {
                                tokio::time::sleep(Duration::from_millis(250)).await;
                                let pub_res = node_ipc.publish_lease_once().await;
                                let relay_desc = node_ipc.active_relay_summary();
                                let msg = match pub_res {
                                    Ok(()) => format!(
                                        "已生效 (SYSTEM 服务): 信令={new_sig} | 中继={relay_desc}"
                                    ),
                                    Err(err) => format!(
                                        "SYSTEM 服务中继已就绪 ({relay_desc})，信令注册失败: {err}"
                                    ),
                                };
                                status_ipc.lock().status_text = msg;
                            } else if let Err(err) = rel_res {
                                status_ipc.lock().status_text = format!("中继地址无效: {err}");
                            } else if let Err(err) = sig_res {
                                status_ipc.lock().status_text = format!("信令地址无效: {err}");
                            }
                            status_dirty = true;
                        }
                    }
                }

                if status_dirty {
                    let ticket = node_ipc.export_direct_ticket();
                    let snap = {
                        let mut g = status_ipc.lock();
                        g.updated_at_unix_ms = now_unix_ms();
                        g.direct_ticket = ticket;
                        g.clone()
                    };
                    write_json_atomic(&service_status_path(), &snap);
                }
            }
        });

        let svc_approval_handler: ManualApprovalHandler = {
            let req_flag = require_manual_approval.clone();
            let seq = svc_approval_seq.clone();
            let pending_slot = svc_pending_approval.clone();
            let status_slot = ipc_status.clone();
            Arc::new(move |req: IncomingApprovalRequest| {
                let req_flag = req_flag.clone();
                let seq = seq.clone();
                let pending_slot = pending_slot.clone();
                let status_slot = status_slot.clone();
                Box::pin(async move {
                    if !req_flag.load(Ordering::Relaxed) {
                        return ManualApprovalDecision::Approved;
                    }
                    let auth_method = if req.via_trusted_whitelist {
                        "公钥白名单已验证"
                    } else {
                        "连接密码已验证"
                    };
                    if service_tray::is_gui_instance_running() {
                        let req_id = seq.fetch_add(1, Ordering::AcqRel) + 1;
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        *pending_slot.lock() = Some((req_id, tx));
                        let expires_at_unix_ms = now_unix_ms().saturating_add(30_000);
                        {
                            let mut g = status_slot.lock();
                            g.pending_approval = Some(PendingApprovalIpc {
                                request_id: req_id,
                                viewer_short_code: req.viewer_short_code.clone(),
                                viewer_endpoint_hex: hex::encode(req.viewer_endpoint_id),
                                auth_method: auth_method.to_string(),
                                expires_at_unix_ms,
                            });
                            g.updated_at_unix_ms = now_unix_ms();
                            write_json_atomic(&service_status_path(), &*g);
                        }
                        let decision = match tokio::time::timeout(Duration::from_secs(30), rx).await
                        {
                            Ok(Ok(true)) => ManualApprovalDecision::Approved,
                            Ok(Ok(false)) => ManualApprovalDecision::Declined,
                            Ok(Err(_)) | Err(_) => ManualApprovalDecision::TimedOut,
                        };
                        {
                            let mut p = pending_slot.lock();
                            if p.as_ref().is_some_and(|(id, _)| *id == req_id) {
                                *p = None;
                            }
                        }
                        {
                            let mut g = status_slot.lock();
                            if g.pending_approval
                                .as_ref()
                                .is_some_and(|p| p.request_id == req_id)
                            {
                                g.pending_approval = None;
                                g.updated_at_unix_ms = now_unix_ms();
                                write_json_atomic(&service_status_path(), &*g);
                            }
                        }
                        decision
                    } else {
                        let caller_pretty = format_short_code_pretty(&req.viewer_short_code);
                        let auth_str = auth_method.to_string();
                        let res = tokio::task::spawn_blocking(move || {
                            service_tray::prompt_console_manual_approval(
                                &caller_pretty,
                                &auth_str,
                                30,
                            )
                        })
                        .await
                        .ok()
                        .flatten();
                        match res {
                            Some(true) => ManualApprovalDecision::Approved,
                            Some(false) => ManualApprovalDecision::Declined,
                            None => ManualApprovalDecision::TimedOut,
                        }
                    }
                })
            })
        };

        let handshake_sem = Arc::new(tokio::sync::Semaphore::new(8));
        let handoff_lock = Arc::new(tokio::sync::Mutex::new(()));
        let handshakes_in_flight = Arc::new(AtomicUsize::new(0));
        struct HandshakeGuard(Arc<AtomicUsize>);
        impl Drop for HandshakeGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        ensure_screen_metrics_cache_maintainer();
        while let Some(incoming) = node.accept_incoming_conn().await {
            // Phase 3 T3 (07-phase3-design doc §3 stage P0): coarse handshake timing baseline.
            // Deliberately a single aggregate "accept -> auth_result" number rather than a
            // per-sub-stage (quic/hello/verify/approval) breakdown, which would need threading a
            // timing accumulator through `authenticate_incoming_host_session`'s several auth
            // branches for a stage-A telemetry pass; this is cheap to add now and already tells
            // whether that finer breakdown is worth doing later.
            let accept_at = Instant::now();
            let Ok(permit) = handshake_sem.clone().try_acquire_owned() else {
                tracing::warn!("service host busy with concurrent handshakes; dropping excess connection");
                continue;
            };
            handshakes_in_flight.fetch_add(1, Ordering::AcqRel);
            let hs_guard = HandshakeGuard(handshakes_in_flight.clone());
            let node_auth = node.clone();
            let pass_auth = active_passcode.clone();
            let unatt_auth = unattended_passcode.clone();
            let trust_auth = trusted_store.clone();
            let appr_auth = svc_approval_handler.clone();
            let handoff_guard_lock = handoff_lock.clone();
            let active_sess_task = active_session.clone();
            let seq_task = session_seq.clone();
            let status_task = ipc_status.clone();
            let auto_rot_task = auto_rotate_passcode.clone();
            let hs_counter_task = handshakes_in_flight.clone();
            tokio::spawn(async move {
                let _hs_guard = hs_guard;
                let ((dw, dh), mon_cnt) = screen_metrics_for_incoming_session().await;
                let auth_res = node_auth
                    .authenticate_incoming_host_session(
                        incoming,
                        pass_auth.clone(),
                        Some(unatt_auth),
                        Some(trust_auth),
                        Some(appr_auth),
                        dw,
                        dh,
                        mon_cnt,
                    )
                    .await;
                tracing::info!(
                    target: "aether_host::handshake_timing",
                    accept_to_auth_result_ms = accept_at.elapsed().as_millis() as u64,
                    accepted = auth_res.is_ok(),
                    "handshake timing"
                );
                drop(permit);
                match auth_res {
                    Ok(host_session) => {
                        let _handoff = handoff_guard_lock.lock().await;
                        let prev_sess = { active_sess_task.lock().clone() };
                        if let Some(prev) = prev_sess {
                            let handoff_wait_at = Instant::now();
                            prev.stop_flag.store(true, Ordering::Relaxed);
                            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                            while !prev.finished.load(Ordering::Acquire) {
                                let notified = prev.done_notify.notified();
                                if prev.finished.load(Ordering::Acquire)
                                    || tokio::time::timeout_at(deadline, notified).await.is_err()
                                {
                                    break;
                                }
                            }
                            tracing::info!(
                                target: "aether_host::handshake_timing",
                                handoff_wait_ms = handoff_wait_at.elapsed().as_millis() as u64,
                                prev_finished = prev.finished.load(Ordering::Acquire),
                                "handshake timing: waited for previous session handoff"
                            );
                        }
                        let my_id = seq_task.fetch_add(1, Ordering::AcqRel) + 1;
                        let peer_short = format!("{:.10}", host_session.viewer_id.to_string());
                        let stop_flag = Arc::new(AtomicBool::new(false));
                        let updating_restart = Arc::new(AtomicBool::new(false));
                        let finished = Arc::new(AtomicBool::new(false));
                        let done_notify = Arc::new(tokio::sync::Notify::new());
                        *active_sess_task.lock() = Some(ActiveHostSession {
                            id: my_id,
                            stop_flag: stop_flag.clone(),
                            updating_restart: updating_restart.clone(),
                            finished: finished.clone(),
                            done_notify: done_notify.clone(),
                        });
                        {
                            let mut g = status_task.lock();
                            g.active_sharing_banner =
                                format!("正在共享本机桌面给控制端 ({peer_short}...) [SYSTEM]");
                            g.updated_at_unix_ms = now_unix_ms();
                            write_json_atomic(&service_status_path(), &*g);
                        }
                        drop(_handoff);
                        drop(_hs_guard);

                        let (tx, mut notice_rx) = tokio::sync::mpsc::unbounded_channel();
                        let status_notice = status_task.clone();
                        tokio::spawn(async move {
                            while let Some(msg) = notice_rx.recv().await {
                                let mut g = status_notice.lock();
                                g.status_text = msg;
                                g.updated_at_unix_ms = now_unix_ms();
                                write_json_atomic(&service_status_path(), &*g);
                            }
                        });
                        let active_done = active_sess_task.clone();
                        let seq_done = seq_task.clone();
                        let node_done = node_auth.clone();
                        let pass_done = pass_auth.clone();
                        let auto_rot_done = auto_rot_task.clone();
                        let status_done = status_task.clone();
                        let upd_done = updating_restart.clone();
                        let hs_done = hs_counter_task;
                        tokio::spawn(async move {
                            let clean_disconnect = presenter::serve_authenticated_peer(
                                host_session,
                                stop_flag,
                                updating_restart,
                                tx,
                                accept_at,
                            )
                            .await
                            .unwrap_or(false);
                            finished.store(true, Ordering::Release);
                            done_notify.notify_waiters();
                            if seq_done.load(Ordering::Acquire) == my_id {
                                {
                                    let mut g = active_done.lock();
                                    if g.as_ref().is_some_and(|s| s.id == my_id) {
                                        *g = None;
                                    }
                                }
                                let peer_reconnecting = hs_done.load(Ordering::Acquire) > 0;
                                if !peer_reconnecting {
                                    node_done.refresh_transport_after_session().await;
                                }
                                let mut g = status_done.lock();
                                g.active_sharing_banner.clear();
                                if clean_disconnect
                                    && !peer_reconnecting
                                    && auto_rot_done.load(Ordering::Relaxed)
                                    && !upd_done.load(Ordering::Relaxed)
                                {
                                    let next = generate_6digit_passcode();
                                    *pass_done.write() = next.clone();
                                    g.active_passcode = next;
                                    g.passcode_rotate_seq = g.passcode_rotate_seq.wrapping_add(1);
                                }
                                g.updated_at_unix_ms = now_unix_ms();
                                write_json_atomic(&service_status_path(), &*g);
                            } else if !clean_disconnect
                                && hs_done.load(Ordering::Acquire) == 0
                                && { active_done.lock().is_none() }
                            {
                                node_done.refresh_transport_after_session().await;
                            }
                        });
                    }
                    Err(err) => tracing::warn!("service host rejected session: {err:#}"),
                }
            });
        }
        Ok::<(), anyhow::Error>(())
    })
}

#[allow(clippy::too_many_arguments)]
fn setup_tray_and_m2_callbacks(
    ui: &MainWindow,
    unattended_store: Arc<UnattendedPasscodeStore>,
    unattended_passcode: Arc<RwLock<Option<String>>>,
    trusted_store: Arc<TrustedPeerStore>,
    known_peers_store: Arc<KnownPeerStore>,
    peer_auth_store: Arc<DualScopeSavedPeerAuth>,
    minimize_to_tray: Arc<AtomicBool>,
    ipc_cmd: Arc<GuiServiceCmdSync>,
) {
    let ui_show = ui.as_weak();
    let ui_quit = ui.as_weak();
    service_tray::spawn_system_tray(
        move || {
            let u = ui_show.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = u.upgrade() {
                    let _ = w.show();
                    service_tray::configure_main_window_chrome();
                    service_tray::bring_main_window_to_front();
                }
            });
        },
        move || {
            let u = ui_quit.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = u.upgrade() {
                    let _ = w.show();
                    service_tray::configure_main_window_chrome();
                    service_tray::bring_main_window_to_front();
                    w.set_confirm_quit_open(true);
                } else {
                    let _ = slint::quit_event_loop();
                }
            });
        },
    );

    let min_flag = minimize_to_tray.clone();
    let ui_close = ui.as_weak();
    ui.window().on_close_requested(move || {
        // On macOS, clicking the top-left red traffic-light close button ALWAYS hides only the
        // window (never quitting the app) while preserving both the Dock icon and top menu bar
        // status icon for instant restore, matching native macOS conventions.
        // On Windows & Linux, `minimize_to_tray` defaults to `true` so clicking `×` hides the
        // window into the system tray / status bar (Waybar / KDE / GNOME / Windows tray) without
        // exiting or disconnecting active sessions.
        if cfg!(target_os = "macos") {
            service_tray::configure_main_window_chrome();
            slint::CloseRequestResponse::HideWindow
        } else if min_flag.load(Ordering::Relaxed) && service_tray::is_system_tray_available() {
            slint::CloseRequestResponse::HideWindow
        } else if let Some(w) = ui_close.upgrade() {
            w.set_confirm_quit_open(true);
            slint::CloseRequestResponse::KeepWindowShown
        } else {
            let _ = slint::quit_event_loop();
            slint::CloseRequestResponse::HideWindow
        }
    });

    let ui_quit_btn = ui.as_weak();
    ui.on_request_quit_app(move || {
        if let Some(w) = ui_quit_btn.upgrade() {
            w.set_confirm_quit_open(true);
        }
    });

    let ui_quit_confirm = ui.as_weak();
    ui.on_confirm_quit_app(move || {
        if let Some(w) = ui_quit_confirm.upgrade() {
            w.set_confirm_quit_open(false);
            if !w.get_active_sharing_banner().is_empty() {
                w.set_pending_quit_after_disconnect(true);
                w.invoke_disconnect_active_sharing();
                return;
            }
            let _ = w.hide();
        }
        let _ = slint::quit_event_loop();
    });

    let ui_auto = ui.as_weak();
    ui.on_toggle_autostart(move |enabled| {
        match service_tray::set_autostart_enabled(enabled) {
            Ok(()) => {
                if let Some(w) = ui_auto.upgrade() {
                    w.set_autostart_enabled(service_tray::is_autostart_enabled());
                    let (svc_inst, badge, desc, action) =
                        service_tray::platform_service_ui_strings();
                    w.set_service_installed(svc_inst);
                    w.set_service_badge_text(badge.into());
                    w.set_service_desc_text(desc.into());
                    w.set_service_action_text(action.into());
                    w.set_status_text(
                        if enabled {
                            "已开启开机自动启动（重启后自动静默待机）"
                        } else {
                            "已关闭开机自动启动"
                        }
                        .into(),
                    );
                }
            }
            Err(err) => {
                if let Some(w) = ui_auto.upgrade() {
                    w.set_autostart_enabled(service_tray::is_autostart_enabled());
                    w.set_status_text(format!("开机自启配置失败: {err}").into());
                }
            }
        }
    });

    ui.on_toggle_minimize_to_tray(move |enabled| {
        minimize_to_tray.store(enabled, Ordering::Relaxed);
        save_minimize_to_tray(enabled);
    });

    let unatt_ref = unattended_passcode.clone();
    let ipc_save_unatt = ipc_cmd.clone();
    let ui_save = ui.as_weak();
    ui.on_save_unattended_passcode(move |pwd| {
        let trimmed = pwd.to_string().trim().to_string();
        if trimmed.is_empty() {
            return;
        }
        match unattended_store.save(&trimmed) {
            Ok(()) => {
                *unatt_ref.write() = Some(trimmed.clone());
                let _ = UnattendedPasscodeStore::with_path(unattended_passcode_path(false), false)
                    .save(&trimmed);
                let _ = UnattendedPasscodeStore::with_path(unattended_passcode_path(true), true)
                    .save(&trimmed);
                ipc_save_unatt.update(|c| {
                    c.unattended_seq = c.unattended_seq.wrapping_add(1);
                });
                if let Some(w) = ui_save.upgrade() {
                    w.set_unattended_enabled(true);
                    w.set_unattended_passcode_input("".into());
                    w.set_status_text("已保存无人值守加密密码 (DPAPI)".into());
                }
            }
            Err(err) => {
                if let Some(w) = ui_save.upgrade() {
                    w.set_status_text(format!("保存无人值守密码失败: {err}").into());
                }
            }
        }
    });

    let ui_clr = ui.as_weak();
    let ipc_clr_unatt = ipc_cmd.clone();
    let unatt_clr_store = UnattendedPasscodeStore::with_path(unattended_passcode_path(false), false);
    ui.on_clear_unattended_passcode(move || {
        let _ = unatt_clr_store.clear();
        let _ = UnattendedPasscodeStore::with_path(unattended_passcode_path(true), true).clear();
        *unattended_passcode.write() = None;
        ipc_clr_unatt.update(|c| {
            c.unattended_seq = c.unattended_seq.wrapping_add(1);
        });
        if let Some(w) = ui_clr.upgrade() {
            w.set_unattended_enabled(false);
            w.set_status_text("已清除无人值守固定密码".into());
        }
    });

    setup_peer_and_service_callbacks(
        ui,
        trusted_store,
        known_peers_store,
        peer_auth_store,
        ipc_cmd,
    );
}

fn setup_peer_and_service_callbacks(
    ui: &MainWindow,
    trusted_store: Arc<TrustedPeerStore>,
    known_peers_store: Arc<KnownPeerStore>,
    peer_auth_store: Arc<DualScopeSavedPeerAuth>,
    ipc_cmd: Arc<GuiServiceCmdSync>,
) {
    let ts_add = trusted_store.clone();
    let ui_add = ui.as_weak();
    ui.on_add_trusted_peer(move |hex_id, alias| {
        match ts_add.trust_hex(&hex_id.to_string(), alias.to_string()) {
            Ok(entry) => {
                let _ = TrustedPeerStore::with_path(trusted_peers_path(false))
                    .trust_hex(&hex_id.to_string(), alias.to_string());
                let _ = TrustedPeerStore::with_path(trusted_peers_path(true))
                    .trust_hex(&hex_id.to_string(), alias.to_string());
                if let Some(w) = ui_add.upgrade() {
                    refresh_trusted_peers_ui(&w, &ts_add);
                    w.set_trust_pubkey_input("".into());
                    w.set_trust_alias_input("".into());
                    w.set_status_text(
                        format!(
                            "已加入免密白名单 ({})",
                            format_short_code_pretty(&entry.short_code)
                        )
                        .into(),
                    );
                }
            }
            Err(err) => {
                if let Some(w) = ui_add.upgrade() {
                    w.set_status_text(format!("公钥格式无效: {err}").into());
                }
            }
        }
    });

    let ui_rev = ui.as_weak();
    ui.on_revoke_trusted_peer(move |hex_id| {
        let _ = trusted_store.revoke(&hex_id.to_string());
        let _ = TrustedPeerStore::with_path(trusted_peers_path(false)).revoke(&hex_id.to_string());
        let _ = TrustedPeerStore::with_path(trusted_peers_path(true)).revoke(&hex_id.to_string());
        if let Some(w) = ui_rev.upgrade() {
            refresh_trusted_peers_ui(&w, &trusted_store);
            w.set_status_text("已从白名单移除该控制端".into());
        }
    });

    let ui_svc = ui.as_weak();
    let ipc_svc = ipc_cmd;
    ui.on_toggle_service_install(move || {
        let res = if service_tray::is_service_installed() {
            service_tray::uninstall_service()
        } else {
            let _ = unify_machine_identity_and_settings();
            ipc_svc.update(|_| {});
            service_tray::install_and_start_service()
        };
        if let Some(w) = ui_svc.upgrade() {
            let (now_inst, badge, desc, action) = service_tray::platform_service_ui_strings();
            w.set_service_installed(now_inst);
            w.set_service_badge_text(badge.into());
            w.set_service_desc_text(desc.into());
            w.set_service_action_text(action.into());
            w.set_autostart_enabled(service_tray::is_autostart_enabled());
            #[cfg(target_os = "windows")]
            {
                let (vdd_inst, vdd_badge, vdd_desc) = vdd_ui_strings();
                w.set_vdd_installed(vdd_inst);
                w.set_vdd_badge_text(vdd_badge.into());
                w.set_vdd_desc_text(vdd_desc.into());
            }
            match res {
                Ok(()) => {
                    #[cfg(target_os = "windows")]
                    let msg = if now_inst {
                        "已安装并启动 SYSTEM 服务 (AetherDeskSvc)，锁屏与 UAC 就绪"
                    } else {
                        "已卸载 SYSTEM 服务（切换回前台托管模式）"
                    };
                    #[cfg(target_os = "macos")]
                    let msg = if now_inst {
                        "macOS 屏幕录制/辅助功能权限与登录自启已就绪"
                    } else {
                        "已触发 macOS 权限引导，请在「系统设置 → 隐私与安全性」勾选 AetherDesk"
                    };
                    #[cfg(target_os = "linux")]
                    let msg = if now_inst {
                        "已配置 /dev/uinput 权限与 systemd 用户服务（Arch/Niri/Ubuntu 就绪）"
                    } else {
                        "已更新 Linux 服务状态（如刚加入 input 组，请重新登录会话生效）"
                    };
                    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
                    let msg = "已更新后台服务配置";
                    w.set_status_text(msg.into());
                }
                Err(err) => {
                    #[cfg(target_os = "windows")]
                    w.set_status_text(format!("服务操作失败（请以管理员运行）: {err}").into());
                    #[cfg(not(target_os = "windows"))]
                    w.set_status_text(format!("系统权限/服务配置失败: {err}").into());
                }
            }
        }
    });

    let ui_sel = ui.as_weak();
    let pa_sel = peer_auth_store.clone();
    ui.on_select_known_peer(move |code| {
        let code_str = code.to_string();
        let saved_pwd = pa_sel.get_passcode(&code_str).unwrap_or_default();
        if let Some(w) = ui_sel.upgrade() {
            w.set_remote_target_input(code);
            w.set_remote_passcode_input(saved_pwd.into());
        }
    });

    let ui_edt = ui.as_weak();
    let pa_edt = peer_auth_store.clone();
    ui.on_remote_target_edited(move |val| {
        if let Some(saved_pwd) = pa_edt.get_passcode(&val.to_string()) {
            if let Some(w) = ui_edt.upgrade() {
                w.set_remote_passcode_input(saved_pwd.into());
            }
        }
    });

    let kp_fav = known_peers_store.clone();
    let ui_fav = ui.as_weak();
    ui.on_toggle_peer_favorite(move |code, fav| {
        kp_fav.set_alias_and_favorite(&code.to_string(), None, Some(fav));
        if let Some(w) = ui_fav.upgrade() {
            refresh_known_peers_ui(&w, &kp_fav);
        }
    });

    let kp_al = known_peers_store.clone();
    let ui_al = ui.as_weak();
    ui.on_update_peer_alias(move |code, alias| {
        let code_str = code.to_string();
        let alias_str = alias.to_string();
        kp_al.set_alias_and_favorite(&code_str, Some(alias_str.clone()), None);
        viewer_worker::update_active_viewer_alias(&code_str, &alias_str);
        if let Some(w) = ui_al.upgrade() {
            refresh_known_peers_ui(&w, &kp_al);
        }
    });

    let kp_flt = known_peers_store.clone();
    let ui_flt = ui.as_weak();
    ui.on_filter_known_peers(move |_query, _fav_only| {
        if let Some(w) = ui_flt.upgrade() {
            refresh_known_peers_ui(&w, &kp_flt);
        }
    });

    let ui_rm = ui.as_weak();
    let pa_rm = peer_auth_store;
    ui.on_remove_known_peer(move |code| {
        let code_str = code.to_string();
        known_peers_store.remove(&code_str);
        pa_rm.remove_peer(&code_str);
        if let Some(w) = ui_rm.upgrade() {
            refresh_known_peers_ui(&w, &known_peers_store);
        }
    });
}

/// Ensures `XDG_RUNTIME_DIR`, `NIRI_SOCKET`, and `WAYLAND_DISPLAY` point to live compositor
/// sockets on Linux BEFORE any worker threads or Slint UI initialize. Critical for Arch Linux
/// Wayland + `niri` autologin + instant-lockscreen setups where `systemd --user` may launch
/// `aether-desktop --autostart` slightly before `niri` finishes exporting its IPC socket.
#[cfg(target_os = "linux")]
fn ensure_linux_graphical_env(wait_for_compositor: bool) {
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn resolve_runtime_dir() -> Option<PathBuf> {
        if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(d);
            if p.is_dir() {
                return Some(p);
            }
        }
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    if let Some(uid) = rest.split_whitespace().next() {
                        let candidate = PathBuf::from(format!("/run/user/{uid}"));
                        if candidate.is_dir() {
                            return Some(candidate);
                        }
                    }
                }
            }
        }
        None
    }

    fn is_socket_alive(path: &Path) -> bool {
        UnixStream::connect(path).is_ok()
    }

    fn extract_wayland_from_niri_name(fname: &str, rt_dir: &Path) -> Option<String> {
        let rest = fname.strip_prefix("niri.")?;
        let (wl, _) = rest.split_once('.')?;
        if wl.starts_with("wayland-") && is_socket_alive(&rt_dir.join(wl)) {
            Some(wl.to_string())
        } else {
            None
        }
    }

    fn probe_once() -> bool {
        let Some(rt_dir) = resolve_runtime_dir() else {
            return std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
                || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        };
        if std::env::var_os("XDG_RUNTIME_DIR").is_none_or(|v| v.is_empty()) {
            std::env::set_var("XDG_RUNTIME_DIR", &rt_dir);
        }

        // 1. Validate or auto-discover a live `NIRI_SOCKET` (`$XDG_RUNTIME_DIR/niri.<wl>.<pid>.sock`).
        let mut niri_wayland_hint: Option<String> = None;
        let existing_niri = std::env::var_os("NIRI_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| is_socket_alive(p));
        if let Some(ref p) = existing_niri {
            if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                niri_wayland_hint = extract_wayland_from_niri_name(fname, &rt_dir);
            }
        } else if let Ok(entries) = std::fs::read_dir(&rt_dir) {
            let mut candidates: Vec<(SystemTime, PathBuf, String)> = Vec::new();
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.starts_with("niri.") && fname.ends_with(".sock") {
                    let p = entry.path();
                    if is_socket_alive(&p) {
                        let mtime = entry
                            .metadata()
                            .and_then(|m| m.modified())
                            .unwrap_or(UNIX_EPOCH);
                        candidates.push((mtime, p, fname));
                    }
                }
            }
            candidates.sort_by(|a, b| b.0.cmp(&a.0));
            if let Some((_, sock_path, fname)) = candidates.into_iter().next() {
                tracing::info!("Auto-discovered live Niri IPC socket: {}", sock_path.display());
                std::env::set_var("NIRI_SOCKET", &sock_path);
                niri_wayland_hint = extract_wayland_from_niri_name(&fname, &rt_dir);
            }
        }

        // 2. Validate or auto-discover a live `WAYLAND_DISPLAY` (`$XDG_RUNTIME_DIR/wayland-*`).
        let wl_alive = std::env::var_os("WAYLAND_DISPLAY")
            .filter(|v| !v.is_empty())
            .is_some_and(|wl| is_socket_alive(&rt_dir.join(wl)));
        if wl_alive {
            return true;
        }
        if let Some(hint) = niri_wayland_hint {
            tracing::info!("Auto-discovered live Wayland display from Niri: {hint}");
            std::env::set_var("WAYLAND_DISPLAY", &hint);
            return true;
        }
        if let Ok(entries) = std::fs::read_dir(&rt_dir) {
            let mut wl_candidates: Vec<(SystemTime, String)> = Vec::new();
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.starts_with("wayland-")
                    && !fname.ends_with(".lock")
                    && is_socket_alive(&entry.path())
                {
                    let mtime = entry
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(UNIX_EPOCH);
                    wl_candidates.push((mtime, fname));
                }
            }
            wl_candidates.sort_by(|a, b| b.0.cmp(&a.0));
            if let Some((_, wl_name)) = wl_candidates.into_iter().next() {
                tracing::info!("Auto-discovered live Wayland display: {wl_name}");
                std::env::set_var("WAYLAND_DISPLAY", &wl_name);
                return true;
            }
        }

        std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
    }

    if probe_once() || !wait_for_compositor {
        return;
    }
    tracing::info!(
        "Linux --autostart waiting up to 15s for Wayland/Niri graphical session socket..."
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(250));
        if probe_once() {
            std::thread::sleep(Duration::from_millis(250));
            return;
        }
    }
    tracing::warn!(
        "Linux --autostart timed out waiting for Wayland/X11 socket after 15s; continuing startup"
    );
}

fn register_viewer_diagnostic_hooks() {
    aether_viewer::register_diagnostics_exporter(|peer_label| {
        let ctx = format!("Viewer peer: {peer_label}");
        diagnostics::export_diagnostic_bundle(Some(&ctx)).map(|p| p.display().to_string())
    });
    aether_viewer::register_telemetry_observer(|peer_label, details| {
        diagnostics::update_viewer_telemetry(
            peer_label,
            &details.channel_text,
            &details.rtt_text,
            &details.fps_text,
            &details.bitrate_text,
            &details.loss_text,
            &details.codec_text,
            &details.resolution_text,
        );
    });
}

fn main() -> anyhow::Result<()> {
    // Lightweight interactive user-session clipboard worker spawned by `AetherDeskSvc`
    // (`--headless-host`) under the logged-in user's own primary token on `WinSta0\Default`.
    // Must run BEFORE any timer/tracing/GUI initialization because `stdin`/`stdout` carry binary
    // clipboard IPC frames.
    #[cfg(target_os = "windows")]
    if std::env::args().any(|a| a == "--clipboard-helper") {
        return aether_input::run_windows_clipboard_helper_stdio();
    }

    // Layer 4 pre-Winlogon boot guard: invoked by `AetherDeskVddBootGuard` (`SYSTEM` / `ONSTART`)
    // to force any AetherDesk-managed MttVDD virtual display dormant before the login screen renders.
    #[cfg(target_os = "windows")]
    if std::env::args().any(|a| a == "--vdd-boot-guard") {
        let _ = aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(true);
        return Ok(());
    }

    // Elevated helper CLI paths for one-click offline MttVDD install / uninstall from non-admin GUI.
    #[cfg(target_os = "windows")]
    if std::env::args().any(|a| a == "--install-vdd-driver") {
        let res = install_bundled_official_mttvdd();
        write_vdd_op_result(res.as_ref().map(|_| ()).map_err(|e| format!("{e:#}")));
        return res.map(|_| ());
    }
    #[cfg(target_os = "windows")]
    if std::env::args().any(|a| a == "--uninstall-vdd-driver") {
        let res = aether_vdd::installer::uninstall_mttvdd()
            .map_err(|e| anyhow::anyhow!("{e}"));
        write_vdd_op_result(res.as_ref().map(|_| ()).map_err(|e| format!("{e:#}")));
        return res;
    }

    let _timer_guard = win_timer::HighResTimerGuard::enable_1ms();
    enable_per_monitor_dpi_awareness();

    if std::env::args().any(|a| a == "--service") {
        return service_tray::run_windows_service_dispatcher();
    }
    if std::env::args().any(|a| a == "--headless-host") {
        let logs = tracing_subscriber::fmt().with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        );
        // The service launches this process without a console, so keep a capped log file.
        #[cfg(target_os = "windows")]
        {
            match diagnostics::CappedLog::host_log() {
                Some(file) => logs
                    .with_ansi(false)
                    .with_writer(std::sync::Mutex::new(file))
                    .init(),
                None => logs.init(),
            }
        }
        #[cfg(not(target_os = "windows"))]
        logs.init();
        return run_headless_service_host();
    }

    // Dedicated child process entrypoint for isolated wgpu + winit remote session viewport
    if std::env::args().any(|a| a == "--internal-viewer") {
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info,wgpu_core=warn,wgpu_hal=warn,naga=warn".into()),
            )
            .try_init();
        register_viewer_diagnostic_hooks();
        if let Err(err) = viewer_worker::run_isolated_viewer_from_stdin() {
            eprintln!("{err:#}");
            std::process::exit(1);
        }
        return Ok(());
    }
    register_viewer_diagnostic_hooks();

    // Elevated handoff mode for replacing an executable in a UAC/root-protected folder
    {
        let args: Vec<String> = std::env::args().collect();
        let swap_only = args.iter().position(|a| a == "--apply-staged-update-only");
        let swap_and_relaunch = args.iter().position(|a| a == "--apply-staged-update");
        if let Some(pos) = swap_only.or(swap_and_relaunch) {
            let staged_arg = args
                .get(pos + 1)
                .ok_or_else(|| anyhow::anyhow!("missing staged update path"))?;
            let manifest_arg = args
                .iter()
                .position(|a| a == "--manifest")
                .and_then(|i| args.get(i + 1))
                .ok_or_else(|| anyhow::anyhow!("missing --manifest for staged update"))?;
            let sig_arg = args
                .iter()
                .position(|a| a == "--manifest-sig")
                .and_then(|i| args.get(i + 1))
                .ok_or_else(|| anyhow::anyhow!("missing --manifest-sig for staged update"))?;
            let ver_arg = args
                .iter()
                .position(|a| a == "--target-version")
                .and_then(|i| args.get(i + 1))
                .ok_or_else(|| anyhow::anyhow!("missing --target-version for staged update"))?;
            if swap_only.is_some() {
                let _ = updater::install_staged_binary_only(
                    Path::new(staged_arg.trim_matches('"')),
                    Path::new(manifest_arg.trim_matches('"')),
                    Path::new(sig_arg.trim_matches('"')),
                    ver_arg,
                )?;
                return Ok(());
            }
            service_tray::wait_for_previous_tray_exit(Duration::from_secs(3));
            return updater::apply_staged_binary_and_relaunch(
                Path::new(staged_arg.trim_matches('"')),
                Path::new(manifest_arg.trim_matches('"')),
                Path::new(sig_arg.trim_matches('"')),
                ver_arg,
            );
        }
    }

    let after_update = std::env::args().any(|a| a == "--after-update");
    let autostart_launch = std::env::args().any(|a| a == "--autostart");
    if after_update {
        service_tray::wait_for_previous_tray_exit(Duration::from_secs(3));
    }

    // If AetherDesk is already running in the system tray, double-clicking the executable again
    // wakes the existing window to the foreground instead of launching a duplicate instance.
    // On `--autostart`, exit quietly if an instance is already alive without popping a window.
    if autostart_launch && service_tray::is_gui_instance_running() {
        return Ok(());
    }
    if !after_update && !autostart_launch && service_tray::notify_existing_instance_to_show() {
        return Ok(());
    }

    // Automatically request Administrator elevation on interactive Windows startup so Host
    // `SendInput` never freezes due to UIPI when clicking elevated apps (skipped on `--autostart`
    // so Windows boot never stalls on an unattended UAC dialog).
    #[cfg(target_os = "windows")]
    if !is_process_elevated()
        && !autostart_launch
        && !std::env::args().any(|a| a == "--no-auto-elevate")
    {
        let mut elevate_args = vec!["--no-auto-elevate"];
        if after_update {
            elevate_args.push("--after-update");
        }
        if let Ok(true) = relaunch_as_admin_with_args(&elevate_args) {
            return Ok(());
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    // Must run BEFORE spawning background threads / Tokio runtime (`std::env::set_var` safety):
    // on Arch Linux + Wayland + `niri` (especially autologin + instant lockscreen via systemd),
    // wait briefly for the compositor socket and auto-discover live `NIRI_SOCKET`/`WAYLAND_DISPLAY`.
    #[cfg(target_os = "linux")]
    ensure_linux_graphical_env(autostart_launch);

    std::thread::spawn(move || {
        updater::cleanup_stale_update_files(after_update);
        let _ = aether_vdd::VddController::new().cleanup_stale_owned_display();
        #[cfg(target_os = "windows")]
        if is_process_elevated() {
            if let Ok(exe) = std::env::current_exe() {
                let target_exe = service_tray::provision_locked_service_binary(&exe).unwrap_or(exe);
                let _ = aether_vdd::installer::ensure_installed_vdd_synced_after_update(&target_exe);
            }
        }
        let _ = aether_vdd::host::capture_and_save_host_display_profile();
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let identity = Arc::new(unify_machine_identity_and_settings()?);
    let use_machine_stores = app_data_dir(true).exists();
    let trusted_store = Arc::new(TrustedPeerStore::with_path(trusted_peers_path(use_machine_stores)));
    let unattended_store = Arc::new(UnattendedPasscodeStore::with_path(
        unattended_passcode_path(use_machine_stores),
        use_machine_stores,
    ));
    let unattended_passcode = Arc::new(RwLock::new(
        unattended_store.load().or_else(|| {
            UnattendedPasscodeStore::with_path(unattended_passcode_path(false), false).load()
        }),
    ));
    let known_peers_store = Arc::new(KnownPeerStore::default());
    let peer_auth_store = Arc::new(DualScopeSavedPeerAuth::new(use_machine_stores));
    let existing_svc_status = read_json_file::<ServiceHostStatus>(&service_status_path());
    // Preserve the pre-update 6-digit temporary passcode STRICTLY when relaunched from a verified
    // self-update (`--after-update` + valid one-time DPAPI version-bound lease). Every normal
    // launch / close-and-reopen MUST generate a brand-new temporary passcode!
    let init_passcode = if after_update {
        consume_one_time_update_passcode_lease().unwrap_or_else(generate_6digit_passcode)
    } else {
        clear_one_time_update_passcode_lease();
        generate_6digit_passcode()
    };
    let pending_update_viewers = if after_update {
        consume_one_time_update_viewer_lease()
    } else {
        clear_one_time_update_viewer_lease();
        Vec::new()
    };
    let active_passcode = Arc::new(RwLock::new(init_passcode.clone()));
    let auto_rotate_initial = load_saved_auto_rotate_passcode();
    let auto_rotate_passcode = Arc::new(AtomicBool::new(auto_rotate_initial));
    let require_manual_approval_initial = load_saved_manual_approval();
    let require_manual_approval = Arc::new(AtomicBool::new(require_manual_approval_initial));
    let minimize_to_tray = Arc::new(AtomicBool::new(load_saved_minimize_to_tray()));
    let active_session: Arc<Mutex<Option<ActiveHostSession>>> = Arc::new(Mutex::new(None));
    #[cfg(target_os = "windows")]
    {
        let sess_idle_vdd = active_session.clone();
        rt.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3));
            loop {
                tick.tick().await;
                if sess_idle_vdd.lock().is_none() && !service_tray::is_service_running() {
                    let _ = tokio::task::spawn_blocking(|| {
                        let _ = aether_vdd::VddController::new().reclaim_idle_managed_vdd();
                    })
                    .await;
                }
            }
        });
    }
    let session_seq = Arc::new(AtomicU64::new(0));
    let shared_node: Arc<RwLock<Option<AetherNode>>> = Arc::new(RwLock::new(None));

    let ui = MainWindow::new()?;
    ui.set_app_version(concat!("v", env!("CARGO_PKG_VERSION")).into());
    if after_update {
        ui.set_status_text(
            format!("已成功自动更新至最新版 v{}", env!("CARGO_PKG_VERSION")).into(),
        );
    }
    #[cfg(target_os = "macos")]
    {
        ui.set_elevate_btn_text("授权键鼠控制".into());
        ui.set_elevated_badge_text("控制权限就绪".into());
        ui.set_is_elevated(aether_input::is_macos_accessibility_trusted(false));
    }
    #[cfg(not(target_os = "macos"))]
    {
        ui.set_is_elevated(is_process_elevated());
    }
    let (svc_inst, svc_badge, svc_desc, svc_action) = service_tray::platform_service_ui_strings();
    ui.set_service_installed(svc_inst);
    ui.set_service_badge_text(svc_badge.into());
    ui.set_service_desc_text(svc_desc.into());
    ui.set_service_action_text(svc_action.into());
    ui.set_unattended_enabled(unattended_passcode.read().is_some());
    ui.set_autostart_enabled(service_tray::is_autostart_enabled());
    ui.set_minimize_to_tray(minimize_to_tray.load(Ordering::Relaxed));
    ui.set_vdd_card_visible(cfg!(target_os = "windows"));
    let (vdd_inst, vdd_badge, vdd_desc) = vdd_ui_strings();
    ui.set_vdd_installed(vdd_inst);
    ui.set_vdd_badge_text(vdd_badge.into());
    ui.set_vdd_desc_text(vdd_desc.into());
    setup_vdd_driver_callbacks(&ui, rt.handle().clone());
    ui.set_local_short_code(format_short_code_pretty(identity.short_code()).into());
    ui.set_local_endpoint_id(hex::encode(identity.public_bytes()).into());
    ui.set_local_passcode(active_passcode.read().as_str().into());
    ui.set_auto_rotate_passcode(auto_rotate_initial);
    ui.set_require_manual_approval(require_manual_approval_initial);
    ui.set_degrade_policy_index(if load_saved_fluid_motion() { 1 } else { 0 });
    ui.on_save_degrade_policy(move |idx| {
        save_fluid_motion_locally(idx == 1);
    });
    refresh_known_peers_ui(&ui, &known_peers_store);
    refresh_trusted_peers_ui(&ui, &trusted_store);
    if let Some(last_target) = peer_auth_store.last_target() {
        ui.set_remote_target_input(last_target.clone().into());
        if let Some(saved_pwd) = peer_auth_store.get_passcode(&last_target) {
            ui.set_remote_passcode_input(saved_pwd.into());
        }
    }
    if let Some(saved_url) = load_saved_signal_url() {
        ui.set_signal_url_input(saved_url.into());
    }
    if let Some(saved_relay) = load_saved_relay_url() {
        ui.set_relay_url_input(saved_relay.into());
    }
    if let Some(saved_token) = load_saved_relay_control_token() {
        ui.set_relay_token_input(saved_token.into());
    }
    let prev_cmd = read_json_file::<ServiceHostCommand>(&service_cmd_path()).unwrap_or_default();
    let ipc_cmd = Arc::new(GuiServiceCmdSync::new(ServiceHostCommand {
        cmd_seq: prev_cmd.cmd_seq.wrapping_add(1).max(1),
        active_passcode: init_passcode,
        auto_rotate_passcode: auto_rotate_initial,
        disconnect_seq: prev_cmd.disconnect_seq,
        signal_url: ui.get_signal_url_input().to_string().trim().to_string(),
        relay_url: ui.get_relay_url_input().to_string().trim().to_string(),
        unattended_seq: prev_cmd.unattended_seq,
        issued_at_unix_ms: now_unix_ms(),
        prepare_update_restart_seq: prev_cmd.prepare_update_restart_seq,
        require_manual_approval: require_manual_approval_initial,
        approval_response_id: prev_cmd.approval_response_id,
        approval_accepted: prev_cmd.approval_accepted,
        republish_lease_seq: prev_cmd.republish_lease_seq,
    }));
    let approval_controller = GuiApprovalPromptController::new(ui.as_weak(), ipc_cmd.clone());

    // Auto-upgrade an already-installed `AetherDeskSvc` in place whenever the executable version,
    // binary path, or unified Short Code changed, so Lock Screen / UAC / Clipboard fixes activate
    // immediately without leaving an older service binary silently owning Host sessions.
    if is_process_elevated() && service_tray::is_service_installed() {
        let needs_restart = after_update
            || !service_tray::is_service_running()
            || !service_tray::installed_service_exe_matches_current()
            || existing_svc_status.as_ref().is_none_or(|st| {
                st.version != env!("CARGO_PKG_VERSION")
                    || st.short_code != identity.short_code()
            });
        if needs_restart {
            if let Err(err) = service_tray::ensure_service_updated_and_running() {
                tracing::warn!("auto-update of AetherDeskSvc failed: {err:#}");
            } else if after_update {
                // Wait briefly for the freshly restarted `--headless-host` (`TokenUIAccess = 1`)
                // to publish its updated status before auto-relaunching Viewers.
                let deadline = Instant::now() + Duration::from_millis(1200);
                while Instant::now() < deadline {
                    if read_json_file::<ServiceHostStatus>(&service_status_path())
                        .is_some_and(|st| st.version == env!("CARGO_PKG_VERSION"))
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(60));
                }
            }
        }
    } else if !is_process_elevated() && service_tray::is_service_running() {
        let svc_outdated = !service_tray::installed_service_exe_matches_current()
            || existing_svc_status
                .as_ref()
                .is_some_and(|st| st.version != env!("CARGO_PKG_VERSION"));
        if svc_outdated {
            ui.set_status_text(
                "提示：系统后台服务版本或路径较旧，请以管理员身份运行一次或点击重装服务以启用最新剪贴板与快捷键修复"
                    .into(),
            );
        }
    }

    ui.on_save_relay_token(move |tok| {
        save_relay_control_token_locally(tok.as_str());
    });
    {
        let ui_weak = ui.as_weak();
        ui.on_copy_to_clipboard(move |val| {
            let clean = val.to_string();
            if clean.trim().is_empty() {
                return;
            }
            let copied = arboard::Clipboard::new()
                .and_then(|mut cb| cb.set_text(clean.clone()))
                .is_ok();
            if copied {
                if let Some(w) = ui_weak.upgrade() {
                    w.set_status_text("已复制到剪贴板".into());
                }
            }
        });
    }

    setup_tray_and_m2_callbacks(
        &ui,
        unattended_store.clone(),
        unattended_passcode.clone(),
        trusted_store.clone(),
        known_peers_store.clone(),
        peer_auth_store.clone(),
        minimize_to_tray.clone(),
        ipc_cmd.clone(),
    );

    // 0. Optional one-click UAC elevation (Windows) / Accessibility authorization (macOS)
    {
        #[cfg(target_os = "macos")]
        let ui_elev = ui.as_weak();
        ui.on_elevate_host(move || {
            #[cfg(target_os = "macos")]
            {
                let trusted = aether_input::is_macos_accessibility_trusted(true);
                if !trusted {
                    aether_input::open_macos_accessibility_settings();
                }
                if let Some(w) = ui_elev.upgrade() {
                    w.set_is_elevated(trusted);
                    let (now_inst, badge, desc, action) =
                        service_tray::platform_service_ui_strings();
                    w.set_service_installed(now_inst);
                    w.set_service_badge_text(badge.into());
                    w.set_service_desc_text(desc.into());
                    w.set_service_action_text(action.into());
                    if trusted {
                        w.set_status_text("macOS 辅助功能（键鼠控制）权限已就绪".into());
                    } else {
                        w.set_status_text(
                            "请在「系统设置 → 安全性与隐私 → 辅助功能」勾选 AetherDesk（升级后若已勾选请先点「-」移除再重加）".into(),
                        );
                    }
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                if let Ok(true) = relaunch_as_admin_with_args(&["--no-auto-elevate"]) {
                    std::process::exit(0);
                }
            }
        });
    }
    #[cfg(target_os = "macos")]
    {
        let ui_mac_perm = ui.as_weak();
        rt.spawn(async move {
            let mut last_state = (
                aether_input::is_macos_accessibility_trusted(false),
                aether_input::is_macos_screen_recording_trusted(false),
            );
            loop {
                tokio::time::sleep(Duration::from_millis(2500)).await;
                let cur_state = (
                    aether_input::is_macos_accessibility_trusted(false),
                    aether_input::is_macos_screen_recording_trusted(false),
                );
                if cur_state != last_state {
                    last_state = cur_state;
                    let ui_c = ui_mac_perm.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = ui_c.upgrade() {
                            w.set_is_elevated(cur_state.0);
                            let (now_inst, badge, desc, action) =
                                service_tray::platform_service_ui_strings();
                            w.set_service_installed(now_inst);
                            w.set_service_badge_text(badge.into());
                            w.set_service_desc_text(desc.into());
                            w.set_service_action_text(action.into());
                            if cur_state.0 {
                                w.set_status_text("macOS 辅助功能（键鼠控制）权限已生效".into());
                            }
                        }
                    });
                }
            }
        });
    }

    // 1. Rotate 6-digit verification passcode & optional auto-rotate setting
    {
        let pass_ref = active_passcode.clone();
        let ipc_pass = ipc_cmd.clone();
        let ui_weak = ui.as_weak();
        ui.on_refresh_passcode(move || {
            let next = generate_6digit_passcode();
            *pass_ref.write() = next.clone();
            ipc_pass.update(|c| c.active_passcode = next.clone());
            if let Some(win) = ui_weak.upgrade() {
                win.set_local_passcode(next.into());
            }
        });
    }
    {
        let auto_rot_ref = auto_rotate_passcode.clone();
        let ipc_rot = ipc_cmd.clone();
        ui.on_toggle_auto_rotate_passcode(move |enabled| {
            auto_rot_ref.store(enabled, Ordering::Relaxed);
            save_auto_rotate_passcode(enabled);
            ipc_rot.update(|c| c.auto_rotate_passcode = enabled);
        });
    }
    {
        let req_appr_ref = require_manual_approval.clone();
        let ipc_appr = ipc_cmd.clone();
        let ui_weak = ui.as_weak();
        ui.on_toggle_manual_approval(move |enabled| {
            req_appr_ref.store(enabled, Ordering::Relaxed);
            save_manual_approval(enabled);
            ipc_appr.update(|c| c.require_manual_approval = enabled);
            if let Some(w) = ui_weak.upgrade() {
                w.set_status_text(
                    if enabled {
                        "已开启连接二次验证：远程控制需本机手动点击接受"
                    } else {
                        "已关闭连接二次验证"
                    }
                    .into(),
                );
            }
        });
    }
    {
        let ctrl = approval_controller.clone();
        ui.on_respond_manual_approval(move |accepted| {
            ctrl.respond(accepted);
        });
    }

    // 2. Disconnect active screen-sharing session (Mandatory user stop button)
    {
        let sess_holder = active_session.clone();
        let ipc_disc = ipc_cmd.clone();
        let ui_weak = ui.as_weak();
        ui.on_disconnect_active_sharing(move || {
            // Leave entry in `active_session` until cleanup finishes so reconnects still await done_notify.
            if let Some(sess) = sess_holder.lock().as_ref() {
                sess.stop_flag.store(true, Ordering::Relaxed);
            }
            ipc_disc.update(|c| {
                c.disconnect_seq = c.disconnect_seq.wrapping_add(1);
            });
            let mut quit_after = false;
            if let Some(win) = ui_weak.upgrade() {
                quit_after = win.get_pending_quit_after_disconnect();
                win.set_pending_quit_after_disconnect(false);
                win.set_confirm_disconnect_open(false);
                win.set_active_sharing_banner("".into());
            }
            if quit_after {
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(180));
                    let _ = slint::invoke_from_event_loop(|| {
                        let _ = slint::quit_event_loop();
                    });
                });
            }
        });
    }

    // 3. One-click embedded local signal server on 0.0.0.0:8440 for instant LAN/self-test
    {
        let rt_handle = rt.handle().clone();
        let node_holder = shared_node.clone();
        let ipc_sig = ipc_cmd.clone();
        let ui_weak = ui.as_weak();
        ui.on_start_embedded_signal(move || {
            let ui_inner = ui_weak.clone();
            let node_inner = node_holder.clone();
            let ipc_inner = ipc_sig.clone();
            rt_handle.spawn(async move {
                let state = SignalServerState::new_in_memory();
                let app = build_signal_router(state);
                match tokio::net::TcpListener::bind("0.0.0.0:8440").await {
                    Ok(listener) => {
                        let _ = slint::invoke_from_event_loop({
                            let ui_inner = ui_inner.clone();
                            move || {
                                if let Some(w) = ui_inner.upgrade() {
                                    w.set_local_signal_running(true);
                                    w.set_status_text(
                                        "本机内嵌信令服务已启动 (http://127.0.0.1:8440)".into(),
                                    );
                                }
                            }
                        });
                        tokio::spawn(async move {
                            let _ = axum::serve(listener, app).await;
                        });
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let maybe_node = node_inner.read().clone();
                        if let Some(node) = maybe_node {
                            let _ = node.publish_lease_once().await;
                        } else {
                            ipc_inner.update(|_| {});
                        }
                    }
                    Err(err) => {
                        let msg = format!("端口 8440 绑定失败（可能已在运行）: {err}");
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_inner.upgrade() {
                                w.set_status_text(msg.into());
                            }
                        });
                    }
                }
            });
        });
    }

    // 4. Immediately apply Signal & Relay URL changes (both explicit click/Enter and debounced auto-apply)
    {
        let rt_handle = rt.handle().clone();
        let node_holder = shared_node.clone();
        let ipc_apply = ipc_cmd.clone();
        let ui_weak = ui.as_weak();
        let edit_gen = Arc::new(AtomicU64::new(0));
        let edit_gen_click = edit_gen.clone();

        ui.on_apply_signal_url(move |new_url, new_relay| {
            edit_gen_click.fetch_add(1, Ordering::Relaxed);
            let url_str = new_url.to_string().trim().to_string();
            let relay_str = new_relay.to_string().trim().to_string();
            let holder_inner = node_holder.clone();
            let ipc_inner = ipc_apply.clone();
            let ui_inner = ui_weak.clone();
            rt_handle.spawn(async move {
                let maybe_node = holder_inner.read().clone();
                if let Some(node) = maybe_node {
                    apply_signal_and_relay_live(node, url_str.clone(), relay_str.clone(), ui_inner).await;
                    ipc_inner.update(|c| {
                        c.signal_url = url_str;
                        c.relay_url = relay_str;
                    });
                } else {
                    save_signal_url_locally(&url_str);
                    save_relay_url_locally(&relay_str);
                    ipc_inner.update(|c| {
                        c.signal_url = url_str;
                        c.relay_url = relay_str;
                    });
                    let msg = if service_tray::is_service_running() {
                        "已同步信令与中继配置至 SYSTEM 服务..."
                    } else {
                        "P2P 节点正在初始化中..."
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = ui_inner.upgrade() {
                            w.set_status_text(msg.into());
                        }
                    });
                }
            });
        });

        let rt_edit = rt.handle().clone();
        let node_edit = shared_node.clone();
        let ipc_edit = ipc_cmd.clone();
        let ui_edit = ui.as_weak();
        ui.on_settings_edited(move |new_url, new_relay| {
            let gen = edit_gen.fetch_add(1, Ordering::Relaxed) + 1;
            let url_str = new_url.to_string().trim().to_string();
            let relay_str = new_relay.to_string().trim().to_string();
            let signal_valid = url_str.is_empty() || is_plausible_http_url(&url_str);
            let relay_valid = relay_str.is_empty() || is_plausible_http_url(&relay_str);
            if !signal_valid || !relay_valid {
                return;
            }
            let gen_ref = edit_gen.clone();
            let holder_inner = node_edit.clone();
            let ipc_inner = ipc_edit.clone();
            let ui_inner = ui_edit.clone();
            rt_edit.spawn(async move {
                tokio::time::sleep(Duration::from_millis(650)).await;
                if gen_ref.load(Ordering::Relaxed) != gen {
                    return;
                }
                let maybe_node = holder_inner.read().clone();
                if let Some(node) = maybe_node {
                    apply_signal_and_relay_live(node, url_str.clone(), relay_str.clone(), ui_inner).await;
                    ipc_inner.update(|c| {
                        c.signal_url = url_str;
                        c.relay_url = relay_str;
                    });
                } else {
                    save_signal_url_locally(&url_str);
                    save_relay_url_locally(&relay_str);
                    ipc_inner.update(|c| {
                        c.signal_url = url_str;
                        c.relay_url = relay_str;
                    });
                }
            });
        });
    }

    // 5. Connect to remote peer and open isolated DX12/GPU wgpu viewport process
    {
        let ui_weak = ui.as_weak();
        let kp_conn = known_peers_store.clone();
        let pa_conn = peer_auth_store.clone();
        ui.on_connect_remote(
            move |target, passcode, yuv444, resolution_index, scale_index, fps_index, bitrate_str| {
                let raw_target = target.to_string().trim().to_string();
                let effective_target = if raw_target.is_empty() {
                    if let Some(last) = pa_conn.last_target() {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_remote_target_input(last.clone().into());
                        }
                        last
                    } else {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_connect_error_title("请输入连接代码".into());
                            w.set_connect_error_detail(
                                "请先输入对方 9 位设备代码、局域网 IP（如 192.168.1.10）或粘贴 aether:// 短链票据。".into(),
                            );
                            w.set_connect_error_open(true);
                            w.set_status_text("请输入对方设备代码后再连接".into());
                        }
                        return;
                    }
                } else {
                    raw_target
                };

                let raw_passcode = passcode.to_string().trim().to_string();
                let effective_passcode = if raw_passcode.is_empty() {
                    if let Some(saved_pwd) = pa_conn.get_passcode(&effective_target) {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_remote_passcode_input(saved_pwd.clone().into());
                        }
                        saved_pwd
                    } else {
                        // Leave empty so public-key whitelisted controllers connect passwordlessly!
                        String::new()
                    }
                } else {
                    raw_passcode
                };

                // Persist last target and entered peer passcode (DPAPI-sealed) across restarts.
                pa_conn.record_connect_attempt(&effective_target, &effective_passcode);

                let (sig_url, relay_url, codec_index, audio_enabled, fluid_motion) = ui_weak
                    .upgrade()
                    .map(|w| {
                        w.set_connect_error_open(false);
                        let sig = w.get_signal_url_input().to_string();
                        let rel = w.get_relay_url_input().to_string().trim().to_string();
                        let fluid = w.get_degrade_policy_index() == 1;
                        save_relay_url_locally(&rel);
                        save_fluid_motion_locally(fluid);
                        (
                            sig,
                            if rel.is_empty() { None } else { Some(rel) },
                            w.get_stream_codec_index(),
                            w.get_audio_enabled(),
                            fluid,
                        )
                    })
                    .unwrap_or_else(|| ("http://127.0.0.1:8440".into(), None, 0, true, false));

                let peer_alias = lookup_peer_alias(&kp_conn, &effective_target);
                launch_viewer_with_ui_callbacks(
                    viewer_worker::ViewerLaunchSpec {
                        target: effective_target,
                        peer_alias,
                        passcode: effective_passcode,
                        signal_url: sig_url,
                        relay_url,
                        yuv444,
                        resolution: aether_codec::StreamResolution::from_index(resolution_index)
                            .as_str()
                            .to_string(),
                        scale: aether_render::DisplayScaleMode::from_index(scale_index)
                            .as_str()
                            .to_string(),
                        fps: fps_from_index(fps_index),
                        bitrate_mbps: parse_bitrate_mbps(&bitrate_str),
                        codec: aether_codec::CodecPreference::from_index(codec_index)
                            .as_str()
                            .to_string(),
                        audio_enabled,
                        fluid_motion,
                    },
                    ui_weak.clone(),
                    kp_conn.clone(),
                    pa_conn.clone(),
                );
            },
        );
    }

    // 6. Smart Host-Ownership Supervisor:
    //    - When `AetherDeskSvc` (`NT AUTHORITY\SYSTEM`) is running, it exclusively owns the
    //      Short Code `AetherNode` (for Lock Screen / Winlogon / UAC Secure Desktop access) while
    //      this GUI mirrors its live ticket, status, sharing banner, passcode, and approval prompts.
    //    - When `AetherDeskSvc` is not running (uninstalled / stopped), this GUI seamlessly binds
    //      and runs an in-process `AetherNode` host listener.
    {
        let id_boot = identity.clone();
        let pass_boot = active_passcode.clone();
        let unatt_boot = unattended_passcode.clone();
        let trust_boot = trusted_store.clone();
        let sess_holder = active_session.clone();
        let sess_seq_boot = session_seq.clone();
        let auto_rot_boot = auto_rotate_passcode.clone();
        let req_appr_boot = require_manual_approval.clone();
        let appr_ctrl_boot = approval_controller.clone();
        let ipc_boot = ipc_cmd.clone();
        let node_holder = shared_node.clone();
        let ui_weak = ui.as_weak();
        let default_sig = ui.get_signal_url_input().to_string();
        let default_relay = {
            let r = ui.get_relay_url_input().to_string().trim().to_string();
            if r.is_empty() { None } else { Some(r) }
        };

        let local_approval_handler: ManualApprovalHandler = {
            let req_flag = req_appr_boot.clone();
            let ctrl = appr_ctrl_boot.clone();
            Arc::new(move |req: IncomingApprovalRequest| {
                let req_flag = req_flag.clone();
                let ctrl = ctrl.clone();
                Box::pin(async move {
                    if !req_flag.load(Ordering::Relaxed) {
                        return ManualApprovalDecision::Approved;
                    }
                    let rx = ctrl.present_local(req);
                    match tokio::time::timeout(Duration::from_secs(30), rx).await {
                        Ok(Ok(true)) => ManualApprovalDecision::Approved,
                        Ok(Ok(false)) => ManualApprovalDecision::Declined,
                        Ok(Err(_)) | Err(_) => ManualApprovalDecision::TimedOut,
                    }
                })
            })
        };

        rt.spawn(async move {
            let mut last_svc_ticket = String::new();
            let mut last_svc_status = String::new();
            let mut last_svc_banner = String::new();
            let mut last_rotate_seq: u64 = read_json_file::<ServiceHostStatus>(&service_status_path())
                .map(|s| s.passcode_rotate_seq)
                .unwrap_or(0);

            loop {
                if service_tray::is_service_running() {
                    let prev_node = { node_holder.write().take() };
                    if let Some(prev_node) = prev_node {
                        prev_node.shutdown().await;
                    }
                    if let Some(st) = read_json_file::<ServiceHostStatus>(&service_status_path()) {
                        if let Some(ref pending) = st.pending_approval {
                            if pending.expires_at_unix_ms > now_unix_ms() {
                                appr_ctrl_boot.present_service_ipc(pending);
                            } else {
                                appr_ctrl_boot.dismiss_service_if_cleared(None);
                            }
                        } else {
                            appr_ctrl_boot.dismiss_service_if_cleared(None);
                        }

                        let ticket_changed =
                            !st.direct_ticket.is_empty() && st.direct_ticket != last_svc_ticket;
                        let status_changed =
                            !st.status_text.is_empty() && st.status_text != last_svc_status;
                        let banner_changed = st.active_sharing_banner != last_svc_banner;
                        let rotated = st.passcode_rotate_seq != last_rotate_seq
                            && st.active_passcode.len() == 6;

                        if ticket_changed {
                            last_svc_ticket = st.direct_ticket.clone();
                        }
                        if status_changed {
                            last_svc_status = st.status_text.clone();
                        }
                        if banner_changed {
                            last_svc_banner = st.active_sharing_banner.clone();
                        }
                        if rotated {
                            last_rotate_seq = st.passcode_rotate_seq;
                            *pass_boot.write() = st.active_passcode.clone();
                        }

                        if ticket_changed || status_changed || banner_changed || rotated {
                            let ui_cb = ui_weak.clone();
                            let t = if ticket_changed { Some(st.direct_ticket) } else { None };
                            let s = if status_changed { Some(st.status_text) } else { None };
                            let b = if banner_changed {
                                Some(st.active_sharing_banner)
                            } else {
                                None
                            };
                            let p = if rotated { Some(st.active_passcode) } else { None };
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = ui_cb.upgrade() {
                                    if let Some(val) = t {
                                        w.set_direct_ticket(val.into());
                                    }
                                    if let Some(val) = s {
                                        w.set_status_text(val.into());
                                    }
                                    if let Some(val) = b {
                                        let cleared = val.is_empty();
                                        w.set_active_sharing_banner(val.into());
                                        if cleared {
                                            w.set_confirm_disconnect_open(false);
                                            w.set_pending_quit_after_disconnect(false);
                                        }
                                    }
                                    if let Some(val) = p {
                                        w.set_local_passcode(val.into());
                                    }
                                }
                            });
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    continue;
                }

                // Service is not running: clear cached service-mirror strings & stale IPC prompts.
                appr_ctrl_boot.dismiss_service_if_cleared(None);
                last_svc_ticket.clear();
                last_svc_status.clear();
                last_svc_banner.clear();

                let live_sig = load_saved_signal_url().unwrap_or_else(|| default_sig.clone());
                let live_relay = load_saved_relay_url().or_else(|| default_relay.clone());
                let node = match AetherNode::bind(id_boot.clone(), Some(live_sig), live_relay).await {
                    Ok(n) => n,
                    Err(err) => {
                        let msg = format!("绑定 QUIC P2P 节点失败: {err}");
                        let ui_err = ui_weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_err.upgrade() {
                                w.set_status_text(msg.into());
                            }
                        });
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        continue;
                    }
                };

                // Wait up to 1.5s for iroh home-relay & QAD discovery so the very first lease
                // already carries the active relay URL + public UDP addresses.
                let _ = tokio::time::timeout(Duration::from_millis(1500), node.endpoint().online())
                    .await;
                let mut last_ticket = node.export_direct_ticket();
                let _ = node.publish_lease_once().await;
                *node_holder.write() = Some(node.clone());

                let ui_ready = ui_weak.clone();
                let initial_ticket = last_ticket.clone();
                let relay_summary = node.active_relay_summary();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = ui_ready.upgrade() {
                        w.set_direct_ticket(initial_ticket.into());
                        w.set_status_text(format!("QUIC 就绪 ({relay_summary})").into());
                    }
                });

                // Periodically refresh direct_ticket in the UI as QAD/STUN finishes discovering WAN/relay addrs
                let node_ticket = node.clone();
                let ui_ticket = ui_weak.clone();
                let ticket_task = tokio::spawn(async move {
                    for delay in [1_000u64, 2_500, 5_000, 30_000] {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        if node_ticket.endpoint().is_closed() {
                            return;
                        }
                        let next_ticket = node_ticket.export_direct_ticket();
                        if next_ticket != last_ticket {
                            last_ticket = next_ticket.clone();
                            let _ = node_ticket.publish_lease_once().await;
                            let ui_cb = ui_ticket.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = ui_cb.upgrade() {
                                    w.set_direct_ticket(next_ticket.into());
                                }
                            });
                        }
                    }
                    let mut interval = tokio::time::interval(Duration::from_secs(30));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        if node_ticket.endpoint().is_closed() {
                            return;
                        }
                        let next_ticket = node_ticket.export_direct_ticket();
                        if next_ticket != last_ticket {
                            last_ticket = next_ticket.clone();
                            let _ = node_ticket.publish_lease_once().await;
                            let ui_cb = ui_ticket.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = ui_cb.upgrade() {
                                    w.set_direct_ticket(next_ticket.into());
                                }
                            });
                        }
                    }
                });

                // Background watcher that cleanly hands host ownership to `AetherDeskSvc` the
                // moment the user installs/starts the Windows SYSTEM service, aborting GUI lease
                // publishes FIRST and instructing `AetherDeskSvc` to re-claim the Relay & Signal
                // lease right after GUI's duplicate Endpoint shuts down.
                let node_watch = node.clone();
                let sess_watch = sess_holder.clone();
                let holder_watch = node_holder.clone();
                let ticket_abort = ticket_task.abort_handle();
                let ipc_watch = ipc_boot.clone();
                let svc_watcher = tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_millis(450));
                    loop {
                        tick.tick().await;
                        if node_watch.endpoint().is_closed() {
                            break;
                        }
                        if service_tray::is_service_running() {
                            tracing::info!(
                                "AetherDeskSvc detected running; handing host listener ownership to SYSTEM service"
                            );
                            ticket_abort.abort();
                            if let Some(prev) = sess_watch.lock().clone() {
                                prev.stop_flag.store(true, Ordering::Relaxed);
                            }
                            *holder_watch.write() = None;
                            node_watch.shutdown().await;
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            ipc_watch.update(|c| {
                                c.republish_lease_seq =
                                    c.republish_lease_seq.wrapping_add(1).max(1);
                            });
                            break;
                        }
                    }
                });

                // Accept incoming remote assistance sessions concurrently in-process while service is off
                let handshake_sem = Arc::new(tokio::sync::Semaphore::new(8));
                let handoff_lock = Arc::new(tokio::sync::Mutex::new(()));
                let handshakes_in_flight = Arc::new(AtomicUsize::new(0));
                struct GuiHandshakeGuard(Arc<AtomicUsize>);
                impl Drop for GuiHandshakeGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                ensure_screen_metrics_cache_maintainer();
                while let Some(incoming) = node.accept_incoming_conn().await {
                    // Phase 3 T3: see the matching comment in the headless service accept loop.
                    let accept_at = Instant::now();
                    let Ok(permit) = handshake_sem.clone().try_acquire_owned() else {
                        tracing::warn!("host busy with concurrent handshakes; dropping excess connection");
                        continue;
                    };
                    handshakes_in_flight.fetch_add(1, Ordering::AcqRel);
                    let hs_guard = GuiHandshakeGuard(handshakes_in_flight.clone());
                    let node_auth = node.clone();
                    let pass_auth = pass_boot.clone();
                    let unatt_auth = unatt_boot.clone();
                    let trust_auth = trust_boot.clone();
                    let appr_auth = local_approval_handler.clone();
                    let handoff_guard_lock = handoff_lock.clone();
                    let sess_holder_task = sess_holder.clone();
                    let sess_seq_task = sess_seq_boot.clone();
                    let auto_rot_task = auto_rot_boot.clone();
                    let ui_task = ui_weak.clone();
                    let hs_counter_task = handshakes_in_flight.clone();
                    tokio::spawn(async move {
                        let _hs_guard = hs_guard;
                        let ((dw, dh), mon_cnt) = screen_metrics_for_incoming_session().await;
                        let auth_res = node_auth
                            .authenticate_incoming_host_session(
                                incoming,
                                pass_auth.clone(),
                                Some(unatt_auth),
                                Some(trust_auth),
                                Some(appr_auth),
                                dw,
                                dh,
                                mon_cnt,
                            )
                            .await;
                        tracing::info!(
                            target: "aether_host::handshake_timing",
                            accept_to_auth_result_ms = accept_at.elapsed().as_millis() as u64,
                            accepted = auth_res.is_ok(),
                            "handshake timing"
                        );
                        drop(permit);
                        match auth_res {
                            Ok(host_session) => {
                                let _handoff = handoff_guard_lock.lock().await;
                                let prev_sess = { sess_holder_task.lock().clone() };
                                if let Some(prev) = prev_sess {
                                    let handoff_wait_at = Instant::now();
                                    prev.stop_flag.store(true, Ordering::Relaxed);
                                    let deadline =
                                        tokio::time::Instant::now() + Duration::from_secs(4);
                                    while !prev.finished.load(Ordering::Acquire) {
                                        let notified = prev.done_notify.notified();
                                        if prev.finished.load(Ordering::Acquire) {
                                            break;
                                        }
                                        if tokio::time::timeout_at(deadline, notified)
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    tracing::info!(
                                        target: "aether_host::handshake_timing",
                                        handoff_wait_ms = handoff_wait_at.elapsed().as_millis() as u64,
                                        prev_finished = prev.finished.load(Ordering::Acquire),
                                        "handshake timing: waited for previous session handoff"
                                    );
                                }

                                let my_id = sess_seq_task.fetch_add(1, Ordering::AcqRel) + 1;
                                let peer_short =
                                    format!("{:.10}", host_session.viewer_id.to_string());
                                let stop_flag = Arc::new(AtomicBool::new(false));
                                let updating_restart = Arc::new(AtomicBool::new(false));
                                let finished = Arc::new(AtomicBool::new(false));
                                let done_notify = Arc::new(tokio::sync::Notify::new());
                                *sess_holder_task.lock() = Some(ActiveHostSession {
                                    id: my_id,
                                    stop_flag: stop_flag.clone(),
                                    updating_restart: updating_restart.clone(),
                                    finished: finished.clone(),
                                    done_notify: done_notify.clone(),
                                });
                                drop(_handoff);
                                drop(_hs_guard);

                                let ui_on = ui_task.clone();
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(w) = ui_on.upgrade() {
                                        w.set_active_sharing_banner(
                                            format!("正在共享本机桌面给控制端 ({peer_short}...)")
                                                .into(),
                                        );
                                    }
                                });

                                let ui_off = ui_task.clone();
                                let ui_notice = ui_task.clone();
                                let (on_notice, mut notice_rx) =
                                    tokio::sync::mpsc::unbounded_channel::<String>();
                                tokio::spawn(async move {
                                    while let Some(msg) = notice_rx.recv().await {
                                        let ui_cb = ui_notice.clone();
                                        let _ = slint::invoke_from_event_loop(move || {
                                            if let Some(w) = ui_cb.upgrade() {
                                                w.set_status_text(msg.into());
                                            }
                                        });
                                    }
                                });
                                let pass_rotate = pass_auth.clone();
                                let sess_holder_done = sess_holder_task.clone();
                                let sess_seq_done = sess_seq_task.clone();
                                let auto_rotate_done = auto_rot_task.clone();
                                let node_done = node_auth.clone();
                                let upd_done = updating_restart.clone();
                                let hs_done = hs_counter_task;
                                tokio::spawn(async move {
                                    let clean_disconnect = presenter::serve_authenticated_peer(
                                        host_session,
                                        stop_flag,
                                        updating_restart,
                                        on_notice,
                                        accept_at,
                                    )
                                    .await
                                    .unwrap_or(false);
                                    finished.store(true, Ordering::Release);
                                    done_notify.notify_waiters();

                                    if sess_seq_done.load(Ordering::Acquire) == my_id {
                                        {
                                            let mut guard = sess_holder_done.lock();
                                            if guard.as_ref().is_some_and(|s| s.id == my_id) {
                                                *guard = None;
                                            }
                                        }
                                        let peer_reconnecting =
                                            hs_done.load(Ordering::Acquire) > 0;
                                        if !peer_reconnecting {
                                            node_done.refresh_transport_after_session().await;
                                        }
                                        let next_pass = if clean_disconnect
                                            && !peer_reconnecting
                                            && auto_rotate_done.load(Ordering::Relaxed)
                                            && !upd_done.load(Ordering::Relaxed)
                                        {
                                            let next = generate_6digit_passcode();
                                            *pass_rotate.write() = next.clone();
                                            Some(next)
                                        } else {
                                            None
                                        };
                                        let _ = slint::invoke_from_event_loop(move || {
                                            if let Some(w) = ui_off.upgrade() {
                                                w.set_active_sharing_banner("".into());
                                                w.set_confirm_disconnect_open(false);
                                                w.set_pending_quit_after_disconnect(false);
                                                if let Some(next) = next_pass {
                                                    w.set_local_passcode(next.into());
                                                }
                                            }
                                        });
                                    } else if !clean_disconnect
                                        && hs_done.load(Ordering::Acquire) == 0
                                        && { sess_holder_done.lock().is_none() }
                                    {
                                        node_done.refresh_transport_after_session().await;
                                    }
                                });
                            }
                            Err(err) => {
                                tracing::warn!("rejected incoming connection: {err:#}");
                            }
                        }
                    });
                }
                svc_watcher.abort();
                ticket_task.abort();
                *node_holder.write() = None;
            }
        });
    }

    // One-click redacted diagnostic bundle exporter (.zip)
    {
        let ui_diag = ui.as_weak();
        ui.on_export_diagnostics(move || {
            if let Some(w) = ui_diag.upgrade() {
                w.set_status_text("正在脱敏收集系统与虚拟屏诊断日志...".into());
            }
            let ui_done = ui_diag.clone();
            std::thread::spawn(move || {
                let res = diagnostics::export_diagnostic_bundle(Some("Exported from Launcher UI"));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = ui_done.upgrade() {
                        match res {
                            Ok(path) => {
                                let p_str = path.display().to_string();
                                if let Ok(mut cb) = arboard::Clipboard::new() {
                                    let _ = cb.set_text(p_str.clone());
                                }
                                w.set_status_text(
                                    format!("诊断日志包已导出（路径已复制）: {p_str}").into(),
                                );
                            }
                            Err(err) => {
                                w.set_status_text(format!("导出诊断日志失败: {err}").into());
                            }
                        }
                    }
                });
            });
        });
    }

    // Self-update check & one-click download/replace/restart wiring
    let latest_update_info: Arc<Mutex<Option<updater::ReleaseUpdateInfo>>> =
        Arc::new(Mutex::new(None));
    {
        let rt_upd = rt.handle().clone();
        let ui_upd = ui.as_weak();
        let info_holder = latest_update_info.clone();
        ui.on_check_for_updates(move |manual| {
            if let Some(w) = ui_upd.upgrade() {
                if w.get_update_checking() || w.get_update_downloading() {
                    return;
                }
                w.set_update_checking(true);
                w.set_update_error("".into());
                if manual {
                    w.set_status_text("正在检测最新版本...".into());
                }
            }
            let ui_inner = ui_upd.clone();
            let info_inner = info_holder.clone();
            rt_upd.spawn(async move {
                match updater::check_latest_release().await {
                    Ok(Some(info)) => {
                        let latest_tag = info.latest_version.clone();
                        let notes = info.release_notes.clone();
                        *info_inner.lock() = Some(info);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_inner.upgrade() {
                                w.set_update_checking(false);
                                w.set_update_available(true);
                                w.set_update_latest_version(latest_tag.clone().into());
                                w.set_update_notes(notes.into());
                                w.set_update_needs_password(false);
                                w.set_update_password_input("".into());
                                w.set_update_error("".into());
                                w.set_update_modal_open(true);
                                w.set_status_text(format!("发现新版本 {latest_tag}").into());
                            }
                        });
                    }
                    Ok(None) => {
                        *info_inner.lock() = None;
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_inner.upgrade() {
                                w.set_update_checking(false);
                                w.set_update_available(false);
                                if manual {
                                    w.set_status_text(
                                        format!(
                                            "当前已是最新版本 v{}",
                                            env!("CARGO_PKG_VERSION")
                                        )
                                        .into(),
                                    );
                                }
                            }
                        });
                    }
                    Err(err) => {
                        let msg = format!("检查更新失败: {err}");
                        tracing::debug!("{msg}");
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_inner.upgrade() {
                                w.set_update_checking(false);
                                if manual {
                                    w.set_status_text(msg.into());
                                }
                            }
                        });
                    }
                }
            });
        });
    }
    {
        ui.set_update_pkexec_available(cfg!(target_os = "linux"));
        let pending_privileged_swap: Arc<Mutex<Option<updater::PendingPrivilegedSwap>>> =
            Arc::new(Mutex::new(None));

        fn prepare_before_restart(
            sess_handoff: &Arc<Mutex<Option<ActiveHostSession>>>,
            pass_handoff: &Arc<RwLock<String>>,
            ipc_handoff: &GuiServiceCmdSync,
            target_ver: &str,
        ) {
            let svc_active = service_tray::is_service_running();
            let cur_pass = if svc_active {
                read_json_file::<ServiceHostStatus>(&service_status_path())
                    .map(|st| st.active_passcode.trim().to_string())
                    .filter(|p| p.len() == 6 && p.chars().all(|ch| ch.is_ascii_digit()))
                    .unwrap_or_else(|| pass_handoff.read().clone())
            } else {
                pass_handoff.read().clone()
            };
            save_one_time_update_passcode_lease(&cur_pass, target_ver);

            let active_viewers = viewer_worker::drain_active_viewers_for_update_handoff();
            save_one_time_update_viewer_lease(&active_viewers, target_ver);

            if let Some(sess) = sess_handoff.lock().clone() {
                sess.updating_restart.store(true, Ordering::Relaxed);
                sess.stop_flag.store(true, Ordering::Relaxed);
                let deadline = Instant::now() + Duration::from_millis(450);
                while !sess.finished.load(Ordering::Acquire) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            if svc_active {
                ipc_handoff.update(|c| {
                    c.prepare_update_restart_seq =
                        c.prepare_update_restart_seq.wrapping_add(1).max(1);
                    c.active_passcode = cur_pass.clone();
                });
                std::thread::sleep(Duration::from_millis(250));
                for _ in 0..10 {
                    let banner_cleared =
                        read_json_file::<ServiceHostStatus>(&service_status_path())
                            .is_some_and(|st| st.active_sharing_banner.trim().is_empty());
                    if banner_cleared {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }

        let rt_dl = rt.handle().clone();
        let ui_dl = ui.as_weak();
        let info_holder = latest_update_info.clone();
        let swap_holder = pending_privileged_swap.clone();
        let sess_dl = active_session.clone();
        let pass_dl = active_passcode.clone();
        let ipc_dl = ipc_cmd.clone();
        ui.on_confirm_self_update(move || {
            let Some(info) = info_holder.lock().clone() else {
                return;
            };
            if let Some(w) = ui_dl.upgrade() {
                if w.get_update_downloading() {
                    return;
                }
                w.set_update_downloading(true);
                w.set_update_needs_password(false);
                w.set_update_password_input("".into());
                w.set_update_progress_pct(1);
                w.set_update_status_detail("正在准备安全下载（更新期间保持远控连接）...".into());
                w.set_update_error("".into());
            }
            if let Some(old) = swap_holder.lock().take() {
                let _ = std::fs::remove_file(&old.staged_path);
            }
            let ui_prog = ui_dl.clone();
            let ui_done = ui_dl.clone();
            let swap_store = swap_holder.clone();
            let sess_handoff = sess_dl.clone();
            let pass_handoff = pass_dl.clone();
            let ipc_handoff = ipc_dl.clone();
            rt_dl.spawn(async move {
                let res = updater::download_and_apply_update(
                    info,
                    move |pct, detail| {
                        let ui_c = ui_prog.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_c.upgrade() {
                                w.set_update_progress_pct(pct);
                                w.set_update_status_detail(detail.into());
                            }
                        });
                    },
                    move |target_ver| {
                        prepare_before_restart(
                            &sess_handoff,
                            &pass_handoff,
                            &ipc_handoff,
                            target_ver,
                        );
                    },
                )
                .await;
                match res {
                    Ok(updater::UpdateApplyOutcome::Completed) => {}
                    Ok(updater::UpdateApplyOutcome::NeedsAdminPassword(swap)) => {
                        let prompt = format!(
                            "替换 {} 需要管理员 (sudo) 密码（更新包已校验完成，授权后自动重启）",
                            swap.target_exe.display()
                        );
                        *swap_store.lock() = Some(swap);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_done.upgrade() {
                                w.set_update_downloading(false);
                                w.set_update_needs_password(true);
                                w.set_update_password_input("".into());
                                w.set_update_password_prompt(prompt.into());
                                w.set_update_error("".into());
                            }
                        });
                    }
                    Err(err) => {
                        let msg = format!("自动更新失败: {err:#}");
                        tracing::warn!("{msg}");
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_done.upgrade() {
                                w.set_update_downloading(false);
                                w.set_update_error(msg.into());
                            }
                        });
                    }
                }
            });
        });

        // Submit administrator password (`sudo -S`) for Linux/macOS protected-path self-update.
        let rt_pwd = rt.handle().clone();
        let ui_pwd = ui.as_weak();
        let swap_pwd = pending_privileged_swap.clone();
        let sess_pwd = active_session.clone();
        let pass_pwd = active_passcode.clone();
        let ipc_pwd = ipc_cmd.clone();
        ui.on_submit_update_password(move |pwd_shared| {
            let pwd = pwd_shared.to_string();
            if pwd.is_empty() {
                if let Some(w) = ui_pwd.upgrade() {
                    w.set_update_error("请输入当前用户的 sudo 管理员密码".into());
                }
                return;
            }
            let Some(swap) = swap_pwd.lock().clone() else {
                return;
            };
            if let Some(w) = ui_pwd.upgrade() {
                if w.get_update_downloading() {
                    return;
                }
                w.set_update_downloading(true);
                w.set_update_progress_pct(99);
                w.set_update_status_detail("正在验证管理员密码并安全替换程序...".into());
                w.set_update_error("".into());
                w.set_update_password_input("".into());
            }
            let ui_done = ui_pwd.clone();
            let sess_h = sess_pwd.clone();
            let pass_h = pass_pwd.clone();
            let ipc_h = ipc_pwd.clone();
            rt_pwd.spawn_blocking(move || {
                let res = updater::apply_privileged_swap_unix(
                    &swap,
                    updater::UnixElevationMethod::SudoPassword(pwd),
                    move |target_ver| {
                        prepare_before_restart(&sess_h, &pass_h, &ipc_h, target_ver);
                    },
                );
                if let Err(err) = res {
                    let msg = format!("{err:#}");
                    tracing::warn!("privileged sudo self-update failed: {msg}");
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = ui_done.upgrade() {
                            w.set_update_downloading(false);
                            w.set_update_password_input("".into());
                            w.set_update_error(msg.into());
                        }
                    });
                }
            });
        });

        // Optional native Polkit (`pkexec`) graphical dialog elevation on Linux.
        let rt_pk = rt.handle().clone();
        let ui_pk = ui.as_weak();
        let swap_pk = pending_privileged_swap.clone();
        let sess_pk = active_session.clone();
        let pass_pk = active_passcode.clone();
        let ipc_pk = ipc_cmd.clone();
        ui.on_submit_update_pkexec(move || {
            let Some(swap) = swap_pk.lock().clone() else {
                return;
            };
            if let Some(w) = ui_pk.upgrade() {
                if w.get_update_downloading() {
                    return;
                }
                w.set_update_downloading(true);
                w.set_update_progress_pct(99);
                w.set_update_status_detail("正在等待系统 Polkit 弹窗授权...".into());
                w.set_update_error("".into());
            }
            let ui_done = ui_pk.clone();
            let sess_h = sess_pk.clone();
            let pass_h = pass_pk.clone();
            let ipc_h = ipc_pk.clone();
            rt_pk.spawn_blocking(move || {
                let res = updater::apply_privileged_swap_unix(
                    &swap,
                    updater::UnixElevationMethod::Pkexec,
                    move |target_ver| {
                        prepare_before_restart(&sess_h, &pass_h, &ipc_h, target_ver);
                    },
                );
                if let Err(err) = res {
                    let msg = format!("{err:#}");
                    tracing::warn!("privileged pkexec self-update failed: {msg}");
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = ui_done.upgrade() {
                            w.set_update_downloading(false);
                            w.set_update_error(msg.into());
                        }
                    });
                }
            });
        });

        // Cancel update modal and discard any staged binary cleanly.
        let ui_cancel = ui.as_weak();
        let swap_cancel = pending_privileged_swap.clone();
        ui.on_cancel_update_modal(move || {
            if let Some(old) = swap_cancel.lock().take() {
                let _ = std::fs::remove_file(&old.staged_path);
            }
            if let Some(w) = ui_cancel.upgrade() {
                w.set_update_needs_password(false);
                w.set_update_password_input("".into());
                w.set_update_error("".into());
                w.set_update_modal_open(false);
            }
        });
    }
    {
        let ui_auto = ui.as_weak();
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = ui_auto.upgrade() {
                    w.invoke_check_for_updates(false);
                }
            });
        });
    }

    // Show main window immediately on interactive startup, lock out maximize / double-click
    // maximize, and apply seamless Light Win11 titlebar chrome. On Windows & Linux `--autostart`
    // with `minimize_to_tray` enabled, stay silently in the system tray (avoiding popping over
    // Wayland lockscreens like `swaylock`/`hyprlock` on autologin boot) until clicked.
    let auto_relaunching_viewers = !pending_update_viewers.is_empty();
    let start_hidden_in_tray = cfg!(any(target_os = "windows", target_os = "linux"))
        && autostart_launch
        && minimize_to_tray.load(Ordering::Relaxed)
        && !auto_relaunching_viewers;
    if !start_hidden_in_tray {
        ui.show()?;
        service_tray::configure_main_window_chrome();
        if !auto_relaunching_viewers {
            service_tray::bring_main_window_to_front();
        }
    }
    if auto_relaunching_viewers {
        let ui_relaunch = ui.as_weak();
        let kp_relaunch = known_peers_store.clone();
        let pa_relaunch = peer_auth_store.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(260));
            let _ = slint::invoke_from_event_loop(move || {
                service_tray::configure_main_window_chrome();
                if let Some(w) = ui_relaunch.upgrade() {
                    w.set_status_text(
                        format!(
                            "已自动更新至最新版 v{}，正在无缝重启远控窗口...",
                            env!("CARGO_PKG_VERSION")
                        )
                        .into(),
                    );
                }
                for spec in pending_update_viewers {
                    launch_viewer_with_ui_callbacks(
                        spec,
                        ui_relaunch.clone(),
                        kp_relaunch.clone(),
                        pa_relaunch.clone(),
                    );
                }
            });
        });
    } else if !start_hidden_in_tray {
        let ui_fg = ui.as_weak();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            let _ = slint::invoke_from_event_loop(move || {
                if ui_fg.upgrade().is_some() {
                    service_tray::bring_main_window_to_front();
                }
            });
        });
    }
    #[cfg(unix)]
    {
        let sess_sig = active_session.clone();
        rt.spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sigint = signal(SignalKind::interrupt()).ok();
            let mut sighup = signal(SignalKind::hangup()).ok();
            let sig_name = tokio::select! {
                _ = async {
                    match sigterm.as_mut() {
                        Some(s) => {
                            s.recv().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => "SIGTERM",
                _ = async {
                    match sigint.as_mut() {
                        Some(s) => {
                            s.recv().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => "SIGINT",
                _ = async {
                    match sighup.as_mut() {
                        Some(s) => {
                            s.recv().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => "SIGHUP",
            };
            tracing::info!(
                "received {sig_name}; initiating graceful shutdown & virtual display teardown"
            );
            let maybe_sess = sess_sig.lock().clone();
            if let Some(sess) = maybe_sess {
                sess.stop_flag.store(true, Ordering::Relaxed);
            }
            // Wake Slint's event loop so normal exit cleanup tears down active sessions and
            // virtual displays cleanly within systemd's `TimeoutStopSec=5`.
            let quit_ok = slint::quit_event_loop().is_ok();
            // Safety fallback if the compositor/event loop is already torn down during reboot and
            // cannot unwind before `SIGKILL`:
            tokio::time::sleep(Duration::from_millis(if quit_ok { 2500 } else { 300 })).await;
            let _ = tokio::task::spawn_blocking(|| {
                let _ = aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(false);
                service_tray::shutdown_system_tray();
            })
            .await;
            std::process::exit(0);
        });
    }
    slint::run_event_loop_until_quit()?;
    // Normal user close / bottom-right tray Quit:
    // 1. Remove system tray icon immediately.
    // 2. Gracefully disconnect & terminate ALL active `--internal-viewer` remote control windows
    //    (including orphaned viewers) so remote Hosts immediately receive `Disconnect`.
    // 3. Gracefully disconnect any active incoming Host session (both in-process GUI Host and
    //    `AetherDeskSvc` `--headless-host`), shut down our QUIC node, clear update leases, and
    //    rotate the temporary 6-digit passcode so nothing stays connected after quitting!
    service_tray::shutdown_system_tray();
    let _ = viewer_worker::disconnect_and_terminate_all_viewers(false);

    if let Some(sess) = active_session.lock().clone() {
        sess.stop_flag.store(true, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_millis(3500);
        while !sess.finished.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = aether_vdd::VddController::new().reclaim_idle_managed_vdd();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = aether_vdd::VddController::new().force_dormant_for_shutdown_or_boot(false);
    }
    if let Some(node) = shared_node.write().take() {
        let _ = rt.block_on(tokio::time::timeout(
            Duration::from_millis(350),
            node.shutdown(),
        ));
    }

    clear_one_time_update_passcode_lease();
    clear_one_time_update_viewer_lease();
    let svc_was_sharing = service_tray::is_service_running()
        && read_json_file::<ServiceHostStatus>(&service_status_path())
            .is_some_and(|st| !st.active_sharing_banner.trim().is_empty());
    ipc_cmd.update(|c| {
        c.disconnect_seq = c.disconnect_seq.wrapping_add(1).max(1);
        c.active_passcode = generate_6digit_passcode();
    });
    if svc_was_sharing {
        let deadline = Instant::now() + Duration::from_millis(700);
        while Instant::now() < deadline {
            let cleared = read_json_file::<ServiceHostStatus>(&service_status_path())
                .is_some_and(|st| st.active_sharing_banner.trim().is_empty());
            if cleared {
                break;
            }
            std::thread::sleep(Duration::from_millis(45));
        }
    }
    std::process::exit(0);
}

#[cfg(target_os = "windows")]
fn vdd_op_result_path() -> PathBuf {
    app_data_dir(true).join("vdd_op_result.txt")
}

#[cfg(target_os = "windows")]
fn write_vdd_op_result(res: Result<(), String>) {
    let dir = app_data_dir(true);
    service_tray::ensure_shared_programdata_acl(&dir);
    let path = vdd_op_result_path();
    let payload = match res {
        Ok(()) => "OK".to_string(),
        Err(msg) => format!("ERR:{msg}"),
    };
    let _ = std::fs::write(path, payload);
}

#[cfg(target_os = "windows")]
fn install_bundled_official_mttvdd() -> anyhow::Result<aether_vdd::installer::VddInstallReport> {
    use anyhow::Context;

    let bytes = aether_vdd::installer::EMBEDDED_MTTVDD_ZIP;
    if bytes.len() != aether_vdd::installer::OFFICIAL_MTTVDD_ZIP_SIZE {
        anyhow::bail!(
            "安全校验拦截：内置驱动包字节长度异常（实际 {}，预期 {}）",
            bytes.len(),
            aether_vdd::installer::OFFICIAL_MTTVDD_ZIP_SIZE
        );
    }
    let expected_sha =
        aether_crypto::parse_sha256_digest(aether_vdd::installer::OFFICIAL_MTTVDD_ZIP_SHA256)
            .context("内置驱动 SHA-256 常量无效")?;
    let actual_sha = aether_crypto::sha256_digest(bytes);
    if !aether_crypto::constant_time_eq_32(&actual_sha, &expected_sha) {
        anyhow::bail!("安全校验拦截：内置官方 MttVDD 驱动包 SHA-256 哈希不匹配");
    }

    let exe = std::env::current_exe().context("无法获取当前程序路径")?;
    let report = aether_vdd::installer::install_bundled_mttvdd(&exe)?;
    Ok(report)
}

fn vdd_ui_strings() -> (bool, String, String) {
    #[cfg(target_os = "windows")]
    {
        match aether_vdd::pnp::query_vdd_device_state() {
            aether_vdd::VddDeviceState::NotInstalled => (
                false,
                "未安装".to_string(),
                "已内置官方签名 MttVDD 虚拟屏驱动（无需联网下载），一次安装永久生效、后续软件更新自动延续。采用 5 层防黑屏保护：平时禁用休眠、断开与关机自动关闭、开机自检守护，不影响重启登录。".to_string(),
            ),
            aether_vdd::VddDeviceState::InstalledDisabled => (
                true,
                "已安装 · 休眠待机".to_string(),
                "内置官方 MttVDD 虚拟屏驱动已就绪且处于安全休眠状态（安装一次永久生效，后续更新软件无需重装）。关屏远控或点击「+ 虚拟屏」时按需唤醒，断开/关机后自动禁用还原。".to_string(),
            ),
            aether_vdd::VddDeviceState::InstalledEnabled => {
                if let Some(code) = aether_vdd::pnp::query_vdd_problem_code() {
                    (
                        true,
                        format!("已安装 · 异常(Code {code})"),
                        "检测到虚拟屏驱动设备处于异常状态，请点击下方「重新安装 / 修复」离线修复，无需联网下载。".to_string(),
                    )
                } else {
                    (
                        true,
                        "已安装 · 运行中".to_string(),
                        "官方 MttVDD 虚拟屏驱动当前处于启用状态（正在提供虚拟显示支持）；断开连接或系统关机时将自动切换回安全休眠状态，后续软件更新无需重装。".to_string(),
                    )
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        (false, String::new(), String::new())
    }
}

fn setup_vdd_driver_callbacks(ui: &MainWindow, rt: tokio::runtime::Handle) {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = rt;
        ui.on_install_vdd_driver(|| {});
        ui.on_uninstall_vdd_driver(|| {});
    }
    #[cfg(target_os = "windows")]
    {
        let ui_inst = ui.as_weak();
        let rt_inst = rt.clone();
        ui.on_install_vdd_driver(move || {
            if let Some(w) = ui_inst.upgrade() {
                if w.get_vdd_busy() {
                    return;
                }
                w.set_vdd_busy(true);
                w.set_status_text(
                    "正在离线安装内置官方签名 MttVDD 驱动并配置防黑屏休眠守护...".into(),
                );
            }
            let ui_done = ui_inst.clone();
            rt_inst.spawn(async move {
                let outcome: Result<String, String> = if is_process_elevated() {
                    match tokio::task::spawn_blocking(install_bundled_official_mttvdd).await {
                        Ok(Ok(rep)) => {
                            let guard_note = if rep.boot_guard_registered {
                                "开机守护已注册"
                            } else {
                                "休眠保护已生效"
                            };
                            Ok(format!(
                                "已离线安装内置虚拟屏驱动 v{}（休眠待机 · {guard_note}，后续更新无需重装）",
                                aether_vdd::installer::OFFICIAL_MTTVDD_VERSION
                            ))
                        }
                        Ok(Err(err)) => Err(format!("安装虚拟屏驱动失败: {err:#}")),
                        Err(err) => Err(format!("驱动安装线程异常: {err}")),
                    }
                } else {
                    let res_path = vdd_op_result_path();
                    let _ = std::fs::remove_file(&res_path);
                    match relaunch_as_admin_with_args(&["--install-vdd-driver"]) {
                        Ok(true) => {
                            let deadline = Instant::now() + Duration::from_secs(75);
                            let mut parsed = None;
                            while Instant::now() < deadline {
                                if let Ok(raw) = std::fs::read_to_string(&res_path) {
                                    let trimmed = raw.trim().to_string();
                                    if !trimmed.is_empty() {
                                        let _ = std::fs::remove_file(&res_path);
                                        parsed = Some(trimmed);
                                        break;
                                    }
                                }
                                tokio::time::sleep(Duration::from_millis(300)).await;
                            }
                            match parsed {
                                Some(s) if s == "OK" => Ok(format!(
                                    "已离线安装内置虚拟屏驱动 v{}（休眠待机 · 开机守护已注册，后续更新无需重装）",
                                    aether_vdd::installer::OFFICIAL_MTTVDD_VERSION
                                )),
                                Some(s) => Err(format!(
                                    "安装虚拟屏驱动失败: {}",
                                    s.strip_prefix("ERR:").unwrap_or(&s)
                                )),
                                None => Err("等待提权安装虚拟屏驱动超时，请稍后刷新查看状态".into()),
                            }
                        }
                        Ok(false) => Err("已取消管理员授权，未安装虚拟屏驱动".into()),
                        Err(err) => Err(format!("请求管理员权限失败: {err}")),
                    }
                };
                let (vdd_inst, vdd_badge, vdd_desc) = tokio::task::spawn_blocking(vdd_ui_strings)
                    .await
                    .unwrap_or_else(|_| (false, "未安装".into(), String::new()));
                let _ = slint::invoke_from_event_loop(move || {
                    service_tray::configure_main_window_chrome();
                    if let Some(w) = ui_done.upgrade() {
                        w.set_vdd_busy(false);
                        w.set_vdd_installed(vdd_inst);
                        w.set_vdd_badge_text(vdd_badge.into());
                        w.set_vdd_desc_text(vdd_desc.into());
                        match outcome {
                            Ok(msg) => w.set_status_text(msg.into()),
                            Err(err) => w.set_status_text(err.into()),
                        }
                    }
                });
            });
        });

        let ui_uninst = ui.as_weak();
        ui.on_uninstall_vdd_driver(move || {
            if let Some(w) = ui_uninst.upgrade() {
                if w.get_vdd_busy() {
                    return;
                }
                w.set_vdd_busy(true);
                w.set_status_text("正在彻底卸载 MttVDD 虚拟屏驱动并清理开机守护任务...".into());
            }
            let ui_done = ui_uninst.clone();
            rt.spawn(async move {
                let outcome: Result<String, String> = if is_process_elevated() {
                    match tokio::task::spawn_blocking(aether_vdd::installer::uninstall_mttvdd).await
                    {
                        Ok(Ok(())) => Ok("已彻底卸载 MttVDD 虚拟屏驱动并清理所有配置与守护任务".into()),
                        Ok(Err(err)) => Err(format!("卸载虚拟屏驱动失败: {err}")),
                        Err(err) => Err(format!("卸载线程异常: {err}")),
                    }
                } else {
                    let res_path = vdd_op_result_path();
                    let _ = std::fs::remove_file(&res_path);
                    match relaunch_as_admin_with_args(&["--uninstall-vdd-driver"]) {
                        Ok(true) => {
                            let deadline = Instant::now() + Duration::from_secs(45);
                            let mut parsed = None;
                            while Instant::now() < deadline {
                                if let Ok(raw) = std::fs::read_to_string(&res_path) {
                                    let trimmed = raw.trim().to_string();
                                    if !trimmed.is_empty() {
                                        let _ = std::fs::remove_file(&res_path);
                                        parsed = Some(trimmed);
                                        break;
                                    }
                                }
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                            match parsed {
                                Some(s) if s == "OK" => {
                                    Ok("已彻底卸载 MttVDD 虚拟屏驱动并清理所有配置与守护任务".into())
                                }
                                Some(s) => Err(format!(
                                    "卸载虚拟屏驱动失败: {}",
                                    s.strip_prefix("ERR:").unwrap_or(&s)
                                )),
                                None => Err("等待提权卸载虚拟屏驱动超时".into()),
                            }
                        }
                        Ok(false) => Err("已取消管理员授权，未卸载虚拟屏驱动".into()),
                        Err(err) => Err(format!("请求管理员权限失败: {err}")),
                    }
                };
                let (vdd_inst, vdd_badge, vdd_desc) = tokio::task::spawn_blocking(vdd_ui_strings)
                    .await
                    .unwrap_or_else(|_| (false, "未安装".into(), String::new()));
                let _ = slint::invoke_from_event_loop(move || {
                    service_tray::configure_main_window_chrome();
                    if let Some(w) = ui_done.upgrade() {
                        w.set_vdd_busy(false);
                        w.set_vdd_installed(vdd_inst);
                        w.set_vdd_badge_text(vdd_badge.into());
                        w.set_vdd_desc_text(vdd_desc.into());
                        match outcome {
                            Ok(msg) => w.set_status_text(msg.into()),
                            Err(err) => w.set_status_text(err.into()),
                        }
                    }
                });
            });
        });
    }
}
