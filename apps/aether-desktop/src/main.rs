#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod presenter;
mod service_tray;
mod viewer_worker;

use aether_capture::DesktopCapturer;
use aether_crypto::{
    generate_6digit_passcode, DeviceIdentity, TrustedPeerStore, UnattendedPasscodeStore,
};
use aether_input::{
    enable_per_monitor_dpi_awareness, is_process_elevated, relaunch_as_admin_with_args,
};
use aether_net::{AetherNode, KnownPeerStore};
use aether_proto::format_short_code_pretty;
use aether_signal::{build_signal_router, SignalServerState};
use parking_lot::{Mutex, RwLock};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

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

fn app_data_dir(machine_scope: bool) -> PathBuf {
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

fn machine_identity_key_path() -> PathBuf {
    app_data_dir(true).join("device_identity.dpapi")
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

fn load_saved_signal_url() -> Option<String> {
    std::fs::read_to_string(settings_file_path())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn save_signal_url_locally(url: &str) {
    let path = settings_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, url.trim());
}

pub(crate) fn load_saved_relay_url() -> Option<String> {
    std::fs::read_to_string(relay_settings_file_path())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("AETHER_RELAY_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn save_relay_url_locally(url: &str) {
    let path = relay_settings_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, url.trim());
}

fn relay_token_settings_file_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("AetherDesk").join("relay_control_token.txt")
}

pub(crate) fn load_saved_relay_control_token() -> Option<String> {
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
    let path = relay_token_settings_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, token.trim());
}

fn auto_rotate_settings_file_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("AetherDesk").join("auto_rotate_passcode.txt")
}

fn load_saved_auto_rotate_passcode() -> bool {
    std::fs::read_to_string(auto_rotate_settings_file_path())
        .ok()
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn save_auto_rotate_passcode(enabled: bool) {
    let path = auto_rotate_settings_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, if enabled { "1" } else { "0" });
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
        let msg = format!("Invalid relay URL: {err}");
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
                Ok(()) => format!("Active: Signal={url_str} | Relay={relay_desc}"),
                Err(err) => {
                    format!("Relay active ({relay_desc}), Signal publish failed: {err}")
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
            let msg = format!("Invalid signal URL: {err}");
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
/// to serve Lock Screen / Winlogon / UAC Secure Desktop sessions without GUI.
fn run_headless_service_host() -> anyhow::Result<()> {
    let _ = aether_vdd::VddController::new().cleanup_stale_owned_display();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let identity = Arc::new(DeviceIdentity::load_or_create_with_scope(
        &machine_identity_key_path(),
        true,
    )?);
    let trusted_store = Arc::new(TrustedPeerStore::with_path(trusted_peers_path(true)));
    let unattended_store = UnattendedPasscodeStore::with_path(unattended_passcode_path(true), true);
    let active_passcode = Arc::new(RwLock::new(generate_6digit_passcode()));
    let unattended_passcode = Arc::new(RwLock::new(unattended_store.load()));

    let sig_url = std::fs::read_to_string(app_data_dir(true).join("signal_url.txt"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let relay_url = std::fs::read_to_string(app_data_dir(true).join("relay_url.txt"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    rt.block_on(async move {
        let node = AetherNode::bind(identity, sig_url, relay_url).await?;
        let active_session: Arc<Mutex<Option<ActiveHostSession>>> = Arc::new(Mutex::new(None));
        let session_seq = Arc::new(AtomicU64::new(0));
        loop {
            let (dw, dh) = DesktopCapturer::primary_screen_dimensions();
            let mon_cnt = DesktopCapturer::monitor_count();
            match node
                .accept_host_session_with_auth(
                    active_passcode.clone(),
                    Some(unattended_passcode.clone()),
                    Some(trusted_store.clone()),
                    dw,
                    dh,
                    mon_cnt,
                )
                .await
            {
                Ok(Some(host_session)) => {
                    let prev_sess = { active_session.lock().clone() };
                    if let Some(prev) = prev_sess {
                        prev.stop_flag.store(true, Ordering::Relaxed);
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                        while !prev.finished.load(Ordering::Acquire) {
                            let notified = prev.done_notify.notified();
                            if prev.finished.load(Ordering::Acquire)
                                || tokio::time::timeout_at(deadline, notified).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                    let my_id = session_seq.fetch_add(1, Ordering::AcqRel) + 1;
                    let stop_flag = Arc::new(AtomicBool::new(false));
                    let finished = Arc::new(AtomicBool::new(false));
                    let done_notify = Arc::new(tokio::sync::Notify::new());
                    *active_session.lock() = Some(ActiveHostSession {
                        id: my_id,
                        stop_flag: stop_flag.clone(),
                        finished: finished.clone(),
                        done_notify: done_notify.clone(),
                    });
                    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
                    let active_done = active_session.clone();
                    let seq_done = session_seq.clone();
                    let node_done = node.clone();
                    tokio::spawn(async move {
                        let _ = presenter::serve_authenticated_peer(host_session, stop_flag, tx).await;
                        finished.store(true, Ordering::Release);
                        done_notify.notify_waiters();
                        if seq_done.load(Ordering::Acquire) == my_id {
                            {
                                let mut g = active_done.lock();
                                if g.as_ref().is_some_and(|s| s.id == my_id) {
                                    *g = None;
                                }
                            }
                            node_done.refresh_transport_after_session().await;
                        }
                    });
                }
                Ok(None) => break,
                Err(err) => tracing::warn!("service host rejected session: {err:#}"),
            }
        }
        Ok::<(), anyhow::Error>(())
    })
}

fn setup_tray_and_m2_callbacks(
    ui: &MainWindow,
    unattended_store: Arc<UnattendedPasscodeStore>,
    unattended_passcode: Arc<RwLock<Option<String>>>,
    trusted_store: Arc<TrustedPeerStore>,
    known_peers_store: Arc<KnownPeerStore>,
    minimize_to_tray: Arc<AtomicBool>,
) {
    let ui_show = ui.as_weak();
    let ui_quit = ui.as_weak();
    service_tray::spawn_system_tray(
        move || {
            let u = ui_show.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = u.upgrade() {
                    let _ = w.show();
                    service_tray::bring_main_window_to_front();
                }
            });
        },
        move || {
            let u = ui_quit.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = u.upgrade() {
                    let _ = w.hide();
                }
                let _ = slint::quit_event_loop();
            });
        },
    );

    let min_flag = minimize_to_tray.clone();
    ui.window().on_close_requested(move || {
        if min_flag.load(Ordering::Relaxed) {
            slint::CloseRequestResponse::HideWindow
        } else {
            let _ = slint::quit_event_loop();
            slint::CloseRequestResponse::HideWindow
        }
    });

    ui.on_toggle_minimize_to_tray(move |enabled| {
        minimize_to_tray.store(enabled, Ordering::Relaxed);
        save_minimize_to_tray(enabled);
    });

    let unatt_ref = unattended_passcode.clone();
    let ui_save = ui.as_weak();
    ui.on_save_unattended_passcode(move |pwd| {
        let trimmed = pwd.to_string().trim().to_string();
        if trimmed.is_empty() {
            return;
        }
        match unattended_store.save(&trimmed) {
            Ok(()) => {
                *unatt_ref.write() = Some(trimmed.clone());
                let _ = UnattendedPasscodeStore::with_path(unattended_passcode_path(true), true)
                    .save(&trimmed);
                if let Some(w) = ui_save.upgrade() {
                    w.set_unattended_enabled(true);
                    w.set_unattended_passcode_input("".into());
                    w.set_status_text("Unattended password saved (DPAPI sealed)".into());
                }
            }
            Err(err) => {
                if let Some(w) = ui_save.upgrade() {
                    w.set_status_text(format!("Failed to save unattended password: {err}").into());
                }
            }
        }
    });

    let ui_clr = ui.as_weak();
    let unatt_clr_store = UnattendedPasscodeStore::with_path(unattended_passcode_path(false), false);
    ui.on_clear_unattended_passcode(move || {
        let _ = unatt_clr_store.clear();
        let _ = UnattendedPasscodeStore::with_path(unattended_passcode_path(true), true).clear();
        *unattended_passcode.write() = None;
        if let Some(w) = ui_clr.upgrade() {
            w.set_unattended_enabled(false);
            w.set_status_text("Unattended password cleared".into());
        }
    });

    setup_peer_and_service_callbacks(ui, trusted_store, known_peers_store);
}

fn setup_peer_and_service_callbacks(
    ui: &MainWindow,
    trusted_store: Arc<TrustedPeerStore>,
    known_peers_store: Arc<KnownPeerStore>,
) {
    let ts_add = trusted_store.clone();
    let ui_add = ui.as_weak();
    ui.on_add_trusted_peer(move |hex_id, alias| {
        match ts_add.trust_hex(&hex_id.to_string(), alias.to_string()) {
            Ok(entry) => {
                let _ = TrustedPeerStore::with_path(trusted_peers_path(true))
                    .trust_hex(&hex_id.to_string(), alias.to_string());
                if let Some(w) = ui_add.upgrade() {
                    refresh_trusted_peers_ui(&w, &ts_add);
                    w.set_trust_pubkey_input("".into());
                    w.set_trust_alias_input("".into());
                    w.set_status_text(
                        format!(
                            "Trusted controller added ({})",
                            format_short_code_pretty(&entry.short_code)
                        )
                        .into(),
                    );
                }
            }
            Err(err) => {
                if let Some(w) = ui_add.upgrade() {
                    w.set_status_text(format!("Invalid EndpointId hex: {err}").into());
                }
            }
        }
    });

    let ui_rev = ui.as_weak();
    ui.on_revoke_trusted_peer(move |hex_id| {
        let _ = trusted_store.revoke(&hex_id.to_string());
        let _ = TrustedPeerStore::with_path(trusted_peers_path(true)).revoke(&hex_id.to_string());
        if let Some(w) = ui_rev.upgrade() {
            refresh_trusted_peers_ui(&w, &trusted_store);
            w.set_status_text("Revoked trusted controller".into());
        }
    });

    let ui_svc = ui.as_weak();
    ui.on_toggle_service_install(move || {
        let res = if service_tray::is_service_installed() {
            service_tray::uninstall_service()
        } else {
            service_tray::install_and_start_service()
        };
        if let Some(w) = ui_svc.upgrade() {
            match res {
                Ok(()) => {
                    let now_inst = service_tray::is_service_installed();
                    w.set_service_installed(now_inst);
                    w.set_status_text(
                        if now_inst {
                            "SYSTEM Service (AetherDeskSvc) installed & running"
                        } else {
                            "SYSTEM Service uninstalled"
                        }
                        .into(),
                    );
                }
                Err(err) => {
                    w.set_status_text(
                        format!("Service operation failed (run as Admin): {err}").into(),
                    );
                }
            }
        }
    });

    let ui_sel = ui.as_weak();
    ui.on_select_known_peer(move |code| {
        if let Some(w) = ui_sel.upgrade() {
            w.set_remote_target_input(code);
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
        kp_al.set_alias_and_favorite(&code.to_string(), Some(alias.to_string()), None);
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
    ui.on_remove_known_peer(move |code| {
        known_peers_store.remove(&code.to_string());
        if let Some(w) = ui_rm.upgrade() {
            refresh_known_peers_ui(&w, &known_peers_store);
        }
    });
}

fn main() -> anyhow::Result<()> {
    let _timer_guard = win_timer::HighResTimerGuard::enable_1ms();
    enable_per_monitor_dpi_awareness();

    if std::env::args().any(|a| a == "--service") {
        return service_tray::run_windows_service_dispatcher();
    }
    if std::env::args().any(|a| a == "--headless-host") {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .init();
        return run_headless_service_host();
    }

    // Dedicated child process entrypoint for isolated wgpu + winit remote session viewport
    if std::env::args().any(|a| a == "--internal-viewer") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".into()),
            )
            .try_init();
        if let Err(err) = viewer_worker::run_isolated_viewer_from_stdin() {
            eprintln!("{err:#}");
            std::process::exit(1);
        }
        return Ok(());
    }

    // Automatically request Administrator elevation on Windows startup so Host `SendInput` never
    // freezes due to UIPI when clicking elevated apps (Task Manager, proxies, terminals, installers).
    // If the user declines the UAC prompt, fall through cleanly in non-admin mode without looping.
    // If AetherDesk is already running in the system tray, double-clicking the executable again
    // wakes the existing window to the foreground instead of launching a duplicate instance.
    if service_tray::notify_existing_instance_to_show() {
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    if !is_process_elevated() && !std::env::args().any(|a| a == "--no-auto-elevate") {
        if let Ok(true) = relaunch_as_admin_with_args(&["--no-auto-elevate"]) {
            return Ok(());
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    std::thread::spawn(|| {
        let _ = aether_vdd::VddController::new().cleanup_stale_owned_display();
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let identity = Arc::new(DeviceIdentity::load_or_create(&identity_key_path())?);
    let trusted_store = Arc::new(TrustedPeerStore::with_path(trusted_peers_path(false)));
    let unattended_store = Arc::new(UnattendedPasscodeStore::with_path(
        unattended_passcode_path(false),
        false,
    ));
    let unattended_passcode = Arc::new(RwLock::new(unattended_store.load()));
    let known_peers_store = Arc::new(KnownPeerStore::default());
    let active_passcode = Arc::new(RwLock::new(generate_6digit_passcode()));
    let auto_rotate_initial = load_saved_auto_rotate_passcode();
    let auto_rotate_passcode = Arc::new(AtomicBool::new(auto_rotate_initial));
    let minimize_to_tray = Arc::new(AtomicBool::new(load_saved_minimize_to_tray()));
    let active_session: Arc<Mutex<Option<ActiveHostSession>>> = Arc::new(Mutex::new(None));
    let session_seq = Arc::new(AtomicU64::new(0));
    let shared_node: Arc<RwLock<Option<AetherNode>>> = Arc::new(RwLock::new(None));

    let ui = MainWindow::new()?;
    ui.set_app_version(concat!("v", env!("CARGO_PKG_VERSION")).into());
    ui.set_is_elevated(is_process_elevated());
    ui.set_service_installed(service_tray::is_service_installed());
    ui.set_unattended_enabled(unattended_passcode.read().is_some());
    ui.set_minimize_to_tray(minimize_to_tray.load(Ordering::Relaxed));
    ui.set_local_short_code(format_short_code_pretty(identity.short_code()).into());
    ui.set_local_endpoint_id(hex::encode(identity.public_bytes()).into());
    ui.set_local_passcode(active_passcode.read().as_str().into());
    ui.set_auto_rotate_passcode(auto_rotate_initial);
    ui.set_degrade_policy_index(if load_saved_fluid_motion() { 1 } else { 0 });
    ui.on_save_degrade_policy(move |idx| {
        save_fluid_motion_locally(idx == 1);
    });
    refresh_known_peers_ui(&ui, &known_peers_store);
    refresh_trusted_peers_ui(&ui, &trusted_store);
    if let Some(saved_url) = load_saved_signal_url() {
        ui.set_signal_url_input(saved_url.into());
    }
    if let Some(saved_relay) = load_saved_relay_url() {
        ui.set_relay_url_input(saved_relay.into());
    }
    if let Some(saved_token) = load_saved_relay_control_token() {
        ui.set_relay_token_input(saved_token.into());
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
        minimize_to_tray.clone(),
    );

    // 0. Optional one-click UAC elevation so Host can inject input into Administrator windows
    ui.on_elevate_host(|| {
        if let Ok(true) = relaunch_as_admin_with_args(&["--no-auto-elevate"]) {
            std::process::exit(0);
        }
    });

    // 1. Rotate 6-digit verification passcode & optional auto-rotate setting
    {
        let pass_ref = active_passcode.clone();
        let ui_weak = ui.as_weak();
        ui.on_refresh_passcode(move || {
            let next = generate_6digit_passcode();
            *pass_ref.write() = next.clone();
            if let Some(win) = ui_weak.upgrade() {
                win.set_local_passcode(next.into());
            }
        });
    }
    {
        let auto_rot_ref = auto_rotate_passcode.clone();
        ui.on_toggle_auto_rotate_passcode(move |enabled| {
            auto_rot_ref.store(enabled, Ordering::Relaxed);
            save_auto_rotate_passcode(enabled);
        });
    }

    // 2. Disconnect active screen-sharing session (Mandatory user stop button)
    {
        let sess_holder = active_session.clone();
        let ui_weak = ui.as_weak();
        ui.on_disconnect_active_sharing(move || {
            // Leave entry in `active_session` until cleanup finishes so reconnects still await done_notify.
            if let Some(sess) = sess_holder.lock().as_ref() {
                sess.stop_flag.store(true, Ordering::Relaxed);
            }
            if let Some(win) = ui_weak.upgrade() {
                win.set_active_sharing_banner("".into());
            }
        });
    }

    // 3. One-click embedded local signal server on 0.0.0.0:8440 for instant LAN/self-test
    {
        let rt_handle = rt.handle().clone();
        let node_holder = shared_node.clone();
        let ui_weak = ui.as_weak();
        ui.on_start_embedded_signal(move || {
            let ui_inner = ui_weak.clone();
            let node_inner = node_holder.clone();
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
                                        "Embedded Signal Server running on http://127.0.0.1:8440"
                                            .into(),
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
                        }
                    }
                    Err(err) => {
                        let msg = format!("Port 8440 bind failed (already running?): {err}");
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
        let ui_weak = ui.as_weak();
        let edit_gen = Arc::new(AtomicU64::new(0));
        let edit_gen_click = edit_gen.clone();

        ui.on_apply_signal_url(move |new_url, new_relay| {
            edit_gen_click.fetch_add(1, Ordering::Relaxed);
            let url_str = new_url.to_string().trim().to_string();
            let relay_str = new_relay.to_string().trim().to_string();
            let holder_inner = node_holder.clone();
            let ui_inner = ui_weak.clone();
            rt_handle.spawn(async move {
                let maybe_node = holder_inner.read().clone();
                if let Some(node) = maybe_node {
                    apply_signal_and_relay_live(node, url_str, relay_str, ui_inner).await;
                } else {
                    save_signal_url_locally(&url_str);
                    save_relay_url_locally(&relay_str);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = ui_inner.upgrade() {
                            w.set_status_text("P2P node is still initializing...".into());
                        }
                    });
                }
            });
        });

        let rt_edit = rt.handle().clone();
        let node_edit = shared_node.clone();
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
            let ui_inner = ui_edit.clone();
            rt_edit.spawn(async move {
                tokio::time::sleep(Duration::from_millis(650)).await;
                if gen_ref.load(Ordering::Relaxed) != gen {
                    return;
                }
                let maybe_node = holder_inner.read().clone();
                if let Some(node) = maybe_node {
                    apply_signal_and_relay_live(node, url_str, relay_str, ui_inner).await;
                }
            });
        });
    }

    // 5. Connect to remote peer and open isolated DX12/GPU wgpu viewport process
    {
        let ui_weak = ui.as_weak();
        ui.on_connect_remote(
            move |target, passcode, yuv444, resolution_index, scale_index, fps_index, bitrate_str| {
                let (sig_url, relay_url, codec_index, audio_enabled, fluid_motion) = ui_weak
                    .upgrade()
                    .map(|w| {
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

                let ui_status = ui_weak.clone();
                viewer_worker::spawn_remote_viewer_process(
                    viewer_worker::ViewerLaunchSpec {
                        target: target.to_string(),
                        passcode: passcode.to_string(),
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
                    move |status_msg| {
                        let ui_cb = ui_status.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_cb.upgrade() {
                                w.set_status_text(status_msg.into());
                            }
                        });
                    },
                );
                // Refresh address book after spawn in case target was newly added/updated
                let kp_refresh = known_peers_store.clone();
                let ui_kp = ui_weak.clone();
                let target_clone = target.to_string();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(3));
                    kp_refresh.update_status(&target_clone, "Connected");
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = ui_kp.upgrade() {
                            refresh_known_peers_ui(&w, &kp_refresh);
                        }
                    });
                });
            },
        );
    }

    // 6. Boot background QUIC P2P endpoint and incoming interactive session listener
    {
        let id_boot = identity.clone();
        let pass_boot = active_passcode.clone();
        let unatt_boot = unattended_passcode.clone();
        let trust_boot = trusted_store.clone();
        let sess_holder = active_session.clone();
        let sess_seq_boot = session_seq.clone();
        let auto_rot_boot = auto_rotate_passcode.clone();
        let node_holder = shared_node.clone();
        let ui_weak = ui.as_weak();
        let default_sig = ui.get_signal_url_input().to_string();
        let default_relay = {
            let r = ui.get_relay_url_input().to_string().trim().to_string();
            if r.is_empty() { None } else { Some(r) }
        };

        rt.spawn(async move {
            let node = match AetherNode::bind(id_boot, Some(default_sig), default_relay).await {
                Ok(n) => n,
                Err(err) => {
                    let msg = format!("Failed to bind QUIC P2P endpoint: {err}");
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_status_text(msg.into());
                        }
                    });
                    return;
                }
            };

            // Give iroh 700ms to discover home relay and local sockets so direct ticket is populated
            tokio::time::sleep(Duration::from_millis(700)).await;
            let mut last_ticket = node.export_direct_ticket();
            let _ = node.publish_lease_once().await;
            *node_holder.write() = Some(node.clone());

            let ui_ready = ui_weak.clone();
            let initial_ticket = last_ticket.clone();
            let relay_summary = node.active_relay_summary();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = ui_ready.upgrade() {
                    w.set_direct_ticket(initial_ticket.into());
                    w.set_status_text(
                        format!("QUIC Ready ({relay_summary})").into(),
                    );
                }
            });

            // Periodically refresh direct_ticket in the UI as QAD/STUN finishes discovering WAN/relay addrs
            // and immediately republish updated IP/relay lease to Signal so P2P dials don't wait 45s.
            let node_ticket = node.clone();
            let ui_ticket = ui_weak.clone();
            tokio::spawn(async move {
                for delay in [2_500u64, 3_500, 30_000] {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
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

            // Accept incoming remote assistance sessions
            loop {
                let (dw, dh) = DesktopCapturer::primary_screen_dimensions();
                let mon_cnt = DesktopCapturer::monitor_count();

                match node
                    .accept_host_session_with_auth(
                        pass_boot.clone(),
                        Some(unatt_boot.clone()),
                        Some(trust_boot.clone()),
                        dw,
                        dh,
                        mon_cnt,
                    )
                    .await
                {
                    Ok(Some(host_session)) => {
                        // Deterministically wait for any prior session to exit & release DXGI DuplicateOutput
                        let prev_sess = { sess_holder.lock().clone() };
                        if let Some(prev) = prev_sess {
                            prev.stop_flag.store(true, Ordering::Relaxed);
                            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                            while !prev.finished.load(Ordering::Acquire) {
                                let notified = prev.done_notify.notified();
                                if prev.finished.load(Ordering::Acquire) {
                                    break;
                                }
                                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                                    break;
                                }
                            }
                        }

                        let my_id = sess_seq_boot.fetch_add(1, Ordering::AcqRel) + 1;
                        let peer_short = format!("{:.10}", host_session.viewer_id.to_string());
                        let stop_flag = Arc::new(AtomicBool::new(false));
                        let finished = Arc::new(AtomicBool::new(false));
                        let done_notify = Arc::new(tokio::sync::Notify::new());
                        *sess_holder.lock() = Some(ActiveHostSession {
                            id: my_id,
                            stop_flag: stop_flag.clone(),
                            finished: finished.clone(),
                            done_notify: done_notify.clone(),
                        });

                        let ui_on = ui_weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_on.upgrade() {
                                w.set_active_sharing_banner(
                                    format!("正在共享本机桌面给控制端 ({peer_short}...)").into(),
                                );
                            }
                        });

                        let ui_off = ui_weak.clone();
                        let ui_notice = ui_weak.clone();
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
                        let pass_rotate = pass_boot.clone();
                        let sess_holder_done = sess_holder.clone();
                        let sess_seq_done = sess_seq_boot.clone();
                        let auto_rotate_done = auto_rot_boot.clone();
                        let node_done = node.clone();
                        tokio::spawn(async move {
                            let _ = presenter::serve_authenticated_peer(
                                host_session,
                                stop_flag,
                                on_notice,
                            )
                            .await;
                            finished.store(true, Ordering::Release);
                            done_notify.notify_waiters();

                            if sess_seq_done.load(Ordering::Acquire) == my_id {
                                {
                                    let mut guard = sess_holder_done.lock();
                                    if guard.as_ref().is_some_and(|s| s.id == my_id) {
                                        *guard = None;
                                    }
                                }
                                node_done.refresh_transport_after_session().await;
                                let next_pass = if auto_rotate_done.load(Ordering::Relaxed) {
                                    let next = generate_6digit_passcode();
                                    *pass_rotate.write() = next.clone();
                                    Some(next)
                                } else {
                                    None
                                };
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(w) = ui_off.upgrade() {
                                        w.set_active_sharing_banner("".into());
                                        if let Some(next) = next_pass {
                                            w.set_local_passcode(next.into());
                                        }
                                    }
                                });
                            }
                        });
                    }
                    Ok(None) => break,
                    Err(err) => {
                        tracing::warn!("rejected incoming connection: {err:#}");
                    }
                }
            }
        });
    }

    // Show main window immediately on startup and force foreground Z-order above other apps.
    ui.show()?;
    service_tray::bring_main_window_to_front();
    {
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
    slint::run_event_loop_until_quit()?;
    Ok(())
}
