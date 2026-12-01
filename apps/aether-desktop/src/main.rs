#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod presenter;
mod viewer_worker;

use aether_capture::DesktopCapturer;
use aether_crypto::{generate_6digit_passcode, DeviceIdentity};
use aether_input::{enable_per_monitor_dpi_awareness, is_process_elevated, relaunch_as_admin};
use aether_net::AetherNode;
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

fn identity_key_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("AetherDesk").join("device_identity.dpapi")
}

fn settings_file_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("AetherDesk").join("signal_url.txt")
}

fn relay_settings_file_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("AetherDesk").join("relay_url.txt")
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

fn load_saved_relay_url() -> Option<String> {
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
            let res = node.publish_lease_once().await;
            let ticket = node.export_direct_ticket();
            let relay_desc = if relay_str.is_empty() {
                "default iroh relay".to_string()
            } else {
                relay_str
            };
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

fn main() -> anyhow::Result<()> {
    let _timer_guard = win_timer::HighResTimerGuard::enable_1ms();
    enable_per_monitor_dpi_awareness();

    // Dedicated child process entrypoint for isolated wgpu + winit remote session viewport
    if std::env::args().any(|a| a == "--internal-viewer") {
        if let Err(err) = viewer_worker::run_isolated_viewer_from_stdin() {
            eprintln!("{err:#}");
            std::process::exit(1);
        }
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let identity = Arc::new(DeviceIdentity::load_or_create(&identity_key_path())?);
    let active_passcode = Arc::new(RwLock::new(generate_6digit_passcode()));
    let active_stop_flag: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let shared_node: Arc<RwLock<Option<AetherNode>>> = Arc::new(RwLock::new(None));

    let ui = MainWindow::new()?;
    ui.set_is_elevated(is_process_elevated());
    ui.set_local_short_code(format_short_code_pretty(identity.short_code()).into());
    ui.set_local_passcode(active_passcode.read().as_str().into());
    if let Some(saved_url) = load_saved_signal_url() {
        ui.set_signal_url_input(saved_url.into());
    }
    if let Some(saved_relay) = load_saved_relay_url() {
        ui.set_relay_url_input(saved_relay.into());
    }

    // 0. Optional one-click UAC elevation so Host can inject input into Administrator windows
    ui.on_elevate_host(|| {
        if let Ok(true) = relaunch_as_admin() {
            std::process::exit(0);
        }
    });

    // 1. Rotate 6-digit verification passcode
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

    // 2. Disconnect active screen-sharing session (Mandatory user stop button)
    {
        let stop_holder = active_stop_flag.clone();
        let ui_weak = ui.as_weak();
        ui.on_disconnect_active_sharing(move || {
            if let Some(flag) = stop_holder.lock().take() {
                flag.store(true, Ordering::Relaxed);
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
                let (sig_url, relay_url) = ui_weak
                    .upgrade()
                    .map(|w| {
                        let sig = w.get_signal_url_input().to_string();
                        let rel = w.get_relay_url_input().to_string().trim().to_string();
                        save_relay_url_locally(&rel);
                        (
                            sig,
                            if rel.is_empty() { None } else { Some(rel) },
                        )
                    })
                    .unwrap_or_else(|| ("http://127.0.0.1:8440".into(), None));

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
            },
        );
    }

    // 6. Boot background QUIC P2P endpoint and incoming interactive session listener
    {
        let id_boot = identity.clone();
        let pass_boot = active_passcode.clone();
        let stop_holder = active_stop_flag.clone();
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
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = ui_ready.upgrade() {
                    w.set_direct_ticket(initial_ticket.into());
                    w.set_status_text("QUIC P2P Ready (TLS 1.3 + Hole Punching Active)".into());
                }
            });

            // Periodically refresh direct_ticket in the UI as QAD/STUN finishes discovering WAN/relay addrs.
            let node_ticket = node.clone();
            let ui_ticket = ui_weak.clone();
            tokio::spawn(async move {
                for delay in [2_500u64, 3_500, 30_000] {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    let next_ticket = node_ticket.export_direct_ticket();
                    if next_ticket != last_ticket {
                        last_ticket = next_ticket.clone();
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
                    .accept_host_session(pass_boot.clone(), dw, dh, mon_cnt)
                    .await
                {
                    Ok(Some(host_session)) => {
                        // Gracefully stop any prior sharing session first so DXGI DuplicateOutput is released
                        let had_prior = if let Some(prev_flag) = stop_holder.lock().take() {
                            prev_flag.store(true, Ordering::Relaxed);
                            true
                        } else {
                            false
                        };
                        if had_prior {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }

                        let peer_short = format!("{:.10}", host_session.viewer_id.to_string());
                        let stop_flag = Arc::new(AtomicBool::new(false));
                        *stop_holder.lock() = Some(stop_flag.clone());

                        let ui_on = ui_weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = ui_on.upgrade() {
                                w.set_active_sharing_banner(
                                    format!("Sharing screen with peer {peer_short}...").into(),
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
                        tokio::spawn(async move {
                            let _ = presenter::serve_authenticated_peer(
                                host_session,
                                stop_flag,
                                on_notice,
                            )
                            .await;
                            // Rotate one-time 6-digit passcode automatically after session ends!
                            let next_pass = generate_6digit_passcode();
                            *pass_rotate.write() = next_pass.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = ui_off.upgrade() {
                                    w.set_active_sharing_banner("".into());
                                    w.set_local_passcode(next_pass.into());
                                }
                            });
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

    ui.run()?;
    Ok(())
}
