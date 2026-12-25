pub mod qad;
pub mod socket;
pub mod tcp_tunnel;
pub mod udp_relay;
pub mod xdp_loader;
pub mod ws;

use anyhow::Context;
use blake3::derive_key as blake3_derive_key;
use bytes::{Buf, Bytes, BytesMut};
use dashmap::{mapref::entry::Entry, DashMap};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use std::{
    collections::HashSet,
    io::IoSlice,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    sync::{mpsc, Notify},
    task::JoinSet,
};

pub const FRAME_SERVER_CHALLENGE: u8 = 0x00;
pub const FRAME_CLIENT_AUTH: u8 = 0x01;
pub const FRAME_SERVER_CONFIRMS_AUTH: u8 = 0x02;
pub const FRAME_SERVER_DENIES_AUTH: u8 = 0x03;
pub const FRAME_CLIENT_TO_RELAY_DGRAM: u8 = 0x04;
pub const FRAME_CLIENT_TO_RELAY_BATCH: u8 = 0x05;
pub const FRAME_RELAY_TO_CLIENT_DGRAM: u8 = 0x06;
pub const FRAME_RELAY_TO_CLIENT_BATCH: u8 = 0x07;
pub const FRAME_ENDPOINT_GONE: u8 = 0x08;
pub const FRAME_PING: u8 = 0x09;
pub const FRAME_PONG: u8 = 0x0A;
pub const FRAME_HEALTH: u8 = 0x0B;
pub const FRAME_STATUS: u8 = 0x0D;

pub const MAX_RELAY_PACKET_SIZE: usize = 64 * 1024;
const MAX_HANDSHAKE_WS_FRAME_BYTES: usize = 4 * 1024;
const MAX_RELAY_TCP_CONNECTIONS: usize = 4096;
const MAX_SENT_TO_PEERS_PER_CLIENT: usize = 256;
const SLAB_CAPACITY: usize = 256 * 1024;
const CTRL_QUEUE_DEPTH: usize = 64;
const MAX_WRITE_BATCH_FRAMES: usize = 16;
const MAX_WRITE_BATCH_BYTES: usize = 32 * 1024;

const DOMAIN_SEP_CHALLENGE: &str = "iroh-relay handshake v1 challenge signature";
const PING_INTERVAL: Duration = Duration::from_secs(10);
const PONG_TIMEOUT: Duration = Duration::from_secs(10);
const ONE_WAY_PING_INTERVAL: Duration = Duration::from_secs(20);
const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest a forwarded packet may wait in a client's outbound queue before it is dropped at the
/// head. The queue holds QUIC packets of a real-time video stream: a packet that sat for seconds
/// behind a slow link is worthless on arrival, and keeping it only delays the fresh ones (the
/// bufferbloat that showed up as multi-second latency). Dropping early is also the loss signal
/// that lets the sender's congestion control find the link rate.
const MAX_QUEUE_SOJOURN: Duration = Duration::from_millis(80);
const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Tunable configuration for the zero-copy relay server.
#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub http_bind: SocketAddr,
    pub queue_depth: usize,
    pub tcp_notsent_lowat: u32,
    pub socket_buf_kb: usize,
    pub qad_enabled: bool,
    pub qad_bind: Option<SocketAddr>,
    pub udp_relay_enabled: bool,
    pub udp_relay_bind: SocketAddr,
    pub udp_workers: usize,
    pub udp_sock_buf_mb: usize,
    pub udp_session_mbps: u64,
    pub udp_control_token: Option<String>,
    /// Explicitly opt in to unauthenticated `POST/DELETE /udp/session` when `udp_control_token`
    /// is empty/unset (defaults to `false` -> fail-closed 401 on public internet deployments!).
    pub allow_anonymous_udp_control: bool,
    /// Optional network interface name (`"eth0"`, `"auto"`, or `None` to disable) for Aya XDP acceleration.
    pub xdp_iface: Option<String>,
    /// Optional TCP/TLS-443 passthrough tunnel bind address (`0.0.0.0:443` / `:3479`) for strict
    /// UDP-blocking corporate firewalls; shares the live `UdpRelayTable` session registry.
    pub tcp_tunnel_bind: Option<SocketAddr>,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            http_bind: "0.0.0.0:3340".parse().expect("valid default bind"),
            queue_depth: 192,
            tcp_notsent_lowat: 16_384,
            socket_buf_kb: 0,
            qad_enabled: true,
            qad_bind: None,
            udp_relay_enabled: false,
            udp_relay_bind: "0.0.0.0:3478".parse().expect("valid default udp bind"),
            udp_workers: 0,
            udp_sock_buf_mb: 16,
            udp_session_mbps: udp_relay::DEFAULT_SESSION_RATE_MBPS,
            udp_control_token: None,
            allow_anonymous_udp_control: false,
            xdp_iface: None,
            tcp_tunnel_bind: None,
        }
    }
}

/// Lock-free atomic relay runtime counters exposed via `/healthz` and [`RelayServer::stats`].
#[derive(Debug, Default)]
pub struct RelayStats {
    pub active_clients: AtomicU64,
    pub packets_forwarded: AtomicU64,
    pub bytes_forwarded: AtomicU64,
    pub packets_dropped: AtomicU64,
    pub auth_failures: AtomicU64,
    pub qad_connections: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayProtoVersion {
    V1,
    V2,
}

impl RelayProtoVersion {
    fn header_str(self) -> &'static str {
        match self {
            Self::V1 => "iroh-relay-v1",
            Self::V2 => "iroh-relay-v2",
        }
    }
}

#[derive(Clone)]
struct ClientHandle {
    conn_id: u64,
    active: Arc<AtomicBool>,
    proto: RelayProtoVersion,
    data_tx: mpsc::Sender<(Instant, Bytes)>,
    ctrl_tx: mpsc::Sender<Bytes>,
    cancelled: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
}

impl ClientHandle {
    #[inline]
    fn is_active_and_open(&self) -> bool {
        self.active.load(Ordering::Acquire)
            && !self.cancelled.load(Ordering::Acquire)
            && !self.data_tx.is_closed()
    }

    #[inline]
    fn try_send_data(&self, wire: Bytes) -> bool {
        self.data_tx.try_send((Instant::now(), wire)).is_ok()
    }

    #[inline]
    fn try_send_ctrl(&self, wire: Bytes) {
        let _ = self.ctrl_tx.try_send(wire);
    }

    fn shutdown(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
    }
}

struct ClientSlot {
    active: ClientHandle,
}

#[derive(Default)]
struct ClientRegistry {
    clients: DashMap<[u8; 32], ClientSlot>,
    sent_to: DashMap<[u8; 32], HashSet<[u8; 32]>>,
    next_conn_id: AtomicU64,
}

impl ClientRegistry {
    fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn register(&self, endpoint_id: [u8; 32], handle: ClientHandle, stats: &RelayStats) {
        match self.clients.entry(endpoint_id) {
            Entry::Occupied(mut entry) => {
                let slot = entry.get_mut();
                let old = std::mem::replace(&mut slot.active, handle);
                old.active.store(false, Ordering::Release);
                let msg = status_same_endpoint_frame(old.proto);
                old.try_send_ctrl(msg);
                // Immediately shut down the superseded socket instead of stashing it in an
                // `inactive` queue so a half-dead zombie WebSocket can NEVER be resurrected into
                // `slot.active` on unregister and blackhole reconnect traffic.
                old.shutdown();
            }
            Entry::Vacant(entry) => {
                entry.insert(ClientSlot { active: handle });
                stats.active_clients.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    fn get_active(&self, endpoint_id: &[u8; 32]) -> Option<ClientHandle> {
        let slot = self.clients.get(endpoint_id)?;
        if slot.active.is_active_and_open() {
            Some(slot.active.clone())
        } else {
            None
        }
    }

    fn record_sent_to(&self, src_id: [u8; 32], dst_id: [u8; 32]) {
        let mut entry = self.sent_to.entry(src_id).or_default();
        if entry.len() < MAX_SENT_TO_PEERS_PER_CLIENT {
            entry.insert(dst_id);
        }
    }

    fn unregister(&self, endpoint_id: [u8; 32], conn_id: u64, stats: &RelayStats) {
        let mut notify_peers: Option<HashSet<[u8; 32]>> = None;
        let mut removed = false;

        self.clients.remove_if_mut(&endpoint_id, |_key, slot| {
            if slot.active.conn_id == conn_id {
                slot.active.active.store(false, Ordering::Release);
                removed = true;
                if let Some((_, peers)) = self.sent_to.remove(&endpoint_id) {
                    notify_peers = Some(peers);
                }
                true
            } else {
                false
            }
        });

        if removed {
            stats.active_clients.fetch_sub(1, Ordering::Relaxed);
        }

        if let Some(peers) = notify_peers {
            let gone_wire = endpoint_gone_frame(&endpoint_id);
            for dst in peers {
                if let Some(target) = self.get_active(&dst) {
                    target.try_send_ctrl(gone_wire.clone());
                }
            }
        }
    }

    fn shutdown_all(&self) {
        for entry in self.clients.iter() {
            entry.value().active.shutdown();
        }
    }
}

fn status_same_endpoint_frame(proto: RelayProtoVersion) -> Bytes {
    match proto {
        RelayProtoVersion::V2 => ws::build_server_ws_frame(0x82, &[FRAME_STATUS, 0x01]),
        RelayProtoVersion::V1 => {
            let mut p = Vec::with_capacity(25);
            p.push(FRAME_HEALTH);
            p.extend_from_slice(b"same endpoint connected");
            ws::build_server_ws_frame(0x82, &p)
        }
    }
}

fn endpoint_gone_frame(endpoint_id: &[u8; 32]) -> Bytes {
    let mut p = [0u8; 33];
    p[0] = FRAME_ENDPOINT_GONE;
    p[1..33].copy_from_slice(endpoint_id);
    ws::build_server_ws_frame(0x82, &p)
}

fn server_challenge_frame(challenge: &[u8; 16]) -> Bytes {
    let mut p = [0u8; 17];
    p[0] = FRAME_SERVER_CHALLENGE;
    p[1..17].copy_from_slice(challenge);
    ws::build_server_ws_frame(0x82, &p)
}

fn server_denies_auth_frame(reason: &str) -> Bytes {
    let msg = reason.as_bytes();
    let len = msg.len().min(125);
    let mut p = Vec::with_capacity(2 + len);
    p.push(FRAME_SERVER_DENIES_AUTH);
    p.push(len as u8);
    p.extend_from_slice(&msg[..len]);
    ws::build_server_ws_frame(0x82, &p)
}

#[derive(Clone)]
struct ServerShared {
    config: RelayServerConfig,
    registry: Arc<ClientRegistry>,
    stats: Arc<RelayStats>,
    epoch: Instant,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    qad_port: Option<u16>,
    qad_cert_blake3: Option<String>,
    udp_relay_port: Option<u16>,
    udp_relay_workers: usize,
    udp_relay_table: Option<Arc<udp_relay::UdpRelayTable>>,
    xdp: Option<Arc<xdp_loader::XdpAccelerator>>,
}

/// Running handle to the zero-copy relay server.
pub struct RelayServer {
    local_addr: SocketAddr,
    shared: ServerShared,
    accept_task: Option<tokio::task::JoinHandle<()>>,
    reaper_task: Option<tokio::task::JoinHandle<()>>,
    qad: Option<qad::QadServer>,
    udp_relay: Option<udp_relay::UdpRelayServer>,
    tcp_tunnel: Option<tcp_tunnel::TcpTunnelServer>,
}

impl RelayServer {
    pub async fn spawn(config: RelayServerConfig) -> anyhow::Result<Self> {
        let listener = socket::bind_tcp_listener(config.http_bind, config.socket_buf_kb)
            .with_context(|| format!("failed to bind relay TCP listener on {}", config.http_bind))?;
        let local_addr = listener.local_addr()?;
        let stats = Arc::new(RelayStats::default());
        let qad = if config.qad_enabled {
            let qad_bind = config.qad_bind.unwrap_or_else(|| {
                let port = if config.http_bind.port() == 0 {
                    0
                } else {
                    local_addr.port()
                };
                SocketAddr::new(local_addr.ip(), port)
            });
            Some(qad::QadServer::spawn(qad_bind, stats.clone())?)
        } else {
            None
        };

        let udp_relay = if config.udp_relay_enabled {
            let udp_cfg = udp_relay::UdpRelayConfig {
                bind_addr: config.udp_relay_bind,
                workers: config.udp_workers,
                socket_buf_mb: config.udp_sock_buf_mb,
                session_rate_mbps: config.udp_session_mbps,
                session_ttl: udp_relay::DEFAULT_SESSION_TTL,
                dscp_ef: true,
            };
            Some(udp_relay::UdpRelayServer::spawn(udp_cfg)?)
        } else {
            None
        };

        let xdp = match (
            udp_relay.as_ref().map(|u| u.local_addr().port()),
            config.xdp_iface.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(udp_port), Some(iface_spec)) => {
                match xdp_loader::XdpAccelerator::try_attach(iface_spec, udp_port) {
                    Ok(acc) => {
                        tracing::info!(
                            "AetherDesk Aya eBPF/XDP attached on '{}' (mode={}, udp_port={})",
                            acc.iface(),
                            acc.mode().as_str(),
                            udp_port,
                        );
                        let acc = Arc::new(acc);
                        if let Some(udp) = udp_relay.as_ref() {
                            let xdp_reap = Arc::clone(&acc);
                            udp.table().set_on_expired_hook(Arc::new(move |ids| {
                                xdp_reap.remove_sessions(ids);
                            }));
                        }
                        Some(acc)
                    }
                    Err(err) => {
                        tracing::warn!(
                            "AetherDesk Aya eBPF/XDP attach skipped on '{}' ({err:#}); falling back to user-space SO_REUSEPORT recvmmsg",
                            iface_spec,
                        );
                        None
                    }
                }
            }
            _ => None,
        };

        let udp_relay_table = udp_relay
            .as_ref()
            .map(|u| Arc::clone(u.table()))
            .or_else(|| {
                config.tcp_tunnel_bind.map(|_| {
                    Arc::new(udp_relay::UdpRelayTable::new(
                        config.udp_session_mbps,
                        udp_relay::DEFAULT_SESSION_TTL,
                    ))
                })
            });

        let tcp_tunnel = match (config.tcp_tunnel_bind, udp_relay_table.as_ref()) {
            (Some(bind_addr), Some(table)) => Some(
                tcp_tunnel::TcpTunnelServer::spawn(
                    bind_addr,
                    Arc::clone(table),
                    config.tcp_notsent_lowat,
                    config.socket_buf_kb,
                )
                .await
                .with_context(|| format!("failed to bind TCP-443 tunnel on {bind_addr}"))?,
            ),
            _ => None,
        };

        let shared = ServerShared {
            config,
            registry: Arc::new(ClientRegistry::default()),
            stats,
            epoch: Instant::now(),
            shutdown: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(Notify::new()),
            qad_port: qad.as_ref().map(|q| q.local_addr().port()),
            qad_cert_blake3: qad.as_ref().map(|q| q.cert_blake3_hex().to_string()),
            udp_relay_port: udp_relay.as_ref().map(|u| u.local_addr().port()),
            udp_relay_workers: udp_relay.as_ref().map_or(0, udp_relay::UdpRelayServer::worker_count),
            udp_relay_table,
            xdp,
        };

        // When running TCP-tunnel-only mode without `UdpRelayServer`, still reap expired sessions
        // periodically so `udp_relay_table` never leaks memory indefinitely.
        let reaper_task = if udp_relay.is_none() {
            shared.udp_relay_table.as_ref().map(|tbl| {
                let tbl_c = Arc::clone(tbl);
                let sd_c = Arc::clone(&shared.shutdown);
                let sdn_c = Arc::clone(&shared.shutdown_notify);
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(5));
                    loop {
                        tokio::select! {
                            biased;
                            _ = sdn_c.notified() => break,
                            _ = tick.tick() => {
                                if sd_c.load(Ordering::Acquire) {
                                    break;
                                }
                                let _ = tbl_c.purge_expired();
                            }
                        }
                    }
                })
            })
        } else {
            None
        };

        let task_shared = shared.clone();
        let accept_task = tokio::spawn(async move {
            run_accept_loop(listener, task_shared).await;
        });

        Ok(Self {
            local_addr,
            shared,
            accept_task: Some(accept_task),
            reaper_task,
            qad,
            udp_relay,
            tcp_tunnel,
        })
    }

    pub fn tcp_tunnel_addr(&self) -> Option<SocketAddr> {
        self.tcp_tunnel
            .as_ref()
            .map(tcp_tunnel::TcpTunnelServer::local_addr)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn qad_addr(&self) -> Option<SocketAddr> {
        self.qad.as_ref().map(qad::QadServer::local_addr)
    }

    pub fn qad_cert_blake3_hex(&self) -> Option<&str> {
        self.qad.as_ref().map(qad::QadServer::cert_blake3_hex)
    }

    pub fn udp_relay_addr(&self) -> Option<SocketAddr> {
        self.udp_relay.as_ref().map(udp_relay::UdpRelayServer::local_addr)
    }

    pub fn udp_relay_workers(&self) -> usize {
        self.shared.udp_relay_workers
    }

    pub fn udp_relay_table(&self) -> Option<&Arc<udp_relay::UdpRelayTable>> {
        self.shared.udp_relay_table.as_ref()
    }

    pub fn xdp_status(&self) -> Option<(&str, &str)> {
        self.shared
            .xdp
            .as_ref()
            .map(|x| (x.iface(), x.mode().as_str()))
    }

    pub fn stats(&self) -> &Arc<RelayStats> {
        &self.shared.stats
    }

    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.shutdown_notify.notify_waiters();
        self.shared.registry.shutdown_all();
        if let Some(tun) = self.tcp_tunnel.take() {
            tun.shutdown().await;
        }
        if let Some(udp) = self.udp_relay.take() {
            udp.shutdown();
        }
        if let Some(qad) = self.qad.take() {
            qad.shutdown().await;
        }
        if let Some(handle) = self.reaper_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.accept_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }
        Ok(())
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.shutdown_notify.notify_waiters();
        self.shared.registry.shutdown_all();
        if let Some(handle) = self.reaper_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= std::hint::black_box(x) ^ std::hint::black_box(y);
    }
    std::hint::black_box(diff) == 0
}

async fn run_accept_loop(listener: TcpListener, shared: ServerShared) {
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(MAX_RELAY_TCP_CONNECTIONS));
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shared.shutdown_notify.notified() => {
                break;
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            res = listener.accept() => {
                match res {
                    Ok((stream, peer_addr)) => {
                        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        socket::tune_accepted_socket(
                            &stream,
                            shared.config.tcp_notsent_lowat,
                            shared.config.socket_buf_kb,
                        );
                        let conn_shared = shared.clone();
                        conns.spawn(async move {
                            let _permit = permit;
                            if let Err(err) = handle_connection(stream, peer_addr, conn_shared).await {
                                tracing::debug!("relay connection {peer_addr} closed: {err:#}");
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!("relay accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }
    conns.shutdown().await;
}

fn negotiate_relay_protocol(head: &ws::HttpRequestHead) -> Result<RelayProtoVersion, &'static str> {
    let Some(ver) = head.header("sec-websocket-version") else {
        return Err("missing Sec-WebSocket-Version");
    };
    if ver.trim() != "13" {
        return Err("unsupported WebSocket version");
    }
    let Some(key) = head.header("sec-websocket-key") else {
        return Err("missing Sec-WebSocket-Key");
    };
    if key.trim().is_empty() {
        return Err("empty Sec-WebSocket-Key");
    }

    let mut supports_v1 = false;
    for raw in head.header_values("sec-websocket-protocol") {
        for tok in raw.split(',') {
            let p = tok.trim();
            if p == "iroh-relay-v2" {
                return Ok(RelayProtoVersion::V2);
            }
            if p == "iroh-relay-v1" {
                supports_v1 = true;
            }
        }
    }
    if supports_v1 {
        Ok(RelayProtoVersion::V1)
    } else {
        Err("unsupported iroh-relay protocol version")
    }
}

fn is_valid_challenge_value(val: &str) -> bool {
    !val.is_empty()
        && val.len() < 64
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn is_relay_upgrade_path(path: &str) -> bool {
    let trimmed = path.trim_end_matches('/');
    trimmed == "/relay" || trimmed.ends_with("/relay")
}

async fn handle_connection(
    mut stream: TcpStream,
    _peer_addr: SocketAddr,
    shared: ServerShared,
) -> anyhow::Result<()> {
    let mut read_buf = BytesMut::with_capacity(64 * 1024);

    let (proto, mut read_buf) = loop {
        let head = match tokio::time::timeout(
            HTTP_IDLE_TIMEOUT,
            ws::read_http_head(&mut stream, &mut read_buf),
        )
        .await
        {
            Ok(Ok(Some(h))) => h,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(()),
        };

        let is_head = head.method == "HEAD";
        let is_get = head.method == "GET";
        let close_after = head.wants_connection_close();

        if is_get && is_relay_upgrade_path(&head.path) && head.has_upgrade_websocket() {
            match negotiate_relay_protocol(&head) {
                Ok(proto) => {
                    let key = head.header("sec-websocket-key").unwrap_or("");
                    let accept = ws::ws_accept_key(key);
                    let proto_str = proto.header_str();
                    ws::write_http_response(
                        &mut stream,
                        "101 Switching Protocols",
                        &[
                            ("Upgrade", "websocket"),
                            ("Connection", "upgrade"),
                            ("Sec-WebSocket-Accept", &accept),
                            ("Sec-WebSocket-Protocol", proto_str),
                        ],
                        &[],
                        false,
                    )
                    .await?;
                    break (proto, read_buf);
                }
                Err(reason) => {
                    let len_str = reason.len().to_string();
                    ws::write_http_response(
                        &mut stream,
                        "400 Bad Request",
                        &[
                            ("Content-Length", &len_str),
                            ("Sec-WebSocket-Version", "13"),
                            ("Connection", "close"),
                        ],
                        reason.as_bytes(),
                        true,
                    )
                    .await?;
                    return Ok(());
                }
            }
        }

        if (head.method == "POST" || head.method == "DELETE")
            && (head.path == "/udp/session" || head.path.starts_with("/udp/session?"))
        {
            let authorized = match shared.config.udp_control_token.as_deref().map(str::trim) {
                None | Some("") => shared.config.allow_anonymous_udp_control,
                Some(expected) => head
                    .header("authorization")
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .is_some_and(|tok| constant_time_str_eq(tok.trim(), expected)),
            };
            if !authorized {
                let body = br#"{"error":"unauthorized"}"#;
                let len_str = body.len().to_string();
                ws::write_http_response(
                    &mut stream,
                    "401 Unauthorized",
                    &[
                        ("Content-Type", "application/json"),
                        ("Content-Length", &len_str),
                        ("Connection", "close"),
                    ],
                    body,
                    true,
                )
                .await?;
                return Ok(());
            }
            let Some(table) = shared.udp_relay_table.as_ref() else {
                let body = br#"{"error":"udp_relay_disabled"}"#;
                let len_str = body.len().to_string();
                ws::write_http_response(
                    &mut stream,
                    "503 Service Unavailable",
                    &[
                        ("Content-Type", "application/json"),
                        ("Content-Length", &len_str),
                        ("Connection", "close"),
                    ],
                    body,
                    true,
                )
                .await?;
                return Ok(());
            };
            let query_id = head
                .query
                .as_deref()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("id=")))
                .and_then(|v| v.parse::<u64>().ok());
            if head.method == "DELETE" {
                let peer_id = query_id.and_then(|id| table.peer_session_id(id));
                let removed = query_id.is_some_and(|id| table.remove_session(id));
                if removed {
                    if let (Some(id), Some(xdp)) = (query_id, shared.xdp.as_ref()) {
                        xdp.remove_session(id, peer_id);
                    }
                }
                let body = format!(r#"{{"removed":{removed}}}"#);
                let len_str = body.len().to_string();
                ws::write_http_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/json"),
                        ("Content-Length", &len_str),
                        ("Connection", "close"),
                    ],
                    body.as_bytes(),
                    true,
                )
                .await?;
            } else if let Some(id) = query_id {
                let peer_id = table.peer_session_id(id);
                let renewed = table.renew_session(id, None);
                if renewed {
                    if let Some(xdp) = shared.xdp.as_ref() {
                        xdp.renew_session(id, peer_id, udp_relay::DEFAULT_SESSION_TTL.as_secs());
                    }
                }
                let (my_addr_json, peer_addr_json) =
                    match table.observed_addrs(id) {
                        Some((my_a, peer_a)) => (
                            my_a.map_or_else(|| "null".to_string(), |a| format!("\"{a}\"")),
                            peer_a.map_or_else(|| "null".to_string(), |a| format!("\"{a}\"")),
                        ),
                        None => ("null".to_string(), "null".to_string()),
                    };
                let body = format!(
                    r#"{{"renewed":{renewed},"my_addr":{my_addr_json},"peer_addr":{peer_addr_json}}}"#
                );
                let len_str = body.len().to_string();
                ws::write_http_response(
                    &mut stream,
                    if renewed { "200 OK" } else { "404 Not Found" },
                    &[
                        ("Content-Type", "application/json"),
                        ("Content-Length", &len_str),
                        ("Connection", "close"),
                    ],
                    body.as_bytes(),
                    true,
                )
                .await?;
            } else {
                let Some(pair) = table.try_allocate_session_pair(None, None) else {
                    let body = br#"{"error":"relay_at_capacity"}"#;
                    let len_str = body.len().to_string();
                    ws::write_http_response(
                        &mut stream,
                        "503 Service Unavailable",
                        &[
                            ("Content-Type", "application/json"),
                            ("Content-Length", &len_str),
                            ("Connection", "close"),
                        ],
                        body,
                        true,
                    )
                    .await?;
                    return Ok(());
                };
                if let Some(xdp) = shared.xdp.as_ref() {
                    xdp.insert_session_pair(&pair);
                }
                let mut secret_hex = String::with_capacity(32);
                for b in pair.secret {
                    use std::fmt::Write;
                    let _ = write!(&mut secret_hex, "{b:02x}");
                }
                let udp_port = shared.udp_relay_port.unwrap_or(0);
                let body = format!(
                    r#"{{"session_a_to_b":"{}","session_b_to_a":"{}","secret_hex":"{}","ttl_secs":{},"udp_port":{},"header_len":{},"rate_mbps":{}}}"#,
                    pair.session_a_to_b,
                    pair.session_b_to_a,
                    secret_hex,
                    pair.ttl_secs,
                    udp_port,
                    udp_relay::UDP_RELAY_HEADER_LEN,
                    table.default_rate_mbps(),
                );
                let len_str = body.len().to_string();
                ws::write_http_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/json"),
                        ("Content-Length", &len_str),
                        ("Connection", "close"),
                    ],
                    body.as_bytes(),
                    true,
                )
                .await?;
            }
            // Always close connection after `/udp/session` so an attacker sending a non-zero
            // HTTP body cannot smuggle a pipelined follow-up request on the same TCP stream.
            return Ok(());
        }

        if is_get || is_head {
            match head.path.as_str() {
                "/ping" => {
                    ws::write_http_response(
                        &mut stream,
                        "200 OK",
                        &[
                            ("Access-Control-Allow-Origin", "*"),
                            ("Content-Length", "0"),
                            (
                                "Connection",
                                if close_after { "close" } else { "keep-alive" },
                            ),
                        ],
                        &[],
                        false,
                    )
                    .await?;
                }
                "/generate_204" => {
                    let challenge_resp = head
                        .header("x-iroh-challenge")
                        .filter(|c| is_valid_challenge_value(c))
                        .map(|c| format!("response {c}"));
                    let mut hdrs: Vec<(&str, &str)> = vec![(
                        "Connection",
                        if close_after { "close" } else { "keep-alive" },
                    )];
                    if let Some(ref val) = challenge_resp {
                        hdrs.push(("X-Iroh-Response", val.as_str()));
                    }
                    ws::write_http_response(&mut stream, "204 No Content", &hdrs, &[], false)
                        .await?;
                }
                "/healthz" => {
                    let qad_port_json = shared
                        .qad_port
                        .map_or_else(|| "null".to_string(), |p| p.to_string());
                    let qad_cert_json = shared
                        .qad_cert_blake3
                        .as_deref()
                        .map_or_else(|| "null".to_string(), |h| format!("\"{h}\""));
                    let udp_port_json = shared
                        .udp_relay_port
                        .map_or_else(|| "null".to_string(), |p| p.to_string());
                    let (udp_sessions, udp_pkts, udp_bytes, udp_drop_auth, udp_drop_replay, udp_drop_rate) =
                        if let Some(t) = shared.udp_relay_table.as_ref() {
                            let st = t.stats();
                            (
                                st.active_sessions.load(Ordering::Relaxed),
                                st.packets_forwarded.load(Ordering::Relaxed),
                                st.bytes_forwarded.load(Ordering::Relaxed),
                                st.packets_dropped_auth.load(Ordering::Relaxed),
                                st.packets_dropped_replay.load(Ordering::Relaxed),
                                st.packets_dropped_ratelimit.load(Ordering::Relaxed),
                            )
                        } else {
                            (0, 0, 0, 0, 0, 0)
                        };
                    let (xdp_mode_json, xdp_iface_json, xdp_totals) =
                        if let Some(xdp) = shared.xdp.as_ref() {
                            (
                                format!("\"{}\"", xdp.mode().as_str()),
                                format!("\"{}\"", xdp.iface()),
                                xdp.read_totals(),
                            )
                        } else {
                            (
                                "\"off\"".to_string(),
                                "null".to_string(),
                                aether_ebpf_common::XdpRelayCounters::default(),
                            )
                        };
                    let body = format!(
                        "{{\"status\":\"ok\",\"mode\":\"zero-copy-passthrough\",\"active_clients\":{},\"packets_forwarded\":{},\"bytes_forwarded\":{},\"packets_dropped\":{},\"qad_connections\":{},\"qad_port\":{},\"qad_cert_blake3\":{},\"udp_relay_port\":{},\"udp_workers\":{},\"udp_active_sessions\":{},\"udp_packets_forwarded\":{},\"udp_bytes_forwarded\":{},\"udp_dropped_auth\":{},\"udp_dropped_replay\":{},\"udp_dropped_ratelimit\":{},\"xdp_mode\":{},\"xdp_iface\":{},\"xdp_packets_forwarded\":{},\"xdp_bytes_forwarded\":{},\"version\":\"{}\",\"xdp_dropped_no_peer\":{},\"xdp_dropped_expired\":{}}}",
                        shared.stats.active_clients.load(Ordering::Relaxed),
                        shared.stats.packets_forwarded.load(Ordering::Relaxed),
                        shared.stats.bytes_forwarded.load(Ordering::Relaxed),
                        shared.stats.packets_dropped.load(Ordering::Relaxed),
                        shared.stats.qad_connections.load(Ordering::Relaxed),
                        qad_port_json,
                        qad_cert_json,
                        udp_port_json,
                        shared.udp_relay_workers,
                        udp_sessions,
                        udp_pkts.saturating_add(xdp_totals.packets_forwarded),
                        udp_bytes.saturating_add(xdp_totals.bytes_forwarded),
                        udp_drop_auth.saturating_add(xdp_totals.dropped_auth),
                        udp_drop_replay.saturating_add(xdp_totals.dropped_replay),
                        udp_drop_rate,
                        xdp_mode_json,
                        xdp_iface_json,
                        xdp_totals.packets_forwarded,
                        xdp_totals.bytes_forwarded,
                        env!("CARGO_PKG_VERSION"),
                        xdp_totals.dropped_no_peer,
                        xdp_totals.dropped_expired,
                    );
                    let len_str = body.len().to_string();
                    ws::write_http_response(
                        &mut stream,
                        "200 OK",
                        &[
                            ("Content-Type", "application/json"),
                            ("Content-Length", &len_str),
                            (
                                "Connection",
                                if close_after { "close" } else { "keep-alive" },
                            ),
                        ],
                        body.as_bytes(),
                        !is_head,
                    )
                    .await?;
                }
                "/robots.txt" => {
                    let body = b"User-agent: *\nDisallow: /\n";
                    let len_str = body.len().to_string();
                    ws::write_http_response(
                        &mut stream,
                        "200 OK",
                        &[
                            ("Content-Type", "text/plain"),
                            ("Content-Length", &len_str),
                            (
                                "Connection",
                                if close_after { "close" } else { "keep-alive" },
                            ),
                        ],
                        body,
                        !is_head,
                    )
                    .await?;
                }
                "/" | "/index.html" => {
                    let body = b"<html><body><h1>AetherDesk Relay</h1><p>Zero-copy iroh-relay-v2 passthrough active.</p></body></html>";
                    let len_str = body.len().to_string();
                    ws::write_http_response(
                        &mut stream,
                        "200 OK",
                        &[
                            ("Content-Type", "text/html; charset=utf-8"),
                            ("Content-Length", &len_str),
                            (
                                "Connection",
                                if close_after { "close" } else { "keep-alive" },
                            ),
                        ],
                        body,
                        !is_head,
                    )
                    .await?;
                }
                _ => {
                    let body = b"Not Found";
                    let len_str = body.len().to_string();
                    ws::write_http_response(
                        &mut stream,
                        "404 Not Found",
                        &[
                            ("Content-Length", &len_str),
                            (
                                "Connection",
                                if close_after { "close" } else { "keep-alive" },
                            ),
                        ],
                        body,
                        !is_head,
                    )
                    .await?;
                }
            }
        } else {
            let body = b"Method Not Allowed";
            let len_str = body.len().to_string();
            ws::write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                &[("Content-Length", &len_str), ("Connection", "close")],
                body,
                false,
            )
            .await?;
            return Ok(());
        }

        if close_after {
            return Ok(());
        }
    };

    // Upgrade completed: perform Ed25519 challenge-response handshake inside ESTABLISH_TIMEOUT.
    let endpoint_id = match tokio::time::timeout(
        ESTABLISH_TIMEOUT,
        perform_handshake(&mut stream, &mut read_buf),
    )
    .await
    {
        Ok(Ok(id)) => id,
        Ok(Err(err)) => {
            shared.stats.auth_failures.fetch_add(1, Ordering::Relaxed);
            return Err(err);
        }
        Err(_) => {
            shared.stats.auth_failures.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("relay auth handshake timed out");
        }
    };

    // Handshake finished; allocate full 256 KiB slab if buffer is small, preserving any leftover bytes.
    if read_buf.capacity() < SLAB_CAPACITY {
        read_buf.reserve(SLAB_CAPACITY.saturating_sub(read_buf.len()));
    }

    let raw_fd = socket::raw_socket_fd(&stream);
    let (read_half, write_half) = stream.into_split();

    let conn_id = shared.registry.alloc_conn_id();
    let (data_tx, data_rx) = mpsc::channel(shared.config.queue_depth.max(32));
    let (ctrl_tx, ctrl_rx) = mpsc::channel(CTRL_QUEUE_DEPTH);
    let active_flag = Arc::new(AtomicBool::new(true));
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(Notify::new());

    let now_ms = shared.epoch.elapsed().as_millis() as u64;
    let last_rx_ms = Arc::new(AtomicU64::new(now_ms));
    let last_pong_token = Arc::new(AtomicU64::new(0));

    let handle = ClientHandle {
        conn_id,
        active: active_flag,
        proto,
        data_tx,
        ctrl_tx: ctrl_tx.clone(),
        cancelled: cancelled.clone(),
        cancel_notify: cancel_notify.clone(),
    };
    shared
        .registry
        .register(endpoint_id, handle.clone(), &shared.stats);

    let writer_task = tokio::spawn(run_writer_loop(
        write_half,
        conn_id,
        data_rx,
        ctrl_rx,
        shared.epoch,
        last_rx_ms.clone(),
        last_pong_token.clone(),
        cancelled.clone(),
        cancel_notify.clone(),
    ));

    let reader_res = run_reader_loop(
        read_half,
        raw_fd,
        read_buf,
        endpoint_id,
        shared.clone(),
        ctrl_tx,
        last_rx_ms,
        last_pong_token,
        cancelled.clone(),
        cancel_notify.clone(),
    )
    .await;

    handle.shutdown();
    let _ = writer_task.await;
    shared
        .registry
        .unregister(endpoint_id, conn_id, &shared.stats);

    reader_res
}

async fn perform_handshake(
    stream: &mut TcpStream,
    read_buf: &mut BytesMut,
) -> anyhow::Result<[u8; 32]> {
    let mut challenge = [0u8; 16];
    OsRng.fill_bytes(&mut challenge);
    let chal_wire = server_challenge_frame(&challenge);
    stream.write_all(&chal_wire).await?;

    let mut frag_buf: Option<BytesMut> = None;
    let auth_bytes = read_next_ws_binary_frame(stream, read_buf, &mut frag_buf).await?;

    // Postcard encoding of FrameType::ClientAuth(1) + PublicKey(32B) + serde_bytes([u8; 64])(0x40 + 64B) = 98B.
    if auth_bytes.len() != 98 || auth_bytes[0] != FRAME_CLIENT_AUTH || auth_bytes[33] != 0x40 {
        let _ = stream
            .write_all(&server_denies_auth_frame("invalid client auth frame"))
            .await;
        anyhow::bail!(
            "unexpected ClientAuth frame shape (len={}, tag={}, sig_len={})",
            auth_bytes.len(),
            auth_bytes.first().copied().unwrap_or(255),
            auth_bytes.get(33).copied().unwrap_or(255)
        );
    }

    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(&auth_bytes[1..33]);
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&auth_bytes[34..98]);

    let vk = match VerifyingKey::from_bytes(&pk_bytes) {
        Ok(vk) => vk,
        Err(_) => {
            let _ = stream
                .write_all(&server_denies_auth_frame("invalid public key"))
                .await;
            anyhow::bail!("ClientAuth contained invalid Ed25519 public key");
        }
    };
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = blake3_derive_key(DOMAIN_SEP_CHALLENGE, &challenge);
    if vk.verify_strict(&msg, &sig).is_err() {
        let _ = stream
            .write_all(&server_denies_auth_frame("signature invalid"))
            .await;
        anyhow::bail!("ClientAuth signature verification failed");
    }

    let confirm_wire = ws::build_server_ws_frame(0x82, &[FRAME_SERVER_CONFIRMS_AUTH]);
    stream.write_all(&confirm_wire).await?;
    Ok(pk_bytes)
}

async fn read_next_ws_binary_frame(
    stream: &mut TcpStream,
    read_buf: &mut BytesMut,
    frag_buf: &mut Option<BytesMut>,
) -> anyhow::Result<BytesMut> {
    loop {
        while let Some(hdr) = ws::parse_ws_header(read_buf)? {
            if hdr.payload_len > MAX_HANDSHAKE_WS_FRAME_BYTES {
                anyhow::bail!(
                    "pre-auth WebSocket frame {} exceeds {MAX_HANDSHAKE_WS_FRAME_BYTES} bytes",
                    hdr.payload_len
                );
            }
            let total_len = hdr.hdr_len + hdr.payload_len;
            if read_buf.len() < total_len {
                break;
            }
            let mut frame = read_buf.split_to(total_len);
            let hdr_len = hdr.hdr_len;
            ws::unmask_in_place(&mut frame[hdr_len..total_len], hdr.mask);
            let payload = &frame[hdr_len..total_len];

            match hdr.opcode {
                ws::WS_OP_PING => {
                    let pong = ws::build_server_ws_frame(0x8A, payload);
                    stream.write_all(&pong).await?;
                }
                ws::WS_OP_PONG => {}
                ws::WS_OP_CLOSE => anyhow::bail!("client closed WebSocket during handshake"),
                ws::WS_OP_BINARY if hdr.fin && frag_buf.is_none() => {
                    frame.advance(hdr_len);
                    return Ok(frame);
                }
                ws::WS_OP_BINARY | ws::WS_OP_CONTINUATION => {
                    if let Some(ref mut acc) = frag_buf {
                        if hdr.opcode != ws::WS_OP_CONTINUATION {
                            anyhow::bail!("unexpected non-continuation WS opcode while fragmented");
                        }
                        if acc.len() + payload.len() > MAX_HANDSHAKE_WS_FRAME_BYTES {
                            anyhow::bail!("fragmented handshake frame exceeds pre-auth safety cap");
                        }
                        acc.extend_from_slice(payload);
                        if hdr.fin {
                            return Ok(frag_buf.take().expect("frag_buf checked"));
                        }
                    } else {
                        if hdr.opcode == ws::WS_OP_CONTINUATION {
                            anyhow::bail!("unexpected WS continuation without initial frame");
                        }
                        let mut acc = BytesMut::with_capacity(payload.len().max(128));
                        acc.extend_from_slice(payload);
                        if hdr.fin {
                            return Ok(acc);
                        }
                        *frag_buf = Some(acc);
                    }
                }
                other => anyhow::bail!("unexpected WebSocket opcode 0x{other:x} during handshake"),
            }
        }

        if read_buf.capacity().saturating_sub(read_buf.len()) < 4096 {
            read_buf.reserve(4096);
        }
        let n = stream.read_buf(read_buf).await?;
        if n == 0 {
            anyhow::bail!("EOF during WebSocket handshake");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_reader_loop(
    mut reader: OwnedReadHalf,
    raw_fd: i32,
    mut read_buf: BytesMut,
    my_id: [u8; 32],
    shared: ServerShared,
    ctrl_tx: mpsc::Sender<Bytes>,
    last_rx_ms: Arc<AtomicU64>,
    last_pong_token: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) -> anyhow::Result<()> {
    let mut last_peer: Option<([u8; 32], ClientHandle)> = None;
    let mut sent_to_local: HashSet<[u8; 32]> = HashSet::with_capacity(4);
    let mut frag_buf: Option<BytesMut> = None;

    loop {
        if cancelled.load(Ordering::Acquire) || shared.shutdown.load(Ordering::Acquire) {
            break;
        }

        let mut needed_more = 64 * 1024;
        while let Some(hdr) = ws::parse_ws_header(&read_buf)? {
            let total_len = hdr.hdr_len + hdr.payload_len;
            if read_buf.len() < total_len {
                needed_more = total_len - read_buf.len();
                break;
            }

            let mut frame = read_buf.split_to(total_len);
            let hdr_len = hdr.hdr_len;
            let payload_len = hdr.payload_len;
            ws::unmask_in_place(&mut frame[hdr_len..total_len], hdr.mask);

            // FAST PATH: single-frame unfragmented binary message -> zero-copy in-place forward.
            if hdr.fin && hdr.opcode == ws::WS_OP_BINARY && frag_buf.is_none() {
                if payload_len == 0 {
                    continue;
                }
                let tag = frame[hdr_len];
                if (tag == FRAME_CLIENT_TO_RELAY_DGRAM && payload_len >= 34)
                    || (tag == FRAME_CLIENT_TO_RELAY_BATCH && payload_len >= 36)
                {
                    if payload_len > MAX_RELAY_PACKET_SIZE {
                        shared.stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let mut dst_id = [0u8; 32];
                    dst_id.copy_from_slice(&frame[hdr_len + 1..hdr_len + 33]);

                    // In-place rewrite: tag (0x04->0x06 or 0x05->0x07), dst_id -> src_id, server WS hdr.
                    frame[hdr_len] = tag + 2;
                    frame[hdr_len + 1..hdr_len + 33].copy_from_slice(&my_id);
                    let out_hdr_len = ws::ws_server_header_len(payload_len);
                    let out_start = hdr_len - out_hdr_len;
                    ws::write_ws_server_header(&mut frame[out_start..hdr_len], 0x82, payload_len);
                    frame.advance(out_start);
                    let wire = frame.freeze();

                    forward_wire_frame(
                        wire,
                        dst_id,
                        my_id,
                        payload_len,
                        &shared,
                        &mut last_peer,
                        &mut sent_to_local,
                    );
                    continue;
                }

                if tag == FRAME_PING && payload_len == 9 {
                    frame[hdr_len] = FRAME_PONG;
                    let out_hdr_len = ws::ws_server_header_len(9);
                    let out_start = hdr_len - out_hdr_len;
                    ws::write_ws_server_header(&mut frame[out_start..hdr_len], 0x82, 9);
                    frame.advance(out_start);
                    let _ = ctrl_tx.try_send(frame.freeze());
                    continue;
                }

                if tag == FRAME_PONG && payload_len == 9 {
                    let mut tok = [0u8; 8];
                    tok.copy_from_slice(&frame[hdr_len + 1..hdr_len + 9]);
                    last_pong_token.store(u64::from_be_bytes(tok), Ordering::Release);
                    continue;
                }

                // Unsupported / oversized VarInt or invalid control frame -> ignore cleanly.
                continue;
            }

            // Control frames (allowed even inside fragmented sequences per RFC 6455 Section 5.4).
            if hdr.opcode == ws::WS_OP_PING {
                let mut pong = frame;
                let out_hdr_len = ws::ws_server_header_len(payload_len);
                let out_start = hdr_len - out_hdr_len;
                ws::write_ws_server_header(&mut pong[out_start..hdr_len], 0x8A, payload_len);
                pong.advance(out_start);
                let _ = ctrl_tx.try_send(pong.freeze());
                continue;
            }
            if hdr.opcode == ws::WS_OP_PONG {
                continue;
            }
            if hdr.opcode == ws::WS_OP_CLOSE {
                return Ok(());
            }

            // Fragmented binary WebSocket fallback.
            if hdr.opcode == ws::WS_OP_BINARY || hdr.opcode == ws::WS_OP_CONTINUATION {
                let payload = &frame[hdr_len..total_len];
                if let Some(ref mut acc) = frag_buf {
                    if hdr.opcode != ws::WS_OP_CONTINUATION {
                        anyhow::bail!("unexpected non-continuation WebSocket frame");
                    }
                    if acc.len() + payload.len() > MAX_RELAY_PACKET_SIZE {
                        frag_buf = None;
                        shared.stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    acc.extend_from_slice(payload);
                    if hdr.fin {
                        let complete = frag_buf.take().expect("frag_buf checked");
                        handle_reassembled_binary(
                            &complete,
                            my_id,
                            &shared,
                            &ctrl_tx,
                            &last_pong_token,
                            &mut last_peer,
                            &mut sent_to_local,
                        );
                    }
                } else if hdr.opcode == ws::WS_OP_BINARY && !hdr.fin {
                    if payload.len() > MAX_RELAY_PACKET_SIZE {
                        shared.stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let mut acc = BytesMut::with_capacity(payload.len().max(2048));
                    acc.extend_from_slice(payload);
                    frag_buf = Some(acc);
                } else if hdr.opcode == ws::WS_OP_CONTINUATION {
                    anyhow::bail!("unexpected WebSocket continuation frame");
                }
            } else {
                anyhow::bail!("unexpected WebSocket opcode 0x{:x}", hdr.opcode);
            }
        }

        if read_buf.is_empty() {
            if read_buf.capacity() < 64 * 1024 {
                read_buf.reserve(SLAB_CAPACITY);
            }
            socket::arm_quickack(raw_fd);
        } else if read_buf.capacity().saturating_sub(read_buf.len()) < needed_more {
            read_buf.reserve(needed_more.max(64 * 1024));
        }

        let n = tokio::select! {
            biased;
            _ = cancel_notify.notified() => break,
            res = reader.read_buf(&mut read_buf) => res?,
        };
        if n == 0 {
            break;
        }
        last_rx_ms.store(shared.epoch.elapsed().as_millis() as u64, Ordering::Release);
    }

    Ok(())
}

#[inline]
fn forward_wire_frame(
    wire: Bytes,
    dst_id: [u8; 32],
    my_id: [u8; 32],
    payload_len: usize,
    shared: &ServerShared,
    last_peer: &mut Option<([u8; 32], ClientHandle)>,
    sent_to_local: &mut HashSet<[u8; 32]>,
) {
    if !matches!(last_peer, Some((id, h)) if *id == dst_id && h.is_active_and_open()) {
        if let Some(found) = shared.registry.get_active(&dst_id) {
            if sent_to_local.insert(dst_id) {
                shared.registry.record_sent_to(my_id, dst_id);
            }
            *last_peer = Some((dst_id, found));
        } else {
            *last_peer = None;
            shared.stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    let delivered = last_peer
        .as_ref()
        .is_some_and(|(_, target)| target.try_send_data(wire));
    if delivered {
        shared.stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
        shared
            .stats
            .bytes_forwarded
            .fetch_add(payload_len as u64, Ordering::Relaxed);
    } else {
        shared.stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

fn handle_reassembled_binary(
    payload: &[u8],
    my_id: [u8; 32],
    shared: &ServerShared,
    ctrl_tx: &mpsc::Sender<Bytes>,
    last_pong_token: &AtomicU64,
    last_peer: &mut Option<([u8; 32], ClientHandle)>,
    sent_to_local: &mut HashSet<[u8; 32]>,
) {
    if payload.is_empty() {
        return;
    }
    let tag = payload[0];
    if ((tag == FRAME_CLIENT_TO_RELAY_DGRAM && payload.len() >= 34)
        || (tag == FRAME_CLIENT_TO_RELAY_BATCH && payload.len() >= 36))
        && payload.len() <= MAX_RELAY_PACKET_SIZE
    {
        let mut dst_id = [0u8; 32];
        dst_id.copy_from_slice(&payload[1..33]);

        let out_hdr_len = ws::ws_server_header_len(payload.len());
        let mut out = BytesMut::with_capacity(out_hdr_len + payload.len());
        out.resize(out_hdr_len, 0);
        ws::write_ws_server_header(&mut out[..out_hdr_len], 0x82, payload.len());
        out.extend_from_slice(&[tag + 2]);
        out.extend_from_slice(&my_id);
        out.extend_from_slice(&payload[33..]);

        forward_wire_frame(
            out.freeze(),
            dst_id,
            my_id,
            payload.len(),
            shared,
            last_peer,
            sent_to_local,
        );
    } else if tag == FRAME_PING && payload.len() == 9 {
        let mut out = [0u8; 9];
        out[0] = FRAME_PONG;
        out[1..9].copy_from_slice(&payload[1..9]);
        let _ = ctrl_tx.try_send(ws::build_server_ws_frame(0x82, &out));
    } else if tag == FRAME_PONG && payload.len() == 9 {
        let mut tok = [0u8; 8];
        tok.copy_from_slice(&payload[1..9]);
        last_pong_token.store(u64::from_be_bytes(tok), Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_writer_loop(
    mut writer: OwnedWriteHalf,
    conn_id: u64,
    mut data_rx: mpsc::Receiver<(Instant, Bytes)>,
    mut ctrl_rx: mpsc::Receiver<Bytes>,
    epoch: Instant,
    last_rx_ms: Arc<AtomicU64>,
    last_pong_token: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) {
    let mut batch: Vec<Bytes> = Vec::with_capacity(MAX_WRITE_BATCH_FRAMES);
    let mut ping_seq: u32 = 1;
    let mut awaiting_pong: Option<(u64, Instant, bool)> = None;
    let mut last_pong_verified_at = Instant::now();
    let mut keepalive_tick = tokio::time::interval(Duration::from_secs(2));
    keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive_tick.tick().await;

    loop {
        if cancelled.load(Ordering::Acquire) {
            break;
        }

        let first = tokio::select! {
            biased;
            _ = cancel_notify.notified() => break,
            // Poll keepalive BEFORE `data_rx` so continuous reconnect/media bursts can never
            // starve dead-peer detection or leave half-open zombie sockets alive for 45-60s.
            _ = keepalive_tick.tick() => {
                let now_ms = epoch.elapsed().as_millis() as u64;
                let last_ms = last_rx_ms.load(Ordering::Acquire);
                if let Some((expected_tok, sent_at, require_exact_pong)) = awaiting_pong {
                    let exact_pong = last_pong_token.load(Ordering::Acquire) == expected_tok;
                    let any_rx_after = !require_exact_pong
                        && last_ms > sent_at.checked_duration_since(epoch).map_or(0, |d| d.as_millis() as u64);
                    if exact_pong || any_rx_after {
                        awaiting_pong = None;
                        last_pong_verified_at = Instant::now();
                    } else if sent_at.elapsed() >= PONG_TIMEOUT {
                        tracing::warn!(
                            "relay client {conn_id} ping/pong timeout ({}s); closing stale socket",
                            PONG_TIMEOUT.as_secs()
                        );
                        break;
                    } else {
                        continue;
                    }
                }
                let idle_due = now_ms.saturating_sub(last_ms) >= PING_INTERVAL.as_millis() as u64;
                let one_way_due = last_pong_verified_at.elapsed() >= ONE_WAY_PING_INTERVAL;
                if idle_due || one_way_due {
                    let token = ((conn_id & 0xFFFF_FFFF) << 32) | u64::from(ping_seq);
                    ping_seq = ping_seq.wrapping_add(1).max(1);
                    awaiting_pong = Some((token, Instant::now(), one_way_due && !idle_due));
                    let mut ping_payload = [0u8; 9];
                    ping_payload[0] = FRAME_PING;
                    ping_payload[1..9].copy_from_slice(&token.to_be_bytes());
                    Some(ws::build_server_ws_frame(0x82, &ping_payload))
                } else {
                    None
                }
            }
            ctrl = ctrl_rx.recv() => match ctrl {
                Some(b) => Some(b),
                None => break,
            },
            data = data_rx.recv() => match data {
                Some((queued_at, b)) => drop_if_stale(queued_at, b),
                None => break,
            },
        };

        let Some(first_frame) = first else {
            continue;
        };

        batch.clear();
        let mut total_bytes = first_frame.len();
        batch.push(first_frame);

        while batch.len() < MAX_WRITE_BATCH_FRAMES && total_bytes < MAX_WRITE_BATCH_BYTES {
            if let Ok(msg) = ctrl_rx.try_recv() {
                total_bytes += msg.len();
                batch.push(msg);
            } else if let Ok((queued_at, msg)) = data_rx.try_recv() {
                if let Some(msg) = drop_if_stale(queued_at, msg) {
                    total_bytes += msg.len();
                    batch.push(msg);
                }
            } else {
                break;
            }
        }

        match tokio::time::timeout(WRITE_TIMEOUT, write_all_vectored_batch(&mut writer, &batch)).await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::debug!("relay writer {conn_id} socket error: {err}");
                break;
            }
            Err(_) => {
                tracing::debug!("relay writer {conn_id} write timeout");
                break;
            }
        }
    }

    cancelled.store(true, Ordering::Release);
    cancel_notify.notify_waiters();
}

/// Head-drop for packets that waited longer than [`MAX_QUEUE_SOJOURN`] in a client's queue.
#[inline]
fn drop_if_stale(queued_at: Instant, wire: Bytes) -> Option<Bytes> {
    if queued_at.elapsed() > MAX_QUEUE_SOJOURN {
        None
    } else {
        Some(wire)
    }
}

async fn write_all_vectored_batch(
    writer: &mut OwnedWriteHalf,
    batch: &[Bytes],
) -> std::io::Result<()> {
    let mut idx = 0usize;
    let mut off = 0usize;
    let mut iov: Vec<IoSlice<'_>> = Vec::with_capacity(batch.len());

    while idx < batch.len() {
        iov.clear();
        for (i, frame) in batch.iter().enumerate().skip(idx) {
            let start = if i == idx { off } else { 0 };
            if start < frame.len() {
                iov.push(IoSlice::new(&frame[start..]));
            }
        }
        if iov.is_empty() {
            break;
        }
        let n = writer.write_vectored(&iov).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write_vectored returned 0 bytes",
            ));
        }
        let mut rem = n;
        while idx < batch.len() {
            let avail = batch[idx].len().saturating_sub(off);
            if rem >= avail {
                rem -= avail;
                idx += 1;
                off = 0;
            } else {
                off += rem;
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::{endpoint::presets, Endpoint, EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey};
    use std::str::FromStr;

    #[test]
    fn test_ws_accept_key_rfc6455_vector() {
        assert_eq!(
            ws::ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn test_unmask_in_place_matches_scalar() {
        let masks = [[0x12, 0x34, 0x56, 0x78], [0xFE, 0x01, 0xAB, 0xCD]];
        let lengths = [0, 1, 2, 3, 4, 7, 8, 9, 15, 31, 64, 125, 126, 130, 1300, 65536];
        for mask in masks {
            for len in lengths {
                let mut orig = Vec::with_capacity(len);
                for i in 0..len {
                    orig.push(((i * 37 + 13) & 0xFF) as u8);
                }
                let mut fast = orig.clone();
                for (i, b) in fast.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
                ws::unmask_in_place(&mut fast, mask);
                assert_eq!(fast, orig, "mismatch for len={len}");
            }
        }
    }

    #[test]
    fn test_in_place_header_rewrite_zero_copy() {
        let dst_id = [0xAAu8; 32];
        let src_id = [0x55u8; 32];
        let mask = [0x37, 0xFA, 0x21, 0x3D];

        for &(tag, payload_tail_len) in &[
            (FRAME_CLIENT_TO_RELAY_DGRAM, 24usize),
            (FRAME_CLIENT_TO_RELAY_DGRAM, 1400usize),
            (FRAME_CLIENT_TO_RELAY_BATCH, 65500usize),
            (FRAME_CLIENT_TO_RELAY_BATCH, MAX_RELAY_PACKET_SIZE - 33),
        ] {
            let mut relay_payload = Vec::with_capacity(33 + payload_tail_len);
            relay_payload.push(tag);
            relay_payload.extend_from_slice(&dst_id);
            for i in 0..payload_tail_len {
                relay_payload.push(((i * 19 + 5) & 0xFF) as u8);
            }
            let payload_len = relay_payload.len();
            assert!(payload_len <= MAX_RELAY_PACKET_SIZE);

            // Build masked client WebSocket frame on wire.
            let mut client_hdr = Vec::new();
            client_hdr.push(0x82);
            if payload_len <= 125 {
                client_hdr.push(0x80 | (payload_len as u8));
            } else if payload_len <= 65535 {
                client_hdr.push(0x80 | 126);
                client_hdr.extend_from_slice(&(payload_len as u16).to_be_bytes());
            } else {
                client_hdr.push(0x80 | 127);
                client_hdr.extend_from_slice(&(payload_len as u64).to_be_bytes());
            }
            client_hdr.extend_from_slice(&mask);

            let mut slab = BytesMut::with_capacity(client_hdr.len() + payload_len + 128);
            slab.extend_from_slice(&client_hdr);
            let payload_start = slab.len();
            slab.extend_from_slice(&relay_payload);
            for (i, b) in slab[payload_start..].iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }

            let hdr = ws::parse_ws_header(&slab).unwrap().expect("header parsed");
            assert!(hdr.fin);
            assert_eq!(hdr.opcode, ws::WS_OP_BINARY);
            assert_eq!(hdr.hdr_len, client_hdr.len());
            assert_eq!(hdr.payload_len, payload_len);

            let total_len = hdr.hdr_len + hdr.payload_len;
            let mut frame = slab.split_to(total_len);
            ws::unmask_in_place(&mut frame[hdr.hdr_len..total_len], hdr.mask);

            let orig_ptr_tail = frame[hdr.hdr_len + 33..].as_ptr();

            assert_eq!(frame[hdr.hdr_len], tag);
            assert_eq!(&frame[hdr.hdr_len + 1..hdr.hdr_len + 33], &dst_id);

            frame[hdr.hdr_len] += 2;
            frame[hdr.hdr_len + 1..hdr.hdr_len + 33].copy_from_slice(&src_id);
            let out_hdr_len = ws::ws_server_header_len(payload_len);
            let out_start = hdr.hdr_len - out_hdr_len;
            assert_eq!(out_start, 4);
            ws::write_ws_server_header(&mut frame[out_start..hdr.hdr_len], 0x82, payload_len);
            frame.advance(out_start);
            let wire = frame.freeze();

            // Verify zero payload reallocation & exact wire format.
            assert_eq!(wire[out_hdr_len + 33..].as_ptr(), orig_ptr_tail);
            assert_eq!(wire[0], 0x82);
            assert_eq!(wire[1] & 0x80, 0);
            assert_eq!(wire[out_hdr_len], tag + 2);
            assert_eq!(&wire[out_hdr_len + 1..out_hdr_len + 33], &src_id);
            assert_eq!(&wire[out_hdr_len + 33..], &relay_payload[33..]);
        }
    }

    #[tokio::test]
    async fn test_http_probes_and_healthz() {
        let cfg = RelayServerConfig {
            http_bind: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        let srv = RelayServer::spawn(cfg).await.unwrap();
        let addr = srv.local_addr();

        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(
            b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\nGET /generate_204 HTTP/1.1\r\nHost: localhost\r\nX-Iroh-Challenge: abc_123\r\n\r\nGET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();

        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("HTTP/1.1 200 OK\r\n"), "resp:\n{text}");
        assert!(text.contains("HTTP/1.1 204 No Content\r\n"), "resp:\n{text}");
        assert!(
            text.contains("X-Iroh-Response: response abc_123\r\n"),
            "resp:\n{text}"
        );
        assert!(
            text.contains("\"mode\":\"zero-copy-passthrough\""),
            "resp:\n{text}"
        );
        let qad_port = srv.qad_addr().expect("qad listener enabled").port();
        let qad_hash = srv.qad_cert_blake3_hex().expect("qad cert blake3");
        assert_eq!(qad_hash.len(), 64);
        assert!(
            text.contains(&format!("\"qad_port\":{qad_port}")),
            "expected qad_port={qad_port} in:\n{text}"
        );
        assert!(
            text.contains(&format!("\"qad_cert_blake3\":\"{qad_hash}\"")),
            "expected qad_cert_blake3={qad_hash} in:\n{text}"
        );

        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_real_iroh_endpoints_stream_and_datagrams_over_zero_copy_relay() {
        const TEST_ALPN: &[u8] = b"aether-relay-e2e-test";

        let cfg = RelayServerConfig {
            http_bind: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        let srv = RelayServer::spawn(cfg).await.unwrap();
        let relay_url = RelayUrl::from_str(&format!("http://{}", srv.local_addr())).unwrap();

        let bind_ep = |seed: u8, url: RelayUrl| async move {
            let key = SecretKey::from_bytes(&[seed; 32]);
            Endpoint::builder(presets::Minimal)
                .secret_key(key)
                .alpns(vec![TEST_ALPN.to_vec()])
                .clear_ip_transports()
                .relay_mode(RelayMode::Custom(RelayMap::from_iter([RelayConfig::from(url)])))
                .bind()
                .await
                .unwrap()
        };

        let ep_a = bind_ep(0x11, relay_url.clone()).await;
        let ep_b = bind_ep(0x22, relay_url.clone()).await;

        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(ep_a.online(), ep_b.online());
        })
        .await
        .expect("endpoints failed to register with zero-copy relay");

        let accept_task = tokio::spawn({
            let ep_b = ep_b.clone();
            async move {
                let incoming = ep_b.accept().await.expect("incoming conn");
                let conn = incoming.await.expect("accept handshake");
                let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
                let data = recv.read_to_end(128 * 1024).await.expect("read stream");
                send.write_all(&data).await.expect("echo write");
                send.finish().expect("finish send");

                let mut dgram_count = 0usize;
                while dgram_count < 50 {
                    let dg = conn.read_datagram().await.expect("read_datagram");
                    conn.send_datagram(dg).expect("echo datagram");
                    dgram_count += 1;
                }
                conn.closed().await;
            }
        });

        let target = EndpointAddr::new(ep_b.id()).with_relay_url(relay_url);
        let conn_a = tokio::time::timeout(Duration::from_secs(10), ep_a.connect(target, TEST_ALPN))
            .await
            .expect("connect timed out")
            .expect("connect over relay failed");

        // 1. Reliable QUIC stream 64 KiB roundtrip over zero-copy relay
        let payload: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let (mut tx, mut rx) = conn_a.open_bi().await.unwrap();
        tx.write_all(&payload).await.unwrap();
        tx.finish().unwrap();
        let echoed = rx.read_to_end(128 * 1024).await.unwrap();
        assert_eq!(echoed, payload);

        // 2. Unreliable QUIC datagrams (50 x 1 KiB) roundtrip over zero-copy relay
        for seq in 0u32..50 {
            let mut pkt = vec![0u8; 1024];
            pkt[..4].copy_from_slice(&seq.to_le_bytes());
            pkt[4..].fill((seq & 0xFF) as u8);
            conn_a.send_datagram(Bytes::from(pkt.clone())).unwrap();
            let got = tokio::time::timeout(Duration::from_secs(5), conn_a.read_datagram())
                .await
                .expect("datagram echo timeout")
                .expect("datagram recv err");
            assert_eq!(got.as_ref(), pkt.as_slice());
        }

        let forwarded_pkts = srv.stats().packets_forwarded.load(Ordering::Relaxed);
        let forwarded_bytes = srv.stats().bytes_forwarded.load(Ordering::Relaxed);
        assert!(forwarded_pkts > 0, "expected packets_forwarded > 0");
        assert!(
            forwarded_bytes >= 64 * 1024,
            "expected bytes_forwarded >= 65536, got {forwarded_bytes}"
        );

        conn_a.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(3), accept_task).await;
        ep_a.close().await;
        ep_b.close().await;
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_relay_security_fail_closed_udp_control_and_rfc6455_control_cap() {
        // 1. RFC 6455 control frame > 125 bytes MUST be rejected by parse_ws_header.
        let mut oversized_ping = vec![0x89u8, 0x80 | 126, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44];
        oversized_ping.resize(oversized_ping.len() + 256, 0);
        assert!(ws::parse_ws_header(&oversized_ping).is_err());

        // 2. Default relay with unset udp_control_token MUST fail closed (401) on POST /udp/session.
        let srv = RelayServer::spawn(RelayServerConfig {
            http_bind: "127.0.0.1:0".parse().unwrap(),
            udp_relay_enabled: true,
            udp_relay_bind: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut sock = TcpStream::connect(srv.local_addr()).await.unwrap();
        sock.write_all(b"POST /udp/session HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 401 Unauthorized"), "got:\n{text}");
        srv.shutdown().await.unwrap();
    }
}
