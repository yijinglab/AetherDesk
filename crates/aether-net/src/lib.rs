use aether_crypto::{DeviceIdentity, HostPakeHandshake, ViewerPakeHandshake};
use aether_proto::{
    normalize_short_code, sanitize_filename, ControlMessage, CursorPosDatagram,
    FileTransferFrame, InputEvent, SequencedInputFrame, SignedNodeLease, AETHER_ALPN,
    CAP_DEFAULT_INTERACTIVE, FILE_CHUNK_BYTES, MAX_FILE_TRANSFER_BYTES, PACKET_TYPE_CURSOR_POS,
    PACKET_TYPE_URGENT_INPUT, PACKET_TYPE_VIDEO, PROTOCOL_VERSION, SEQUENCED_INPUT_STREAM_MAGIC,
};
use aether_signal::SignalClient;
use anyhow::Context;
use bytes::Bytes;
use iroh::{
    endpoint::{presets, Connection, QuicTransportConfig, RecvStream, SendStream},
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpStream, task::JoinSet};
use url::Url;

/// Parsed incoming unreliable datagram multiplexed over the QUIC connection.
pub enum IncomingDatagram {
    VideoShard(Bytes),
    CursorPos(CursorPosDatagram),
    UrgentInput(SequencedInputFrame),
    Other(Bytes),
}

/// Live QUIC transport path snapshot reported directly by `iroh` (`Direct` UDP vs `Relay` + path RTT).
#[derive(Debug, Clone)]
pub struct ActivePathStats {
    pub is_direct: bool,
    pub rtt: Duration,
    pub mode_label: &'static str,
}

/// Queries the currently selected `iroh` transport path so the HUD and ABR see true Direct vs Relay
/// status and unblocked transport RTT rather than static URI hints or stream-queued pings.
pub fn active_path_stats(conn: &Connection) -> Option<ActivePathStats> {
    let paths = conn.paths();
    let selected = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next())?;
    let is_direct = selected.is_ip();
    Some(ActivePathStats {
        is_direct,
        rtt: selected.rtt(),
        mode_label: if is_direct { "Direct" } else { "Relay" },
    })
}

fn addr_priority(sock: &SocketAddr) -> u8 {
    match sock.ip() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_rfc1918 = oct[0] == 10
                || (oct[0] == 172 && (16..=31).contains(&oct[1]))
                || (oct[0] == 192 && oct[1] == 168);
            if is_rfc1918 {
                0
            } else {
                1
            }
        }
        IpAddr::V6(_) => 2,
    }
}

/// Filters candidate local SocketAddrs before publishing to `aether-signal` or `aether://` tickets.
/// Drops Clash/Sing-box TUN Fake-IPs (`198.18.0.0/15`), APIPA link-local (`169.254.0.0/16`, `fe80::/10`),
/// unspecified/multicast addresses, and loopback (unless loopback is the only available interface),
/// and prioritizes private LAN IPv4 addresses before public IPv4 and IPv6.
pub fn filter_advertisable_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut primary = Vec::new();
    let mut loopbacks = Vec::new();

    for sock in addrs {
        match sock.ip() {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                    continue;
                }
                if v4.is_loopback() {
                    loopbacks.push(sock);
                    continue;
                }
                // Filter APIPA link-local 169.254.0.0/16 and RFC 2544 / Clash TUN Fake-IP 198.18.0.0/15
                if (oct[0] == 169 && oct[1] == 254)
                    || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
                {
                    continue;
                }
                primary.push(sock);
            }
            IpAddr::V6(v6) => {
                if v6.is_unspecified() || v6.is_multicast() {
                    continue;
                }
                if v6.is_loopback() {
                    loopbacks.push(sock);
                    continue;
                }
                // Filter IPv6 unicast link-local fe80::/10
                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    continue;
                }
                primary.push(sock);
            }
        }
    }

    if primary.is_empty() {
        loopbacks
    } else {
        primary.sort_by_key(addr_priority);
        primary
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnownPeerRecord {
    pub short_code: String,
    pub node_id_hex: String,
    pub home_relay_url: Option<String>,
    pub direct_addrs: Vec<SocketAddr>,
    pub updated_at_unix: u64,
}

/// Persistent local known-peer directory enabling zero-downtime reconnection by 9-digit short code
/// even if the `aether-signal` server container is offline or unreachable.
#[derive(Debug, Clone)]
pub struct KnownPeerStore {
    file_path: PathBuf,
}

impl Default for KnownPeerStore {
    fn default() -> Self {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            file_path: base.join("AetherDesk").join("known_peers.json"),
        }
    }
}

impl KnownPeerStore {
    pub fn with_path(file_path: PathBuf) -> Self {
        Self { file_path }
    }

    pub fn remember(&self, record: KnownPeerRecord) {
        let mut map = self.load_all();
        map.insert(record.short_code.clone(), record);
        if let Some(parent) = self.file_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Ok(json) = serde_json::to_vec_pretty(&map) {
            let _ = std::fs::write(&self.file_path, json);
        }
    }

    pub fn lookup(&self, raw_short_code: &str) -> Option<KnownPeerRecord> {
        let code_only = raw_short_code.split('@').next().unwrap_or(raw_short_code);
        let normalized = normalize_short_code(code_only).ok()?;
        self.load_all().remove(&normalized)
    }

    fn load_all(&self) -> BTreeMap<String, KnownPeerRecord> {
        std::fs::read(&self.file_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }
}

/// High-level P2P node managing iroh QUIC endpoint, short-code lease heartbeats, and direct tickets.
#[derive(Clone)]
pub struct AetherNode {
    identity: Arc<DeviceIdentity>,
    endpoint: Endpoint,
    signal_client: Arc<RwLock<Option<SignalClient>>>,
    peer_store: KnownPeerStore,
    custom_relays: Arc<RwLock<Vec<RelayUrl>>>,
    auto_relay: Arc<RwLock<Option<RelayUrl>>>,
}

fn build_quic_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .datagram_receive_buffer_size(Some(512 * 1024))
        .datagram_send_buffer_size(128 * 1024)
        .send_window(512 * 1024)
        .initial_rtt(Duration::from_millis(8))
        .keep_alive_interval(Duration::from_secs(3))
        .build()
}

fn default_prod_relays() -> [RelayConfig; 4] {
    [
        iroh::defaults::prod::default_na_east_relay(),
        iroh::defaults::prod::default_na_west_relay(),
        iroh::defaults::prod::default_eu_relay(),
        iroh::defaults::prod::default_ap_relay(),
    ]
}

fn relay_config_for_url(url: &RelayUrl) -> RelayConfig {
    default_prod_relays()
        .into_iter()
        .find(|cfg| cfg.url == *url)
        .unwrap_or_else(|| RelayConfig::from(url.clone()))
}

/// Probes all 4 regional n0 relays (`use1-1`, `usw1-1`, `euc1-1`, `aps1-1`) concurrently over TCP:443
/// and selects the lowest-latency reachable relay for the current region.
pub async fn probe_fastest_regional_relay() -> Option<(RelayConfig, Duration)> {
    let mut set = JoinSet::new();
    for cfg in default_prod_relays() {
        set.spawn(async move {
            let parsed = Url::parse(cfg.url.as_str()).ok()?;
            let host = parsed.host_str()?.trim_end_matches('.').to_string();
            let port = parsed.port_or_known_default().unwrap_or(443);

            let addrs_iter = tokio::time::timeout(
                Duration::from_millis(1200),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .ok()?
            .ok()?;

            let mut addrs: Vec<SocketAddr> = addrs_iter.collect();
            addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });

            for sock in addrs.into_iter().take(2) {
                let start = Instant::now();
                if let Ok(Ok(_stream)) =
                    tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(sock)).await
                {
                    return Some((cfg, start.elapsed()));
                }
            }
            None
        });
    }

    let overall_deadline = tokio::time::Instant::now() + Duration::from_millis(2200);
    let mut wait_until = overall_deadline;
    let mut best: Option<(RelayConfig, Duration)> = None;

    loop {
        let now = tokio::time::Instant::now();
        if now >= wait_until {
            break;
        }
        match tokio::time::timeout_at(wait_until, set.join_next()).await {
            Ok(Some(Ok(Some((cfg, rtt))))) => {
                let replace = match &best {
                    None => true,
                    Some((_, best_rtt)) => rtt < *best_rtt,
                };
                if replace {
                    best = Some((cfg, rtt));
                }
                // Once one reachable regional relay responds, keep waiting at most 350ms
                // for closer regions so blocked/far relays never stall startup or fallback.
                let fast_cutoff = tokio::time::Instant::now() + Duration::from_millis(350);
                if fast_cutoff < wait_until {
                    wait_until = fast_cutoff;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }

    if let Some((ref cfg, rtt)) = best {
        tracing::info!(
            "selected fastest regional iroh relay {} ({:.1}ms TCP RTT)",
            cfg.url,
            rtt.as_secs_f64() * 1000.0
        );
    } else {
        tracing::warn!("no regional iroh relay responded; direct P2P only");
    }
    best
}

impl AetherNode {
    pub async fn bind(
        identity: Arc<DeviceIdentity>,
        signal_server_url: Option<String>,
        custom_relay_url: Option<String>,
    ) -> anyhow::Result<Self> {
        Self::bind_internal(identity, signal_server_url, custom_relay_url, false).await
    }

    /// Binds a Viewer-side endpoint that dials Direct P2P first without attaching any iroh relay
    /// unless a custom relay URL was explicitly configured.
    pub async fn bind_viewer(
        identity: Arc<DeviceIdentity>,
        signal_server_url: Option<String>,
        custom_relay_url: Option<String>,
    ) -> anyhow::Result<Self> {
        Self::bind_internal(identity, signal_server_url, custom_relay_url, true).await
    }

    async fn bind_internal(
        identity: Arc<DeviceIdentity>,
        signal_server_url: Option<String>,
        custom_relay_url: Option<String>,
        is_viewer: bool,
    ) -> anyhow::Result<Self> {
        let secret_key = SecretKey::from_bytes(&identity.secret_bytes());
        let transport_cfg = build_quic_transport_config();
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .transport_config(transport_cfg)
            .alpns(vec![AETHER_ALPN.to_vec()]);

        let mut initial_relays = Vec::new();
        let mut initial_auto_relay = None;

        if let Some(relay_str) = custom_relay_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let relay_url = RelayUrl::from_str(relay_str)
                .with_context(|| format!("invalid custom relay URL: {relay_str}"))?;
            let cfg = relay_config_for_url(&relay_url);
            initial_relays.push(relay_url);
            builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter([cfg])));
        } else if is_viewer {
            // Viewer starts with zero relays attached so empty relay setting strictly tries Direct P2P first.
            builder = builder.relay_mode(RelayMode::Disabled);
        } else if let Some((best_cfg, _rtt)) = probe_fastest_regional_relay().await {
            initial_auto_relay = Some(best_cfg.url.clone());
            builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter([best_cfg])));
        } else {
            builder = builder.relay_mode(RelayMode::Disabled);
        }

        let endpoint = builder.bind().await.context("failed to bind iroh QUIC endpoint")?;

        let initial_signal = match signal_server_url {
            Some(url) if !url.trim().is_empty() => Some(SignalClient::new(url)?),
            _ => None,
        };

        let node = Self {
            identity,
            endpoint,
            signal_client: Arc::new(RwLock::new(initial_signal)),
            peer_store: KnownPeerStore::default(),
            custom_relays: Arc::new(RwLock::new(initial_relays)),
            auto_relay: Arc::new(RwLock::new(initial_auto_relay)),
        };

        if !is_viewer {
            node.spawn_lease_heartbeat_loop();
        }

        Ok(node)
    }

    #[cfg(test)]
    async fn bind_direct_only_for_test(identity: Arc<DeviceIdentity>) -> anyhow::Result<Self> {
        let secret_key = SecretKey::from_bytes(&identity.secret_bytes());
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .transport_config(build_quic_transport_config())
            .alpns(vec![AETHER_ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .context("failed to bind direct-only test endpoint")?;

        Ok(Self {
            identity,
            endpoint,
            signal_client: Arc::new(RwLock::new(None)),
            peer_store: KnownPeerStore::default(),
            custom_relays: Arc::new(RwLock::new(Vec::new())),
            auto_relay: Arc::new(RwLock::new(None)),
        })
    }

    pub fn active_relay_summary(&self) -> String {
        if let Some(custom) = self.custom_relays.read().first() {
            return custom.to_string();
        }
        if let Some(auto) = self.auto_relay.read().as_ref() {
            return format!("P2P first (auto relay: {auto})");
        }
        "P2P direct only (offline)".to_string()
    }

    pub fn set_signal_server_url(&self, signal_server_url: Option<String>) -> anyhow::Result<()> {
        let next = match signal_server_url {
            Some(url) if !url.trim().is_empty() => Some(SignalClient::new(url)?),
            _ => None,
        };
        *self.signal_client.write() = next;
        Ok(())
    }

    /// Switches the active `iroh` relay map immediately at runtime (removing default relays when
    /// a custom relay URL is given, or selecting the fastest regional iroh relay when cleared).
    pub async fn set_custom_relay(&self, custom_relay_url: Option<String>) -> anyhow::Result<()> {
        let defaults = default_prod_relays();
        let trimmed = custom_relay_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut to_remove: Vec<RelayUrl> =
            self.endpoint.addr().relay_urls().cloned().collect();
        for cfg in &defaults {
            to_remove.push(cfg.url.clone());
        }
        to_remove.extend(self.custom_relays.read().iter().cloned());
        if let Some(prev_auto) = self.auto_relay.read().clone() {
            to_remove.push(prev_auto);
        }

        if let Some(url_str) = trimmed {
            let relay_url = RelayUrl::from_str(url_str)
                .with_context(|| format!("invalid custom relay URL: {url_str}"))?;
            self.endpoint
                .insert_relay(
                    relay_url.clone(),
                    Arc::new(relay_config_for_url(&relay_url)),
                )
                .await;

            for old in to_remove {
                if old != relay_url {
                    let _ = self.endpoint.remove_relay(&old).await;
                }
            }
            *self.custom_relays.write() = vec![relay_url];
            *self.auto_relay.write() = None;
        } else {
            self.custom_relays.write().clear();
            let chosen = probe_fastest_regional_relay().await;
            let chosen_url = chosen.as_ref().map(|(c, _)| c.url.clone());
            if let Some((best_cfg, _rtt)) = chosen {
                self.endpoint
                    .insert_relay(best_cfg.url.clone(), Arc::new(best_cfg))
                    .await;
            }
            for old in to_remove {
                if chosen_url.as_ref() != Some(&old) {
                    let _ = self.endpoint.remove_relay(&old).await;
                }
            }
            *self.auto_relay.write() = chosen_url;
        }
        Ok(())
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    pub fn short_code(&self) -> &str {
        self.identity.short_code()
    }

    /// Exports an offline shareable `aether://` connection URI containing public key, relay, and LAN/WAN IPs.
    pub fn export_direct_ticket(&self) -> String {
        let addr = self.endpoint.addr();
        let id_hex = hex::encode(addr.id.as_bytes());
        let mut url = Url::parse(&format!("aether://{id_hex}")).expect("valid base URI");
        let clean_addrs = filter_advertisable_addrs(addr.ip_addrs().copied());
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("code", self.identity.short_code());
            if let Some(relay) = addr.relay_urls().next() {
                pairs.append_pair("relay", relay.as_str());
            }
            for sock in clean_addrs {
                pairs.append_pair("addr", &sock.to_string());
            }
        }
        url.into()
    }

    /// Parses an `aether://` direct URI into `(EndpointAddr, short_code)`.
    pub fn parse_direct_ticket(ticket: &str) -> anyhow::Result<(EndpointAddr, String)> {
        let parsed = Url::parse(ticket).context("invalid aether:// ticket URI")?;
        if parsed.scheme() != "aether" {
            anyhow::bail!("ticket scheme must be aether://");
        }
        let host_hex = parsed.host_str().context("missing EndpointId in ticket")?;
        let pk_bytes: [u8; 32] = hex::decode(host_hex)
            .context("invalid hex EndpointId")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("EndpointId must be 32 bytes"))?;
        let endpoint_id = EndpointId::from_bytes(&pk_bytes)?;

        let mut addr = EndpointAddr::new(endpoint_id);
        let mut short_code: Option<String> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "relay" => {
                    if let Ok(relay_url) = RelayUrl::from_str(&v) {
                        addr = addr.with_relay_url(relay_url);
                    }
                }
                "addr" => {
                    if let Ok(sock) = v.parse::<SocketAddr>() {
                        addr = addr.with_ip_addr(sock);
                    }
                }
                "code" => {
                    short_code = Some(v.into_owned());
                }
                _ => {}
            }
        }

        let resolved_code = short_code.unwrap_or_else(|| {
            aether_proto::derive_short_code_from_pubkey(&pk_bytes, 0)
        });
        Ok((addr, resolved_code))
    }

    fn spawn_lease_heartbeat_loop(&self) {
        let node = self.clone();
        tokio::spawn(async move {
            // Brief initial wait so iroh discovers its home relay and local sockets
            tokio::time::sleep(Duration::from_millis(600)).await;
            let mut interval = tokio::time::interval(Duration::from_secs(45));
            loop {
                interval.tick().await;
                if let Err(err) = node.publish_lease_once().await {
                    tracing::debug!("short-code signal lease heartbeat skipped: {err:#}");
                }
            }
        });
    }

    pub async fn publish_lease_once(&self) -> anyhow::Result<()> {
        let sig_client = { self.signal_client.read().clone() };
        let Some(sig_client) = sig_client else {
            return Ok(());
        };
        let addr = self.endpoint.addr();
        let relay_str = addr.relay_urls().next().map(|u| u.to_string());
        let direct_addrs = filter_advertisable_addrs(addr.ip_addrs().copied());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let lease = SignedNodeLease::sign_new(
            self.identity.signing_key(),
            self.identity.short_code().to_string(),
            relay_str,
            direct_addrs,
            now,
        )?;
        let accepted = sig_client.register_lease(&lease).await?;
        if !accepted {
            tracing::warn!(
                "short code {} had a rare collision on signal server",
                self.identity.short_code()
            );
        }
        Ok(())
    }

    /// Resolves either an `aether://` direct ticket or a 9-digit short code (`382-910-447` / `382-910-447@server`),
    /// dials the remote peer over QUIC, and executes the MITM-bound SPAKE2+ handshake.
    pub async fn connect_viewer(
        &self,
        target_query: &str,
        passcode: &str,
    ) -> anyhow::Result<ViewerSession> {
        let trimmed = target_query.trim();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let (endpoint_addr, short_code, cache_candidate) = if trimmed.starts_with("aether://") {
            let (ep_addr, code) = Self::parse_direct_ticket(trimmed)?;
            let candidate = normalize_short_code(&code).ok().map(|norm| KnownPeerRecord {
                short_code: norm,
                node_id_hex: hex::encode(ep_addr.id.as_bytes()),
                home_relay_url: ep_addr.relay_urls().next().map(|u| u.to_string()),
                direct_addrs: filter_advertisable_addrs(ep_addr.ip_addrs().copied()),
                updated_at_unix: now_unix,
            });
            (ep_addr, code, candidate)
        } else {
            let maybe_sig = { self.signal_client.read().clone() };
            let resolved_record = match maybe_sig {
                Some(sig_client) => match sig_client.resolve(trimmed).await {
                    Ok(lease) => {
                        let rec = KnownPeerRecord {
                            short_code: lease.short_code,
                            node_id_hex: lease.node_id_hex,
                            home_relay_url: lease.home_relay_url,
                            direct_addrs: filter_advertisable_addrs(lease.direct_addrs),
                            updated_at_unix: now_unix,
                        };
                        self.peer_store.remember(rec.clone());
                        rec
                    }
                    Err(sig_err) => {
                        if let Some(cached) = self.peer_store.lookup(trimmed) {
                            tracing::warn!(
                                "signal server unreachable ({sig_err:#}); falling back to cached peer {}",
                                cached.short_code
                            );
                            cached
                        } else {
                            return Err(sig_err).context(
                                "signal resolution failed and peer is not in local known_peers cache",
                            );
                        }
                    }
                },
                None => self.peer_store.lookup(trimmed).context(
                    "no signal server configured and short code not found in local known_peers cache",
                )?,
            };

            let pk_bytes: [u8; 32] = hex::decode(&resolved_record.node_id_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid 32-byte node_id in peer record"))?;
            let ep_id = EndpointId::from_bytes(&pk_bytes)?;
            let mut ep_addr = EndpointAddr::new(ep_id);
            if let Some(relay_str) = &resolved_record.home_relay_url {
                if let Ok(relay_url) = RelayUrl::from_str(relay_str) {
                    ep_addr = ep_addr.with_relay_url(relay_url);
                }
            }
            for sock in &resolved_record.direct_addrs {
                ep_addr = ep_addr.with_ip_addr(*sock);
            }
            let code = resolved_record.short_code.clone();
            (ep_addr, code, None)
        };

        let host_pubkey: [u8; 32] = *endpoint_addr.id.as_bytes();
        let direct_addrs: Vec<SocketAddr> = endpoint_addr.ip_addrs().copied().collect();
        let host_relay_url: Option<RelayUrl> = endpoint_addr.relay_urls().next().cloned();
        let has_custom_relay = !self.custom_relays.read().is_empty();

        let (conn, keepalive_endpoint) = if !has_custom_relay {
            // Phase 1: Strictly try Direct P2P first without contacting any iroh relay.
            let direct_res = if !direct_addrs.is_empty() {
                let mut direct_only = EndpointAddr::new(endpoint_addr.id);
                for sock in &direct_addrs {
                    direct_only = direct_only.with_ip_addr(*sock);
                }
                match tokio::time::timeout(
                    Duration::from_millis(2500),
                    self.endpoint.connect(direct_only, AETHER_ALPN),
                )
                .await
                {
                    Ok(Ok(conn)) => Ok(conn),
                    Ok(Err(err)) => Err(err.into()),
                    Err(_) => Err(anyhow::anyhow!("direct P2P connect timed out after 2.5s")),
                }
            } else {
                Err(anyhow::anyhow!("no direct P2P addresses advertised for peer"))
            };

            match direct_res {
                Ok(conn) => (conn, self.endpoint.clone()),
                Err(direct_err) => {
                    tracing::info!(
                        "direct P2P failed ({direct_err:#}); probing fastest regional iroh relay..."
                    );
                    let mut fallback_relays = Vec::new();
                    if let Some((best_cfg, _rtt)) = probe_fastest_regional_relay().await {
                        fallback_relays.push(best_cfg);
                    }
                    if let Some(ref h_url) = host_relay_url {
                        if !fallback_relays.iter().any(|c| &c.url == h_url) {
                            fallback_relays.push(relay_config_for_url(h_url));
                        }
                    }
                    if fallback_relays.is_empty() {
                        return Err(direct_err)
                            .context("direct P2P failed and no regional iroh relay was reachable");
                    }

                    let secret_key = SecretKey::from_bytes(&self.identity.secret_bytes());
                    let fallback_ep = Endpoint::builder(presets::Minimal)
                        .secret_key(secret_key)
                        .transport_config(build_quic_transport_config())
                        .alpns(vec![AETHER_ALPN.to_vec()])
                        .relay_mode(RelayMode::Custom(RelayMap::from_iter(
                            fallback_relays.clone(),
                        )))
                        .bind()
                        .await
                        .context("failed to bind regional relay fallback endpoint")?;

                    for _ in 0..24 {
                        if fallback_ep.addr().relay_urls().next().is_some() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }

                    let mut fallback_addr = EndpointAddr::new(endpoint_addr.id);
                    for sock in &direct_addrs {
                        fallback_addr = fallback_addr.with_ip_addr(*sock);
                    }
                    if let Some(relay_url) =
                        host_relay_url.or_else(|| fallback_relays.first().map(|c| c.url.clone()))
                    {
                        fallback_addr = fallback_addr.with_relay_url(relay_url);
                    }

                    let conn = tokio::time::timeout(
                        Duration::from_secs(12),
                        fallback_ep.connect(fallback_addr, AETHER_ALPN),
                    )
                    .await
                    .context("regional iroh relay fallback timed out")?
                    .with_context(|| {
                        format!("QUIC relay fallback failed (direct P2P: {direct_err:#})")
                    })?;
                    (conn, fallback_ep)
                }
            }
        } else {
            let mut dial_addr = endpoint_addr;
            if dial_addr.relay_urls().next().is_none() {
                if let Some(custom_url) = self.custom_relays.read().first().cloned() {
                    dial_addr = dial_addr.with_relay_url(custom_url);
                }
            }
            let conn = self
                .endpoint
                .connect(dial_addr, AETHER_ALPN)
                .await
                .context("QUIC connection failed")?;
            (conn, self.endpoint.clone())
        };

        // Verify TLS peer identity matches resolved EndpointId
        let tls_peer_id = conn.remote_id();
        if *tls_peer_id.as_bytes() != host_pubkey {
            conn.close(1u32.into(), b"peer pubkey mismatch");
            anyhow::bail!("TLS peer public key mismatch");
        }

        let (mut ctrl_tx, mut ctrl_rx) = conn.open_bi().await?;
        let _ = ctrl_tx.set_priority(20);
        let normalized_code = normalize_short_code(&short_code)?;

        // 1. Send Hello
        write_control_msg(
            &mut ctrl_tx,
            &ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                viewer_endpoint_id: self.identity.public_bytes(),
                short_code: normalized_code.clone(),
                requested_caps: CAP_DEFAULT_INTERACTIVE,
            },
        )
        .await?;

        // 2. Read Spake2Challenge
        let challenge = read_control_msg(&mut ctrl_rx).await?;
        let pake_msg_b = match challenge {
            ControlMessage::Spake2Challenge {
                host_endpoint_id,
                pake_msg_b,
            } => {
                if host_endpoint_id != host_pubkey {
                    anyhow::bail!("host endpoint_id mismatch in SPAKE2 challenge");
                }
                pake_msg_b
            }
            ControlMessage::AuthResult {
                accepted: false,
                reason,
                ..
            } => {
                anyhow::bail!("host rejected handshake: {}", reason.unwrap_or_default());
            }
            other => anyhow::bail!("unexpected handshake message: {other:?}"),
        };

        // 3. Complete Viewer SPAKE2+ exchange
        let viewer_pake = ViewerPakeHandshake::initiate(
            passcode,
            &self.identity.public_bytes(),
            &host_pubkey,
            &normalized_code,
        )?;
        let (pake_msg_a, client_confirm_mac, verifier) =
            viewer_pake.complete_challenge(&pake_msg_b)?;

        write_control_msg(
            &mut ctrl_tx,
            &ControlMessage::Spake2Response {
                pake_msg_a,
                client_confirm_mac,
            },
        )
        .await?;

        // 4. Read AuthResult & verify host confirmation MAC
        let auth_res = read_control_msg(&mut ctrl_rx).await?;
        match auth_res {
            ControlMessage::AuthResult {
                accepted: true,
                server_confirm_mac,
                granted_caps,
                desktop_width,
                desktop_height,
                monitor_count,
                ..
            } => {
                let _audit_key = verifier
                    .verify_host_mac(&server_confirm_mac)
                    .context("host confirmation MAC verification failed")?;

                if let Some(rec) = cache_candidate {
                    self.peer_store.remember(rec);
                }

                // Open dedicated highest-priority unidirectional stream for low-latency peripheral input
                let input_tx = conn.open_uni().await?;
                let _ = input_tx.set_priority(30);

                Ok(ViewerSession {
                    conn,
                    ctrl_tx,
                    ctrl_rx,
                    input_tx,
                    granted_caps,
                    desktop_width,
                    desktop_height,
                    monitor_count,
                    _keepalive_endpoint: keepalive_endpoint,
                })
            }
            ControlMessage::AuthResult {
                accepted: false,
                reason,
                ..
            } => {
                anyhow::bail!(
                    "authentication rejected: {}",
                    reason.unwrap_or_else(|| "invalid passcode".into())
                );
            }
            other => anyhow::bail!("unexpected auth response: {other:?}"),
        }
    }

    /// Accepts and authenticates the next incoming Viewer connection on the Host.
    pub async fn accept_host_session(
        &self,
        active_passcode: Arc<RwLock<String>>,
        desktop_width: u32,
        desktop_height: u32,
        monitor_count: u8,
    ) -> anyhow::Result<Option<HostSession>> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Ok(None);
        };
        let conn = incoming.await.context("incoming QUIC handshake failed")?;
        let remote_pubkey: [u8; 32] = *conn.remote_id().as_bytes();

        let (mut ctrl_tx, mut ctrl_rx) = conn.accept_bi().await?;
        let _ = ctrl_tx.set_priority(20);
        let hello = read_control_msg(&mut ctrl_rx).await?;

        let (viewer_endpoint_id, short_code, requested_caps) = match hello {
            ControlMessage::Hello {
                protocol_version,
                viewer_endpoint_id,
                short_code,
                requested_caps,
            } => {
                if protocol_version != PROTOCOL_VERSION || viewer_endpoint_id != remote_pubkey {
                    send_auth_rejection_and_flush(
                        &conn,
                        &mut ctrl_tx,
                        "protocol version or TLS identity mismatch",
                    )
                    .await;
                    anyhow::bail!("viewer identity or protocol mismatch");
                }
                (viewer_endpoint_id, short_code, requested_caps)
            }
            _ => anyhow::bail!("expected Hello message on BiStream #0"),
        };

        let pass_snapshot = active_passcode.read().clone();
        let host_pake = HostPakeHandshake::start_challenge(
            &pass_snapshot,
            &viewer_endpoint_id,
            &self.identity.public_bytes(),
            &short_code,
        )?;

        write_control_msg(
            &mut ctrl_tx,
            &ControlMessage::Spake2Challenge {
                host_endpoint_id: self.identity.public_bytes(),
                pake_msg_b: host_pake.outbound_msg_b.clone(),
            },
        )
        .await?;

        let resp = read_control_msg(&mut ctrl_rx).await?;
        let (pake_msg_a, client_confirm_mac) = match resp {
            ControlMessage::Spake2Response {
                pake_msg_a,
                client_confirm_mac,
            } => (pake_msg_a, client_confirm_mac),
            _ => anyhow::bail!("expected Spake2Response from viewer"),
        };

        match host_pake.verify_viewer_response(&pake_msg_a, &client_confirm_mac) {
            Ok((server_confirm_mac, _audit_key)) => {
                let granted_caps = requested_caps & CAP_DEFAULT_INTERACTIVE;
                write_control_msg(
                    &mut ctrl_tx,
                    &ControlMessage::AuthResult {
                        accepted: true,
                        server_confirm_mac,
                        granted_caps,
                        desktop_width,
                        desktop_height,
                        monitor_count,
                        reason: None,
                    },
                )
                .await?;

                let viewer_id = conn.remote_id();
                Ok(Some(HostSession {
                    conn,
                    ctrl_tx,
                    ctrl_rx,
                    viewer_id,
                    granted_caps,
                }))
            }
            Err(err) => {
                send_auth_rejection_and_flush(
                    &conn,
                    &mut ctrl_tx,
                    "invalid 6-digit verification code",
                )
                .await;
                Err(err.into())
            }
        }
    }
}

async fn send_auth_rejection_and_flush(conn: &Connection, ctrl_tx: &mut SendStream, reason: &str) {
    let _ = write_control_msg(
        ctrl_tx,
        &ControlMessage::AuthResult {
            accepted: false,
            server_confirm_mac: [0u8; 32],
            granted_caps: 0,
            desktop_width: 0,
            desktop_height: 0,
            monitor_count: 0,
            reason: Some(reason.to_string()),
        },
    )
    .await;
    let _ = ctrl_tx.finish();
    // Wait briefly for the viewer to receive/ack AuthResult so APPLICATION_CLOSE doesn't truncate it.
    let _ = tokio::time::timeout(Duration::from_millis(500), ctrl_tx.stopped()).await;
    conn.close(2u32.into(), reason.as_bytes());
}

pub struct ViewerSession {
    pub conn: Connection,
    pub ctrl_tx: SendStream,
    pub ctrl_rx: RecvStream,
    pub input_tx: SendStream,
    pub granted_caps: u32,
    pub desktop_width: u32,
    pub desktop_height: u32,
    pub monitor_count: u8,
    _keepalive_endpoint: Endpoint,
}

impl ViewerSession {
    pub async fn send_control(&mut self, msg: &ControlMessage) -> anyhow::Result<()> {
        write_control_msg(&mut self.ctrl_tx, msg).await
    }

    pub async fn recv_control(&mut self) -> anyhow::Result<ControlMessage> {
        read_control_msg(&mut self.ctrl_rx).await
    }

    pub async fn send_input(&mut self, ev: &InputEvent) -> anyhow::Result<()> {
        let bytes = ev.encode_framed()?;
        self.input_tx.write_all(&bytes).await?;
        Ok(())
    }

    pub async fn next_datagram(conn: &Connection) -> anyhow::Result<IncomingDatagram> {
        let raw = conn.read_datagram().await?;
        if raw.is_empty() {
            return Ok(IncomingDatagram::Other(raw));
        }
        match raw[0] {
            PACKET_TYPE_VIDEO => Ok(IncomingDatagram::VideoShard(raw)),
            PACKET_TYPE_CURSOR_POS => {
                let pos = CursorPosDatagram::from_bytes(&raw)?;
                Ok(IncomingDatagram::CursorPos(pos))
            }
            PACKET_TYPE_URGENT_INPUT => {
                let urgent = SequencedInputFrame::decode_urgent_datagram(&raw)?;
                Ok(IncomingDatagram::UrgentInput(urgent))
            }
            _ => Ok(IncomingDatagram::Other(raw)),
        }
    }
}

pub struct HostSession {
    pub conn: Connection,
    pub ctrl_tx: SendStream,
    pub ctrl_rx: RecvStream,
    pub viewer_id: EndpointId,
    pub granted_caps: u32,
}

impl HostSession {
    pub fn max_datagram_size(&self) -> usize {
        self.conn.max_datagram_size().unwrap_or(1200)
    }

    pub fn send_datagram(&self, payload: Bytes) -> anyhow::Result<()> {
        self.conn.send_datagram(payload)?;
        Ok(())
    }

    pub async fn send_control(&mut self, msg: &ControlMessage) -> anyhow::Result<()> {
        write_control_msg(&mut self.ctrl_tx, msg).await
    }

    pub async fn recv_control(ctrl_rx: &mut RecvStream) -> anyhow::Result<ControlMessage> {
        read_control_msg(ctrl_rx).await
    }

    pub async fn recv_input(input_rx: &mut RecvStream) -> anyhow::Result<InputEvent> {
        Ok(Self::recv_sequenced_input(input_rx).await?.event)
    }

    pub async fn recv_sequenced_input(
        input_rx: &mut RecvStream,
    ) -> anyhow::Result<SequencedInputFrame> {
        let mut hdr_buf = [0u8; 2];
        input_rx
            .read_exact(&mut hdr_buf)
            .await
            .context("input stream closed")?;
        let first_u16 = u16::from_be_bytes(hdr_buf);
        if first_u16 == SEQUENCED_INPUT_STREAM_MAGIC {
            let mut seq_len = [0u8; 6];
            input_rx.read_exact(&mut seq_len).await?;
            let seq = u32::from_be_bytes([seq_len[0], seq_len[1], seq_len[2], seq_len[3]]);
            let len = usize::from(u16::from_be_bytes([seq_len[4], seq_len[5]]));
            let mut payload = vec![0u8; len];
            input_rx.read_exact(&mut payload).await?;
            let event = InputEvent::decode_payload(&payload)?;
            Ok(SequencedInputFrame {
                seq,
                prev_edge_seq: 0,
                event,
            })
        } else {
            let len = usize::from(first_u16);
            let mut payload = vec![0u8; len];
            input_rx.read_exact(&mut payload).await?;
            let event = InputEvent::decode_payload(&payload)?;
            Ok(SequencedInputFrame {
                seq: 0,
                prev_edge_seq: 0,
                event,
            })
        }
    }
}

pub async fn write_file_frame(tx: &mut SendStream, msg: &FileTransferFrame) -> anyhow::Result<()> {
    let framed = msg.encode_framed()?;
    tx.write_all(&framed).await?;
    Ok(())
}

pub async fn read_file_frame(rx: &mut RecvStream) -> anyhow::Result<FileTransferFrame> {
    let mut len_buf = [0u8; 4];
    rx.read_exact(&mut len_buf)
        .await
        .context("file transfer stream closed")?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len > FileTransferFrame::MAX_FRAME_LEN {
        anyhow::bail!("file frame length {frame_len} exceeds safety limit");
    }
    let mut payload = vec![0u8; frame_len];
    rx.read_exact(&mut payload).await?;
    Ok(FileTransferFrame::decode_payload(&payload)?)
}

/// Sends peripheral input over two paths. Every event goes on the reliable UniStream with a
/// sequence number; button and key edges are also sent as an unreliable QUIC datagram so they reach
/// the Host without waiting behind stream retransmissions. The Host's `InputOrderer` runs each
/// edge once, in the original order, and drops mouse moves the early edge has overtaken.
pub struct DualPathInputSender {
    conn: Connection,
    stream: SendStream,
    next_seq: u32,
    last_edge_seq: u32,
}

impl DualPathInputSender {
    pub fn new(conn: Connection, stream: SendStream) -> Self {
        Self {
            conn,
            stream,
            next_seq: 1,
            last_edge_seq: 0,
        }
    }

    pub async fn send(&mut self, event: InputEvent) -> anyhow::Result<()> {
        let frame = SequencedInputFrame {
            seq: self.next_seq,
            prev_edge_seq: self.last_edge_seq,
            event,
        };
        // Sequence 0 is reserved for legacy unsequenced frames.
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        if frame.event.is_urgent_edge() {
            self.last_edge_seq = frame.seq;
            if let Ok(dgram) = frame.encode_urgent_datagram() {
                let _ = self.conn.send_datagram(dgram);
            }
        }
        let framed = frame.encode_stream()?;
        if let Err(first_err) = self.stream.write_all(&framed).await {
            if self.conn.close_reason().is_some() {
                return Err(first_err.into());
            }
            tracing::warn!("input stream write failed ({first_err}); reopening input UniStream");
            let mut replacement = self.conn.open_uni().await?;
            let _ = replacement.set_priority(30);
            replacement.write_all(&framed).await?;
            self.stream = replacement;
        }
        Ok(())
    }
}

/// Uploads one local file to the peer over a new low-priority BiStream.
///
/// The file is hashed with BLAKE3 first, offered to the peer, then streamed in
/// `FILE_CHUNK_BYTES` chunks. `on_progress(sent, total)` is called after each chunk.
/// Returns the file name the peer saved it under.
pub async fn send_file(
    conn: &Connection,
    path: &Path,
    mut on_progress: impl FnMut(u64, u64) + Send,
) -> anyhow::Result<String> {
    use tokio::io::AsyncReadExt;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
        .context("file has no valid UTF-8 name")?;
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("cannot read {file_name}"))?;
    if !meta.is_file() {
        anyhow::bail!("{file_name} is not a regular file");
    }
    let file_size = meta.len();
    if file_size > MAX_FILE_TRANSFER_BYTES {
        anyhow::bail!("{file_name} exceeds the {} GiB transfer limit", MAX_FILE_TRANSFER_BYTES >> 30);
    }

    let hash_path = path.to_path_buf();
    let blake3_hash = tokio::task::spawn_blocking(move || -> std::io::Result<[u8; 32]> {
        let mut hasher = blake3::Hasher::new();
        let mut f = std::fs::File::open(&hash_path)?;
        std::io::copy(&mut f, &mut hasher)?;
        Ok(*hasher.finalize().as_bytes())
    })
    .await??;

    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open file transfer stream")?;
    // Keep bulk file data behind control, input and reliable video streams.
    let _ = tx.set_priority(-10);

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Offer {
            file_name: file_name.clone(),
            file_size,
            blake3_hash,
        },
    )
    .await?;

    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        FileTransferFrame::Accept {
            accepted: false,
            reason,
        } => anyhow::bail!(
            "peer declined {file_name}: {}",
            reason.unwrap_or_else(|| "no reason given".into())
        ),
        _ => anyhow::bail!("unexpected reply to file offer"),
    }

    let mut file = tokio::fs::File::open(path).await?;
    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    let mut sent = 0u64;
    on_progress(0, file_size);
    while sent < file_size {
        let want = (file_size - sent).min(FILE_CHUNK_BYTES as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            anyhow::bail!("{file_name} shrank while it was being sent");
        }
        write_file_frame(
            &mut tx,
            &FileTransferFrame::Chunk {
                data: buf[..n].to_vec(),
            },
        )
        .await?;
        sent += n as u64;
        on_progress(sent, file_size);
    }
    let _ = tx.finish();

    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Complete {
            ok: true,
            saved_name,
            ..
        } => Ok(saved_name),
        FileTransferFrame::Complete { error, .. } => anyhow::bail!(
            "peer failed to save {file_name}: {}",
            error.unwrap_or_else(|| "unknown error".into())
        ),
        _ => anyhow::bail!("unexpected reply after file data"),
    }
}

/// Uploads files from `queue` to the peer one at a time and reports short status lines
/// (progress in whole percent, success, or failure) through `on_status`.
pub async fn run_file_upload_queue(
    conn: Connection,
    mut queue: tokio::sync::mpsc::UnboundedReceiver<PathBuf>,
    allowed: bool,
    mut on_status: impl FnMut(String) + Send + 'static,
) {
    while let Some(path) = queue.recv().await {
        let label = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        if !allowed {
            on_status(format!("File transfer not permitted by host ({label})"));
            continue;
        }
        let mut last_pct = u64::MAX;
        let result = send_file(&conn, &path, |sent, total| {
            let pct = if total == 0 { 100 } else { sent * 100 / total };
            if pct != last_pct {
                last_pct = pct;
                on_status(format!("Uploading {label} {pct}%"));
            }
        })
        .await;
        match result {
            Ok(saved_name) => on_status(format!("Sent {label} (saved as {saved_name})")),
            Err(err) => {
                tracing::warn!("file upload failed: {err:#}");
                on_status(format!("Upload of {label} failed: {err}"));
            }
        }
        if conn.close_reason().is_some() {
            break;
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReceivedFile {
    pub saved_path: PathBuf,
    pub bytes: u64,
}

/// Handles one incoming file-transfer BiStream opened by the peer.
///
/// The offered name is sanitized, data is written to a `.aetherpart` file in `dest_dir`, and the
/// BLAKE3 hash is checked before the file is renamed to a name that never overwrites an existing file.
/// When `allowed` is false the offer is declined.
pub async fn receive_file(
    mut tx: SendStream,
    mut rx: RecvStream,
    dest_dir: &Path,
    allowed: bool,
) -> anyhow::Result<ReceivedFile> {
    use tokio::io::AsyncWriteExt;

    let FileTransferFrame::Offer {
        file_name,
        file_size,
        blake3_hash,
    } = read_file_frame(&mut rx).await?
    else {
        anyhow::bail!("expected a file Offer as the first frame");
    };

    if !allowed {
        decline_file(&mut tx, "file transfer is not permitted for this session").await;
        anyhow::bail!("declined file {file_name}: capability not granted");
    }
    let Some(safe_name) = sanitize_filename(&file_name) else {
        decline_file(&mut tx, "invalid file name").await;
        anyhow::bail!("declined file with invalid name {file_name:?}");
    };
    if file_size > MAX_FILE_TRANSFER_BYTES {
        decline_file(&mut tx, "file exceeds the transfer size limit").await;
        anyhow::bail!("declined {safe_name}: {file_size} bytes exceeds limit");
    }
    if let Err(err) = tokio::fs::create_dir_all(dest_dir).await {
        decline_file(&mut tx, "receiver cannot create its download folder").await;
        return Err(err).context("failed to create download folder");
    }
    let (part_path, mut part_file) =
        match create_unique_file(dest_dir, &format!("{safe_name}.aetherpart")).await {
            Ok(pair) => pair,
            Err(err) => {
                decline_file(&mut tx, "receiver cannot create the file").await;
                return Err(err);
            }
        };

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;

    let mut hasher = blake3::Hasher::new();
    let mut received = 0u64;
    let transfer: anyhow::Result<()> = async {
        while received < file_size {
            match read_file_frame(&mut rx).await? {
                FileTransferFrame::Chunk { data } => {
                    let len = data.len() as u64;
                    if len == 0 || received + len > file_size {
                        anyhow::bail!("chunk exceeds the announced file size");
                    }
                    hasher.update(&data);
                    part_file.write_all(&data).await?;
                    received += len;
                }
                _ => anyhow::bail!("unexpected frame during file data"),
            }
        }
        part_file.flush().await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    drop(part_file);

    let outcome: anyhow::Result<PathBuf> = match transfer {
        Err(err) => Err(err),
        Ok(()) if *hasher.finalize().as_bytes() != blake3_hash => {
            Err(anyhow::anyhow!("BLAKE3 hash mismatch"))
        }
        Ok(()) => async {
            // Reserve the final name with create_new, then replace the empty placeholder.
            let (final_path, placeholder) = create_unique_file(dest_dir, &safe_name).await?;
            drop(placeholder);
            tokio::fs::rename(&part_path, &final_path).await?;
            Ok::<PathBuf, anyhow::Error>(final_path)
        }
        .await,
    };

    match outcome {
        Ok(final_path) => {
            let saved_name = final_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let _ = write_file_frame(
                &mut tx,
                &FileTransferFrame::Complete {
                    ok: true,
                    saved_name,
                    error: None,
                },
            )
            .await;
            let _ = tx.finish();
            Ok(ReceivedFile {
                saved_path: final_path,
                bytes: received,
            })
        }
        Err(err) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            let _ = write_file_frame(
                &mut tx,
                &FileTransferFrame::Complete {
                    ok: false,
                    saved_name: String::new(),
                    error: Some(format!("{err:#}")),
                },
            )
            .await;
            let _ = tx.finish();
            Err(err.context(format!("receiving {safe_name} failed")))
        }
    }
}

async fn decline_file(tx: &mut SendStream, reason: &str) {
    let _ = write_file_frame(
        tx,
        &FileTransferFrame::Accept {
            accepted: false,
            reason: Some(reason.to_string()),
        },
    )
    .await;
    let _ = tx.finish();
}

/// Creates `dir/file_name`, or `dir/stem (N).ext` if that name is taken, without overwriting anything.
async fn create_unique_file(
    dir: &Path,
    file_name: &str,
) -> anyhow::Result<(PathBuf, tokio::fs::File)> {
    let (stem, ext) = match file_name.rfind('.') {
        Some(idx) if idx > 0 => (&file_name[..idx], &file_name[idx + 1..]),
        _ => (file_name, ""),
    };
    for attempt in 0..1000u32 {
        let candidate = match (attempt, ext.is_empty()) {
            (0, _) => file_name.to_string(),
            (n, true) => format!("{stem} ({n})"),
            (n, false) => format!("{stem} ({n}).{ext}"),
        };
        let path = dir.join(&candidate);
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
        {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    anyhow::bail!("no free file name for {file_name} in {}", dir.display())
}

pub async fn write_control_msg(tx: &mut SendStream, msg: &ControlMessage) -> anyhow::Result<()> {
    let framed = msg.encode_framed()?;
    tx.write_all(&framed).await?;
    Ok(())
}

pub async fn read_control_msg(rx: &mut RecvStream) -> anyhow::Result<ControlMessage> {
    let mut len_buf = [0u8; 4];
    rx.read_exact(&mut len_buf)
        .await
        .context("control stream closed")?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len > ControlMessage::MAX_FRAME_LEN {
        anyhow::bail!("control frame length {frame_len} exceeds safety limit");
    }
    let mut payload = vec![0u8; frame_len];
    rx.read_exact(&mut payload).await?;
    Ok(ControlMessage::decode_payload(&payload)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::derive_short_code_from_pubkey;

    #[test]
    fn test_filter_advertisable_addrs_strips_clash_fake_ip_and_link_local() {
        let raw: Vec<SocketAddr> = vec![
            "127.0.0.1:64470".parse().unwrap(),
            "169.254.12.34:64470".parse().unwrap(),
            "198.18.0.1:64470".parse().unwrap(),
            "198.19.255.2:64470".parse().unwrap(),
            "192.168.78.99:64470".parse().unwrap(),
            "[fe80::1]:64470".parse().unwrap(),
        ];
        let filtered = filter_advertisable_addrs(raw);
        assert_eq!(filtered, vec!["192.168.78.99:64470".parse().unwrap()]);

        // When only loopback is present (e.g. offline localhost test), keep loopback as fallback
        let only_lo: Vec<SocketAddr> = vec!["127.0.0.1:9001".parse().unwrap()];
        assert_eq!(filter_advertisable_addrs(only_lo.clone()), only_lo);

        // Private RFC1918 LAN IPv4 must sort ahead of public IPv4 and IPv6
        let mixed: Vec<SocketAddr> = vec![
            "[2408:8207:100::1]:5000".parse().unwrap(),
            "203.0.113.10:5000".parse().unwrap(),
            "192.168.1.50:5000".parse().unwrap(),
            "10.0.0.8:5000".parse().unwrap(),
        ];
        assert_eq!(
            filter_advertisable_addrs(mixed),
            vec![
                "192.168.1.50:5000".parse().unwrap(),
                "10.0.0.8:5000".parse().unwrap(),
                "203.0.113.10:5000".parse().unwrap(),
                "[2408:8207:100::1]:5000".parse().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn test_create_unique_file_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("aether_unique_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (first, _) = create_unique_file(&dir, "report.txt").await.unwrap();
        let (second, _) = create_unique_file(&dir, "report.txt").await.unwrap();
        let (third, _) = create_unique_file(&dir, "README").await.unwrap();
        let (fourth, _) = create_unique_file(&dir, "README").await.unwrap();
        let name = |p: &PathBuf| p.file_name().unwrap().to_str().unwrap().to_string();
        assert_eq!(name(&first), "report.txt");
        assert_eq!(name(&second), "report (1).txt");
        assert_eq!(name(&third), "README");
        assert_eq!(name(&fourth), "README (1)");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_known_peer_store_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "aether_known_peers_test_{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let store = KnownPeerStore::with_path(tmp.clone());
        let code = derive_short_code_from_pubkey(&[0x55; 32], 0);
        let rec = KnownPeerRecord {
            short_code: code.clone(),
            node_id_hex: hex::encode([0x55; 32]),
            home_relay_url: Some("https://relay.example.org".into()),
            direct_addrs: vec!["192.168.1.20:54321".parse().unwrap()],
            updated_at_unix: 1_700_000_000,
        };
        store.remember(rec.clone());
        let formatted_query = aether_proto::format_short_code_pretty(&code);
        assert_eq!(store.lookup(&formatted_query), Some(rec));
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_regional_iroh_relays_cover_all_four_regions() {
        let urls: Vec<String> = default_prod_relays()
            .into_iter()
            .map(|c| c.url.as_str().trim_end_matches('/').to_string())
            .collect();
        for expected in [
            "https://use1-1.relay.n0.iroh.link.",
            "https://usw1-1.relay.n0.iroh.link.",
            "https://euc1-1.relay.n0.iroh.link.",
            "https://aps1-1.relay.n0.iroh.link.",
        ] {
            assert!(
                urls.iter().any(|u| u == expected),
                "missing regional relay {expected} in {urls:?}"
            );
        }
    }

    async fn wait_for_bound_addrs(node: &AetherNode) {
        for _ in 0..40 {
            if !filter_advertisable_addrs(node.endpoint().addr().ip_addrs().copied()).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    #[tokio::test]
    async fn test_direct_p2p_wrong_passcode_surfaces_auth_rejection() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id)
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let ticket = host.export_direct_ticket();
        let pass = Arc::new(RwLock::new("123456".to_string()));
        let host_task = {
            let host = host.clone();
            let pass = pass.clone();
            tokio::spawn(async move { host.accept_host_session(pass, 1920, 1080, 1).await })
        };

        let err = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "000000"),
        )
        .await
        .expect("viewer connect timed out")
        .err()
        .expect("wrong passcode should be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("invalid 6-digit verification code"),
            "expected explicit rejection reason, got: {msg}"
        );
        let host_res = host_task.await.unwrap();
        assert!(host_res.is_err());
    }

    #[tokio::test]
    async fn test_direct_p2p_reconnect_with_same_passcode_succeeds() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id)
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let ticket = host.export_direct_ticket();
        let pass = Arc::new(RwLock::new("654321".to_string()));
        let host_task = {
            let host = host.clone();
            let pass = pass.clone();
            tokio::spawn(async move {
                for _ in 0..2 {
                    let hs = host
                        .accept_host_session(pass.clone(), 1920, 1080, 1)
                        .await
                        .unwrap()
                        .unwrap();
                    let _ = hs.conn.closed().await;
                }
            })
        };

        let s1 = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "654321"),
        )
        .await
        .expect("first connect timed out")
        .expect("first connect should succeed");
        assert_eq!(s1.desktop_width, 1920);
        s1.conn.close(0u32.into(), b"bye");
        drop(s1);

        let s2 = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "654321"),
        )
        .await
        .expect("second connect timed out")
        .expect("immediate reconnect with same passcode should succeed");
        assert_eq!(s2.desktop_width, 1920);
        s2.conn.close(0u32.into(), b"bye");
        drop(s2);

        tokio::time::timeout(Duration::from_secs(5), host_task)
            .await
            .expect("host task timed out")
            .unwrap();
    }
}
