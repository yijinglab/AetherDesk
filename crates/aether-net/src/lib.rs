use aether_crypto::{DeviceIdentity, HostPakeHandshake, ViewerPakeHandshake};
use aether_proto::{
    normalize_short_code, ControlMessage, CursorPosDatagram, InputEvent, SignedNodeLease,
    AETHER_ALPN, CAP_DEFAULT_INTERACTIVE, PACKET_TYPE_CURSOR_POS, PACKET_TYPE_VIDEO,
    PROTOCOL_VERSION,
};
use aether_signal::SignalClient;
use anyhow::Context;
use bytes::Bytes;
use iroh::{
    endpoint::{presets, Connection, RecvStream, SendStream},
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey,
};
use parking_lot::RwLock;
use std::{
    net::SocketAddr,
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

/// Parsed incoming unreliable datagram multiplexed over the QUIC connection.
pub enum IncomingDatagram {
    VideoShard(Bytes),
    CursorPos(CursorPosDatagram),
    Other(Bytes),
}

/// High-level P2P node managing iroh QUIC endpoint, short-code lease heartbeats, and direct tickets.
#[derive(Clone)]
pub struct AetherNode {
    identity: Arc<DeviceIdentity>,
    endpoint: Endpoint,
    signal_client: Arc<RwLock<Option<SignalClient>>>,
}

impl AetherNode {
    pub async fn bind(
        identity: Arc<DeviceIdentity>,
        signal_server_url: Option<String>,
        custom_relay_url: Option<String>,
    ) -> anyhow::Result<Self> {
        let secret_key = SecretKey::from_bytes(&identity.secret_bytes());
        let mut builder = Endpoint::builder(presets::N0)
            .secret_key(secret_key)
            .alpns(vec![AETHER_ALPN.to_vec()]);

        if let Some(relay_str) = &custom_relay_url {
            let relay_url = RelayUrl::from_str(relay_str)
                .with_context(|| format!("invalid custom relay URL: {relay_str}"))?;
            let relay_map = RelayMap::from(relay_url);
            builder = builder.relay_mode(RelayMode::Custom(relay_map));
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
        };

        node.spawn_lease_heartbeat_loop();

        Ok(node)
    }

    pub fn set_signal_server_url(&self, signal_server_url: Option<String>) -> anyhow::Result<()> {
        let next = match signal_server_url {
            Some(url) if !url.trim().is_empty() => Some(SignalClient::new(url)?),
            _ => None,
        };
        *self.signal_client.write() = next;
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
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("code", self.identity.short_code());
            if let Some(relay) = addr.relay_urls().next() {
                pairs.append_pair("relay", relay.as_str());
            }
            for sock in addr.ip_addrs() {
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
        let direct_addrs: Vec<SocketAddr> = addr.ip_addrs().copied().collect();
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
        let (endpoint_addr, short_code) = if trimmed.starts_with("aether://") {
            Self::parse_direct_ticket(trimmed)?
        } else {
            let sig_client = self
                .signal_client
                .read()
                .clone()
                .context("no signal server configured to resolve 9-digit short code; use an aether:// ticket or configure --signal-url")?;
            let lease = sig_client.resolve(trimmed).await?;
            let pk_bytes: [u8; 32] = hex::decode(&lease.node_id_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid 32-byte node_id in lease"))?;
            let ep_id = EndpointId::from_bytes(&pk_bytes)?;
            let mut ep_addr = EndpointAddr::new(ep_id);
            if let Some(relay_str) = &lease.home_relay_url {
                if let Ok(relay_url) = RelayUrl::from_str(relay_str) {
                    ep_addr = ep_addr.with_relay_url(relay_url);
                }
            }
            for sock in lease.direct_addrs {
                ep_addr = ep_addr.with_ip_addr(sock);
            }
            (ep_addr, lease.short_code)
        };

        let host_pubkey: [u8; 32] = *endpoint_addr.id.as_bytes();
        let conn = self
            .endpoint
            .connect(endpoint_addr, AETHER_ALPN)
            .await
            .context("QUIC connection failed")?;

        // Verify TLS peer identity matches resolved EndpointId
        let tls_peer_id = conn.remote_id();
        if *tls_peer_id.as_bytes() != host_pubkey {
            conn.close(1u32.into(), b"peer pubkey mismatch");
            anyhow::bail!("TLS peer public key mismatch");
        }

        let (mut ctrl_tx, mut ctrl_rx) = conn.open_bi().await?;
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

                // Open dedicated unidirectional stream for low-latency peripheral input
                let input_tx = conn.open_uni().await?;

                Ok(ViewerSession {
                    conn,
                    ctrl_tx,
                    ctrl_rx,
                    input_tx,
                    granted_caps,
                    desktop_width,
                    desktop_height,
                    monitor_count,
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
        let hello = read_control_msg(&mut ctrl_rx).await?;

        let (viewer_endpoint_id, short_code, requested_caps) = match hello {
            ControlMessage::Hello {
                protocol_version,
                viewer_endpoint_id,
                short_code,
                requested_caps,
            } => {
                if protocol_version != PROTOCOL_VERSION || viewer_endpoint_id != remote_pubkey {
                    let _ = write_control_msg(
                        &mut ctrl_tx,
                        &ControlMessage::AuthResult {
                            accepted: false,
                            server_confirm_mac: [0u8; 32],
                            granted_caps: 0,
                            desktop_width: 0,
                            desktop_height: 0,
                            monitor_count: 0,
                            reason: Some("protocol version or TLS identity mismatch".into()),
                        },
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
                let _ = write_control_msg(
                    &mut ctrl_tx,
                    &ControlMessage::AuthResult {
                        accepted: false,
                        server_confirm_mac: [0u8; 32],
                        granted_caps: 0,
                        desktop_width: 0,
                        desktop_height: 0,
                        monitor_count: 0,
                        reason: Some("invalid 6-digit verification code".into()),
                    },
                )
                .await;
                Err(err.into())
            }
        }
    }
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
        let mut len_buf = [0u8; 2];
        input_rx
            .read_exact(&mut len_buf)
            .await
            .context("input stream closed")?;
        let len = usize::from(u16::from_be_bytes(len_buf));
        let mut payload = vec![0u8; len];
        input_rx.read_exact(&mut payload).await?;
        Ok(InputEvent::decode_payload(&payload)?)
    }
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
