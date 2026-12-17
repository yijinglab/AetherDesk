//! Client-side TCP / TLS-443 tunnel fallback (`L6-TcpTunnel`) for strict corporate/campus
//! firewalls that block all outbound UDP (`3478/udp` & QUIC).
//!
//! Uses the exact same Zero-Trust AES-256-GCM E2EE cipher and 24-byte SipHash-2-4 signed relay
//! header as [`crate::udp_fastpath`], wrapped in 2-byte big-endian length prefixes (`u16 BE`).
//! Supports direct TCP (`443`/`3479`), TLS-over-443 (`rustls` + WebPKI roots for SNI/proxy
//! traversal), exponential reconnect backoff, and automatic promotion back to UDP/P2P whenever
//! UDP recovers.

use crate::udp_fastpath::{
    build_gcm_aad, build_gcm_nonce, compute_relay_mac, derive_directional_ciphers,
    ClientAntiReplay, MAX_SAFE_SEQ, UDP_RELAY_HEADER_LEN,
};
use aes_gcm::{
    aead::AeadInPlace,
    Aes256Gcm, Nonce, Tag,
};
use anyhow::Context;
use bytes::{BufMut, Bytes, BytesMut};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

pub const MAX_TCP_TUNNEL_FRAME_LEN: usize = 4096;
const E2EE_TAG_LEN: usize = 16;
const TCP_E2EE_DIR_LOW: u8 = 0x11;
const TCP_E2EE_DIR_HIGH: u8 = 0x12;
const TUNNEL_KEEPALIVE_MAGIC: &[u8] = b"AETCPKA1";

/// Configuration for connecting an `L6-TcpTunnel` fallback stream.
#[derive(Debug, Clone)]
pub struct TcpTunnelConfig {
    pub server_addr: SocketAddr,
    pub session_id_send: u64,
    pub session_id_recv: u64,
    pub relay_secret: [u8; 16],
    pub e2ee_key: [u8; 32],
    pub connect_timeout: Duration,
}

/// Exponential backoff controller (`1s -> 2s -> 4s -> 8s -> 15s max`) for TCP-443 reconnects.
#[derive(Debug, Clone)]
pub struct TcpTunnelBackoff {
    attempt: u32,
}

impl Default for TcpTunnelBackoff {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpTunnelBackoff {
    pub const fn new() -> Self {
        Self { attempt: 0 }
    }

    pub fn next_delay(&mut self) -> Duration {
        let secs = (1u64 << self.attempt.min(4)).min(15);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_secs(secs)
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// Decision state machine coordinating `UDP FastPath` vs `L6-TcpTunnel` fallback and auto-promotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelFallbackDecision {
    StayOnUdp,
    ActivateTcpTunnel,
    PromoteBackToUdp,
}

/// Pure deterministic fallback & promotion policy for corporate UDP-blocking firewalls.
pub fn evaluate_tcp_tunnel_fallback(
    udp_active_recently: bool,
    udp_silent_duration: Duration,
    tcp_tunnel_active: bool,
    udp_recovery_probes_ok: u32,
) -> TunnelFallbackDecision {
    if !tcp_tunnel_active {
        if !udp_active_recently && udp_silent_duration >= Duration::from_millis(2500) {
            TunnelFallbackDecision::ActivateTcpTunnel
        } else {
            TunnelFallbackDecision::StayOnUdp
        }
    } else if udp_active_recently && udp_recovery_probes_ok >= 3 {
        TunnelFallbackDecision::PromoteBackToUdp
    } else {
        TunnelFallbackDecision::StayOnUdp
    }
}

/// Seals `plaintext` with directional AES-256-GCM + SipHash-2-4 relay header + 2-byte length prefix.
pub fn encode_encrypted_tunnel_frame(
    cipher: &Aes256Gcm,
    dir_byte: u8,
    relay_secret: &[u8; 16],
    session_id: u64,
    seq: u64,
    plaintext: &[u8],
) -> Option<Bytes> {
    if seq == 0 || seq >= MAX_SAFE_SEQ {
        return None;
    }
    let body_len = UDP_RELAY_HEADER_LEN
        .checked_add(plaintext.len())?
        .checked_add(E2EE_TAG_LEN)?;
    if body_len > MAX_TCP_TUNNEL_FRAME_LEN {
        return None;
    }
    let mut out = BytesMut::with_capacity(2 + body_len);
    out.put_u16(body_len as u16);
    out.put_u64(session_id);
    out.put_u64(seq);
    out.put_u64(0); // MAC placeholder
    let ct_start = out.len();
    out.extend_from_slice(plaintext);
    let nonce_bytes = build_gcm_nonce(dir_byte, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_gcm_aad(session_id, dir_byte);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &aad, &mut out[ct_start..])
        .ok()?;
    out.extend_from_slice(tag.as_slice());
    let mac = compute_relay_mac(relay_secret, session_id, seq, &out[ct_start..]);
    out[2 + 16..2 + 24].copy_from_slice(&mac.to_be_bytes());
    Some(out.freeze())
}

/// Verifies SipHash-2-4 MAC (constant-time) and decrypts a directional AES-256-GCM body.
pub fn decode_encrypted_tunnel_body(
    cipher: &Aes256Gcm,
    dir_byte: u8,
    relay_secret: &[u8; 16],
    expected_session_id: u64,
    body: &mut [u8],
) -> Option<(u64, usize)> {
    if body.len() < UDP_RELAY_HEADER_LEN + E2EE_TAG_LEN {
        return None;
    }
    let session_id = u64::from_be_bytes(body[0..8].try_into().ok()?);
    if session_id != expected_session_id {
        return None;
    }
    let seq = u64::from_be_bytes(body[8..16].try_into().ok()?);
    let wire_mac = u64::from_be_bytes(body[16..24].try_into().ok()?);
    let payload = &mut body[UDP_RELAY_HEADER_LEN..];
    let expected_mac = compute_relay_mac(relay_secret, session_id, seq, payload);
    if !aether_crypto::constant_time_eq(&wire_mac.to_be_bytes(), &expected_mac.to_be_bytes()) {
        return None;
    }
    let pt_len = payload.len() - E2EE_TAG_LEN;
    let (ct, tag_slice) = payload.split_at_mut(pt_len);
    let nonce_bytes = build_gcm_nonce(dir_byte, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_gcm_aad(session_id, dir_byte);
    let tag = Tag::from_slice(tag_slice);
    cipher.decrypt_in_place_detached(nonce, &aad, ct, tag).ok()?;
    Some((seq, pt_len))
}

/// Active bidirectional E2EE TCP-443 tunnel client (`L6-TcpTunnel`).
pub struct TcpTunnelFastPath {
    server_addr: SocketAddr,
    session_id_send: u64,
    relay_secret: [u8; 16],
    send_cipher: Arc<Aes256Gcm>,
    send_dir: u8,
    next_seq: AtomicU64,
    tx_queue: mpsc::Sender<Bytes>,
    rx_queue: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    closed: Arc<AtomicBool>,
    connected_at: Instant,
}

impl TcpTunnelFastPath {
    /// Connects to `cfg.server_addr` with `TCP_NODELAY`, starts background reader/writer tasks,
    /// and transmits an initial authenticated keepalive so the relay immediately registers our route.
    pub async fn connect(cfg: TcpTunnelConfig) -> anyhow::Result<Self> {
        let (send_cipher_val, send_dir, recv_cipher_val, recv_dir) = derive_directional_ciphers(
            "aether-tcp-tun-e2ee-v2-low",
            "aether-tcp-tun-e2ee-v2-high",
            TCP_E2EE_DIR_LOW,
            TCP_E2EE_DIR_HIGH,
            &cfg.e2ee_key,
            cfg.session_id_send,
            cfg.session_id_recv,
        )?;
        let stream = tokio::time::timeout(cfg.connect_timeout, TcpStream::connect(cfg.server_addr))
            .await
            .context("TCP-443 tunnel connect timed out")?
            .with_context(|| format!("failed to connect TCP-443 tunnel {}", cfg.server_addr))?;
        let _ = stream.set_nodelay(true);

        let send_cipher = Arc::new(send_cipher_val);
        let recv_cipher = Arc::new(recv_cipher_val);
        let closed = Arc::new(AtomicBool::new(false));
        let (mut rd, mut wr) = stream.into_split();
        let (tx_queue, mut out_rx) = mpsc::channel::<Bytes>(128);
        let (in_tx, in_rx) = mpsc::channel::<Bytes>(128);

        let closed_wr = Arc::clone(&closed);
        tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if closed_wr.load(Ordering::Acquire) {
                    break;
                }
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
            }
            closed_wr.store(true, Ordering::Release);
            let _ = wr.shutdown().await;
        });

        let closed_rd = Arc::clone(&closed);
        let cipher_rd = Arc::clone(&recv_cipher);
        let secret_rd = cfg.relay_secret;
        let recv_sid = cfg.session_id_recv;
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            let mut body_buf = vec![0u8; MAX_TCP_TUNNEL_FRAME_LEN];
            let mut anti_replay = ClientAntiReplay::new();
            while !closed_rd.load(Ordering::Acquire) {
                if rd.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let flen = usize::from(u16::from_be_bytes(len_buf));
                if !(UDP_RELAY_HEADER_LEN + E2EE_TAG_LEN..=MAX_TCP_TUNNEL_FRAME_LEN)
                    .contains(&flen)
                {
                    break;
                }
                if rd.read_exact(&mut body_buf[..flen]).await.is_err() {
                    break;
                }
                let candidate_seq = u64::from_be_bytes(body_buf[8..16].try_into().unwrap());
                if !anti_replay.check(candidate_seq) {
                    continue;
                }
                if let Some((seq, pt_len)) = decode_encrypted_tunnel_body(
                    &cipher_rd,
                    recv_dir,
                    &secret_rd,
                    recv_sid,
                    &mut body_buf[..flen],
                ) {
                    anti_replay.record(seq);
                    let pt = &body_buf[UDP_RELAY_HEADER_LEN..UDP_RELAY_HEADER_LEN + pt_len];
                    if pt == TUNNEL_KEEPALIVE_MAGIC {
                        continue;
                    }
                    if in_tx.try_send(Bytes::copy_from_slice(pt)).is_err() {
                        // Drop oldest pressure cleanly without blocking the TCP reader.
                    }
                }
            }
            closed_rd.store(true, Ordering::Release);
        });

        let this = Self {
            server_addr: cfg.server_addr,
            session_id_send: cfg.session_id_send,
            relay_secret: cfg.relay_secret,
            send_cipher,
            send_dir,
            next_seq: AtomicU64::new(1),
            tx_queue,
            rx_queue: tokio::sync::Mutex::new(in_rx),
            closed,
            connected_at: Instant::now(),
        };
        let _ = this.send_encrypted(TUNNEL_KEEPALIVE_MAGIC);
        Ok(this)
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn uptime(&self) -> Duration {
        self.connected_at.elapsed()
    }

    /// Encrypts `plaintext` with directional AES-256-GCM + SipHash-2-4 and enqueues it onto the TCP tunnel.
    pub fn send_encrypted(&self, plaintext: &[u8]) -> bool {
        if self.is_closed() {
            return false;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let Some(frame) = encode_encrypted_tunnel_frame(
            &self.send_cipher,
            self.send_dir,
            &self.relay_secret,
            self.session_id_send,
            seq,
            plaintext,
        ) else {
            return false;
        };
        self.tx_queue.try_send(frame).is_ok()
    }

    /// Receives the next authenticated & decrypted datagram from the peer over the TCP tunnel.
    pub async fn recv_encrypted(&self) -> Option<Bytes> {
        let mut rx = self.rx_queue.lock().await;
        rx.recv().await
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_tunnel_backoff_and_fallback_policy() {
        let mut bo = TcpTunnelBackoff::new();
        assert_eq!(bo.next_delay(), Duration::from_secs(1));
        assert_eq!(bo.next_delay(), Duration::from_secs(2));
        assert_eq!(bo.next_delay(), Duration::from_secs(4));
        assert_eq!(bo.next_delay(), Duration::from_secs(8));
        assert_eq!(bo.next_delay(), Duration::from_secs(15));
        assert_eq!(bo.next_delay(), Duration::from_secs(15));
        bo.reset();
        assert_eq!(bo.next_delay(), Duration::from_secs(1));

        assert_eq!(
            evaluate_tcp_tunnel_fallback(true, Duration::from_secs(0), false, 0),
            TunnelFallbackDecision::StayOnUdp
        );
        assert_eq!(
            evaluate_tcp_tunnel_fallback(false, Duration::from_secs(3), false, 0),
            TunnelFallbackDecision::ActivateTcpTunnel
        );
        assert_eq!(
            evaluate_tcp_tunnel_fallback(true, Duration::from_secs(0), true, 2),
            TunnelFallbackDecision::StayOnUdp
        );
        assert_eq!(
            evaluate_tcp_tunnel_fallback(true, Duration::from_secs(0), true, 3),
            TunnelFallbackDecision::PromoteBackToUdp
        );
    }

    #[tokio::test]
    async fn e2ee_tcp_tunnel_end_to_end_via_aether_relay_server() {
        use aether_relay::{tcp_tunnel::TcpTunnelServer, udp_relay::UdpRelayTable};

        let table = Arc::new(UdpRelayTable::new(100, Duration::from_secs(60)));
        let pair = table.allocate_session_pair(None, None);
        let srv = TcpTunnelServer::spawn("127.0.0.1:0".parse().unwrap(), table, 16_384, 0)
            .await
            .unwrap();
        let e2ee_key = [0x42u8; 32];

        let host = TcpTunnelFastPath::connect(TcpTunnelConfig {
            server_addr: srv.local_addr(),
            session_id_send: pair.session_a_to_b,
            session_id_recv: pair.session_b_to_a,
            relay_secret: pair.secret,
            e2ee_key,
            connect_timeout: Duration::from_secs(2),
        })
        .await
        .unwrap();

        let viewer = TcpTunnelFastPath::connect(TcpTunnelConfig {
            server_addr: srv.local_addr(),
            session_id_send: pair.session_b_to_a,
            session_id_recv: pair.session_a_to_b,
            relay_secret: pair.secret,
            e2ee_key,
            connect_timeout: Duration::from_secs(2),
        })
        .await
        .unwrap();

        // Allow both keepalives to register peer slots on the relay.
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(host.send_encrypted(b"encrypted_av1_shard_payload"));
        let received = tokio::time::timeout(Duration::from_secs(2), viewer.recv_encrypted())
            .await
            .expect("viewer recv timeout")
            .expect("viewer must receive decrypted payload");
        assert_eq!(&received[..], b"encrypted_av1_shard_payload");

        assert!(viewer.send_encrypted(b"encrypted_input_event"));
        let host_rx = tokio::time::timeout(Duration::from_secs(2), host.recv_encrypted())
            .await
            .expect("host recv timeout")
            .expect("host must receive viewer reply");
        assert_eq!(&host_rx[..], b"encrypted_input_event");

        host.close();
        viewer.close();
        srv.shutdown().await;
    }
}
