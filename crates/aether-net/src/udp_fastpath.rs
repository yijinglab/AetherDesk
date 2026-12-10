//! Client-side ultra-fast raw UDP passthrough data-plane channel (`aether-relay:3478/udp`)
//! with end-to-end BLAKE3-AEAD encryption (Zero-Trust Relay) and multi-node RTT probing.
//!
//! Wire format sent to the relay server:
//! ```text
//! +------------------+------------------+------------------+-----------------------------------+
//! | Session ID (8B)  | Packet Seq (8B)  | SipHash-2-4 (8B) | E2EE Ciphertext + 16B BLAKE3 MAC  |
//! +------------------+------------------+------------------+-----------------------------------+
//! ```
//! - The relay server verifies only the outer 24-byte header using `relay_secret` and blind-forwards
//!   the packet in `< 50 us`.
//! - The inner payload is end-to-end encrypted & authenticated with `e2ee_key` (exchanged over the
//!   already-encrypted QUIC TLS 1.3 control stream) so the relay server can never read desktop
//!   video, audio, or input packets.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use anyhow::{bail, Context};
use bytes::Bytes;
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
    net::{TcpStream, UdpSocket},
};
use url::Url;

pub const UDP_RELAY_HEADER_LEN: usize = 24;
/// Bidirectional NAT & XDP fast-path keepalive punch cadence (`400 ms` = `2.5 pkt/s`).
/// At `2.5 pkt/s`, 64 packets complete in `25.6 s` (`< 35 s` kernel sliding renewal window),
/// guaranteeing in-kernel eBPF/XDP `SESSION_MAP` auto-renewal across arbitrary 0-FPS desktop
/// idle periods even against unupdated `(seq & 63) == 1` relay servers.
pub const UDP_FASTPATH_PUNCH_INTERVAL: Duration = Duration::from_millis(400);
/// Control-plane HTTP `POST /udp/session?id=...` renewal cadence (`20 s`, 3x per 60 s TTL).
pub const UDP_FASTPATH_RENEW_INTERVAL: Duration = Duration::from_secs(20);

/// Generates a fresh 256-bit CSPRNG end-to-end encryption key (never shared with the relay server).
pub fn generate_e2ee_key() -> [u8; 32] {
    use rand::{rngs::OsRng, RngCore};
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}

const E2EE_TAG_LEN: usize = 16;
const MAC_PAYLOAD_PREFIX_LEN: usize = 16;
/// Internal keepalive/punch frame tag (never delivered to upper media layers).
const INTERNAL_PUNCH_TAG: u8 = 0xFE;

/// Session allocation returned by `POST /udp/session` on the relay's HTTP control plane.
#[derive(Debug, Clone)]
pub struct AllocatedUdpSession {
    pub relay_http_base: String,
    pub relay_udp_addr: SocketAddr,
    pub session_a_to_b: u64,
    pub session_b_to_a: u64,
    pub relay_secret: [u8; 16],
    pub ttl_secs: u64,
}

// ---------------------------------------------------------------------------
// Zero-dependency SipHash-2-4 (matches aether-relay::udp_relay bit-for-bit)
// ---------------------------------------------------------------------------

#[inline(always)]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

#[inline]
fn siphash24(k0: u64, k1: u64, msg: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let mut chunks = msg.chunks_exact(8);
    for chunk in &mut chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let rem = chunks.remainder();
    let mut b = ((msg.len() & 0xff) as u64) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= (byte as u64) << (i * 8);
    }

    v3 ^= b;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[inline]
pub fn compute_relay_mac(secret: &[u8; 16], session_id: u64, seq: u64, payload: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(secret[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(secret[8..16].try_into().unwrap());
    let prefix_len = payload.len().min(MAC_PAYLOAD_PREFIX_LEN);
    let mut buf = [0u8; 16 + MAC_PAYLOAD_PREFIX_LEN];
    buf[0..8].copy_from_slice(&session_id.to_be_bytes());
    buf[8..16].copy_from_slice(&seq.to_be_bytes());
    buf[16..16 + prefix_len].copy_from_slice(&payload[..prefix_len]);
    siphash24(k0, k1, &buf[..16 + prefix_len])
}

// ---------------------------------------------------------------------------
// Zero-Trust E2EE (Hardware AES-NI / PCLMULQDQ AES-256-GCM AEAD, single-pass)
// ---------------------------------------------------------------------------

#[inline(always)]
fn build_gcm_nonce(session_id: u64, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let sid_fold = (session_id as u32) ^ ((session_id >> 32) as u32);
    nonce[0..4].copy_from_slice(&sid_fold.to_be_bytes());
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

#[inline]
fn e2ee_seal_into(
    cipher: &Aes256Gcm,
    session_id: u64,
    seq: u64,
    plaintext: &[u8],
    out_cipher_and_tag: &mut [u8],
) -> usize {
    let pt_len = plaintext.len();
    let total = pt_len + E2EE_TAG_LEN;
    debug_assert!(out_cipher_and_tag.len() >= total);
    out_cipher_and_tag[..pt_len].copy_from_slice(plaintext);

    let nonce_bytes = build_gcm_nonce(session_id, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = session_id.to_be_bytes();
    let tag = cipher
        .encrypt_in_place_detached(nonce, &aad, &mut out_cipher_and_tag[..pt_len])
        .expect("AES-256-GCM in-place encrypt failed");
    out_cipher_and_tag[pt_len..total].copy_from_slice(tag.as_slice());
    total
}

#[inline]
fn e2ee_open_in_place(
    cipher: &Aes256Gcm,
    session_id: u64,
    seq: u64,
    cipher_and_tag: &mut [u8],
) -> Option<usize> {
    if cipher_and_tag.len() < E2EE_TAG_LEN {
        return None;
    }
    let pt_len = cipher_and_tag.len() - E2EE_TAG_LEN;
    let (ct, tag_slice) = cipher_and_tag.split_at_mut(pt_len);
    let nonce_bytes = build_gcm_nonce(session_id, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = session_id.to_be_bytes();
    let tag = Tag::from_slice(tag_slice);
    cipher.decrypt_in_place_detached(nonce, &aad, ct, tag).ok()?;
    Some(pt_len)
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 Control-Plane Client + Multi-Node Smart RTT Selection
// ---------------------------------------------------------------------------

async fn http_request_simple(
    relay_http_url: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> anyhow::Result<(u16, String)> {
    let parsed = Url::parse(relay_http_url)
        .with_context(|| format!("invalid relay URL: {relay_http_url}"))?;
    let host = parsed
        .host_str()
        .context("relay URL missing host")?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(3340);
    let addr = format!("{host}:{port}");

    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .with_context(|| format!("connect timeout to relay {addr}"))??;
    let _ = stream.set_nodelay(true);

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Length: 0\r\n"
    );
    if let Some(tok) = bearer_token.filter(|t| !t.is_empty()) {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    tokio::time::timeout(timeout, stream.write_all(req.as_bytes())).await??;
    let mut resp_bytes = Vec::with_capacity(512);
    let _ = tokio::time::timeout(timeout, stream.read_to_end(&mut resp_bytes)).await;
    let resp = String::from_utf8_lossy(&resp_bytes);
    let (head, body) = resp
        .split_once("\r\n\r\n")
        .unwrap_or((resp.as_ref(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, body.to_string()))
}

/// Probes candidate relay URLs concurrently (3 pings each) and returns the URL with the lowest
/// median RTT and an active `udp_relay_port`.
pub async fn select_fastest_relay_node(candidates: &[String]) -> Option<String> {
    if candidates.is_empty() {
        return None;
    }
    if candidates.len() == 1 {
        return Some(candidates[0].clone());
    }
    let mut set = tokio::task::JoinSet::new();
    for url in candidates.iter().cloned() {
        set.spawn(async move {
            let mut rtts = Vec::with_capacity(3);
            for _ in 0..3 {
                let t0 = Instant::now();
                if let Ok((200, _)) =
                    http_request_simple(&url, "GET", "/ping", None, Duration::from_millis(800))
                        .await
                {
                    rtts.push(t0.elapsed());
                }
            }
            if rtts.is_empty() {
                return None;
            }
            rtts.sort_unstable();
            let median = rtts[rtts.len() / 2];
            Some((median, url))
        });
    }
    let mut best: Option<(Duration, String)> = None;
    while let Some(Ok(Some((rtt, url)))) = set.join_next().await {
        if best.as_ref().is_none_or(|(b, _)| rtt < *b) {
            best = Some((rtt, url));
        }
    }
    best.map(|(_, u)| u)
}

/// Allocates a new paired UDP fast-path session on the relay server via `POST /udp/session`.
pub async fn allocate_udp_relay_session(
    relay_http_url: &str,
    bearer_token: Option<&str>,
) -> anyhow::Result<AllocatedUdpSession> {
    let (status, body) = http_request_simple(
        relay_http_url,
        "POST",
        "/udp/session",
        bearer_token,
        Duration::from_secs(2),
    )
    .await?;
    if status != 200 {
        bail!("POST /udp/session returned HTTP {status}: {body}");
    }
    let v: serde_json::Value =
        serde_json::from_str(&body).context("invalid JSON from /udp/session")?;
    let session_a_to_b = v["session_a_to_b"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .context("missing session_a_to_b")?;
    let session_b_to_a = v["session_b_to_a"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .context("missing session_b_to_a")?;
    let secret_hex = v["secret_hex"].as_str().context("missing secret_hex")?;
    let secret_vec = hex::decode(secret_hex).context("invalid secret_hex")?;
    let relay_secret: [u8; 16] = secret_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("secret_hex must be 16 bytes"))?;
    let udp_port = v["udp_port"].as_u64().context("missing udp_port")? as u16;
    if udp_port == 0 {
        bail!("relay reported udp_port=0 (UDP relay disabled)");
    }
    let ttl_secs = v["ttl_secs"].as_u64().unwrap_or(60);

    let parsed = Url::parse(relay_http_url)?;
    let host = parsed.host_str().context("relay URL missing host")?;
    let relay_udp_addr: SocketAddr = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        SocketAddr::new(ip, udp_port)
    } else {
        tokio::net::lookup_host((host, udp_port))
            .await?
            .next()
            .context("failed to resolve relay UDP host")?
    };

    Ok(AllocatedUdpSession {
        relay_http_base: relay_http_url.to_string(),
        relay_udp_addr,
        session_a_to_b,
        session_b_to_a,
        relay_secret,
        ttl_secs,
    })
}

/// Renews an active UDP relay session pair before its 60s TTL expires.
pub async fn renew_udp_relay_session(
    relay_http_url: &str,
    session_id: u64,
    bearer_token: Option<&str>,
) -> bool {
    matches!(
        http_request_simple(
            relay_http_url,
            "POST",
            &format!("/udp/session?id={session_id}"),
            bearer_token,
            Duration::from_secs(2),
        )
        .await,
        Ok((200, _))
    )
}

/// Explicitly releases a paired UDP relay session on session teardown or re-allocation
/// so `UdpRelayTable` and eBPF `SESSION_MAP` free slots immediately without waiting 60s.
pub async fn delete_udp_relay_session(
    relay_http_url: &str,
    session_id: u64,
    bearer_token: Option<&str>,
) -> bool {
    matches!(
        http_request_simple(
            relay_http_url,
            "DELETE",
            &format!("/udp/session?id={session_id}"),
            bearer_token,
            Duration::from_millis(1200),
        )
        .await,
        Ok((200, _))
    )
}

// ---------------------------------------------------------------------------
// High-speed bidirectional E2EE UDP Fast-Path Handle
// ---------------------------------------------------------------------------

/// Bidirectional Zero-Trust E2EE raw UDP data-plane channel through `aether-relay:3478/udp`.
pub struct UdpFastPath {
    socket: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    session_id_send: u64,
    session_id_recv: u64,
    relay_secret: [u8; 16],
    e2ee_cipher: Aes256Gcm,
    next_seq: AtomicU64,
    ready: Arc<AtomicBool>,
    ever_ready: AtomicBool,
    epoch: Instant,
    last_peer_rx_ms: AtomicU64,
}

impl UdpFastPath {
    pub async fn bind(
        relay_addr: SocketAddr,
        session_id_send: u64,
        session_id_recv: u64,
        relay_secret: [u8; 16],
        e2ee_key: [u8; 32],
    ) -> anyhow::Result<Arc<Self>> {
        let bind_addr: SocketAddr = match relay_addr {
            SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;

        // Raise OS UDP send/recv socket buffers to 8 MiB (avoid 4K IDR bursts overflowing NIC
        // queues), mark DSCP EF (0xB8) for WMM/QoS priority, and disable Windows SIO_UDP_CONNRESET
        // so transient ICMP Port Unreachable during relay restarts never kills `recv_datagram()`.
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            let raw = std_sock.as_raw_socket() as usize;
            let buf_bytes: i32 = 8 * 1024 * 1024;
            let dscp_ef: i32 = 0xB8;
            let conn_reset: i32 = 0;
            let mut bytes_returned: u32 = 0;
            const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
            unsafe {
                // SOL_SOCKET = 0xFFFF, SO_SNDBUF = 0x1001, SO_RCVBUF = 0x1002
                // IPPROTO_IP = 0, IP_TOS = 3 (Winsock2)
                #[link(name = "ws2_32")]
                extern "system" {
                    fn setsockopt(
                        s: usize,
                        level: i32,
                        optname: i32,
                        optval: *const u8,
                        optlen: i32,
                    ) -> i32;
                    fn WSAIoctl(
                        s: usize,
                        io_control_code: u32,
                        in_buf: *const u8,
                        in_len: u32,
                        out_buf: *mut u8,
                        out_len: u32,
                        bytes_returned: *mut u32,
                        overlapped: *mut u8,
                        completion_routine: *mut u8,
                    ) -> i32;
                }
                let _ = setsockopt(raw, 0xFFFF, 0x1001, (&buf_bytes as *const i32).cast(), 4);
                let _ = setsockopt(raw, 0xFFFF, 0x1002, (&buf_bytes as *const i32).cast(), 4);
                let _ = setsockopt(raw, 0, 3, (&dscp_ef as *const i32).cast(), 4);
                let _ = WSAIoctl(
                    raw,
                    SIO_UDP_CONNRESET,
                    (&conn_reset as *const i32).cast(),
                    4,
                    std::ptr::null_mut(),
                    0,
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
            }
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let raw = std_sock.as_raw_fd();
            let buf_bytes: i32 = 8 * 1024 * 1024;
            let dscp_ef: i32 = 0xB8;
            unsafe {
                extern "C" {
                    fn setsockopt(
                        sockfd: i32,
                        level: i32,
                        optname: i32,
                        optval: *const u8,
                        optlen: u32,
                    ) -> i32;
                }
                // SOL_SOCKET = 1, SO_SNDBUF = 7, SO_RCVBUF = 8, IPPROTO_IP = 0, IP_TOS = 1
                let _ = setsockopt(raw, 1, 7, (&buf_bytes as *const i32).cast(), 4);
                let _ = setsockopt(raw, 1, 8, (&buf_bytes as *const i32).cast(), 4);
                let _ = setsockopt(raw, 0, 1, (&dscp_ef as *const i32).cast(), 4);
            }
        }

        let sock = UdpSocket::from_std(std_sock)?;
        sock.connect(relay_addr).await?;
        let e2ee_cipher = Aes256Gcm::new_from_slice(&e2ee_key)
            .expect("32-byte key is valid for AES-256-GCM");
        let fp = Arc::new(Self {
            socket: Arc::new(sock),
            relay_addr,
            session_id_send,
            session_id_recv,
            relay_secret,
            e2ee_cipher,
            next_seq: AtomicU64::new(1),
            ready: Arc::new(AtomicBool::new(false)),
            ever_ready: AtomicBool::new(false),
            epoch: Instant::now(),
            last_peer_rx_ms: AtomicU64::new(0),
        });
        // Fire initial authenticated punch packet so the relay learns our NAT address immediately,
        // followed by a short Weak-guarded startup micro-burst (+15/+45/+110 ms) so both peers
        // activate bidirectional XDP forwarding within 1 RTT instead of waiting 400 ms.
        let _ = fp.send_punch();
        let weak_fp = Arc::downgrade(&fp);
        tokio::spawn(async move {
            for delay_ms in [15u64, 45, 110] {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let Some(up) = weak_fp.upgrade() else {
                    break;
                };
                if up.is_ready() || !up.send_punch() {
                    break;
                }
            }
        });
        Ok(fp)
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    /// Returns `true` once at least one authenticated E2EE packet has been received from the peer
    /// over the raw UDP relay (confirming bidirectional reachability through firewalls/NAT).
    #[inline]
    pub fn is_ready(&self) -> bool {
        if !self.ready.load(Ordering::Acquire) {
            return false;
        }
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let last_ms = self.last_peer_rx_ms.load(Ordering::Relaxed);
        // Require a valid authenticated peer packet/punch within the last 4 s;
        // otherwise automatically fall back to QUIC so the stream can never stall at 0 fps.
        now_ms.saturating_sub(last_ms) < 4_000
    }

    /// Returns `true` if bidirectional UDP reachability was ever confirmed on this socket.
    /// Used by the supervisor loop to distinguish mid-session NAT/XDP expiry (immediate
    /// self-healing re-bind) from UDP-blocked networks (exponential backoff).
    #[inline]
    pub fn has_ever_connected(&self) -> bool {
        self.ever_ready.load(Ordering::Acquire)
    }

    /// Milliseconds elapsed since the last authenticated packet/punch arrived from the peer.
    #[inline]
    pub fn peer_silence_ms(&self) -> u64 {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let last_ms = self.last_peer_rx_ms.load(Ordering::Relaxed);
        now_ms.saturating_sub(last_ms)
    }

    /// Sends a lightweight authenticated punch/keepalive packet to register/maintain NAT mapping.
    pub fn send_punch(&self) -> bool {
        self.try_send_datagram(&[INTERNAL_PUNCH_TAG])
    }

    /// Non-blocking E2EE encrypt + 24-byte SipHash sign + raw UDP send (zero heap allocation).
    #[inline]
    pub fn try_send_datagram(&self, plaintext: &[u8]) -> bool {
        let total = UDP_RELAY_HEADER_LEN + plaintext.len() + E2EE_TAG_LEN;
        if total > 1472 {
            return false;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let mut wire = [0u8; 1500];
        let sealed_len = e2ee_seal_into(
            &self.e2ee_cipher,
            self.session_id_send,
            seq,
            plaintext,
            &mut wire[UDP_RELAY_HEADER_LEN..],
        );
        let mac = compute_relay_mac(
            &self.relay_secret,
            self.session_id_send,
            seq,
            &wire[UDP_RELAY_HEADER_LEN..UDP_RELAY_HEADER_LEN + sealed_len],
        );
        wire[0..8].copy_from_slice(&self.session_id_send.to_be_bytes());
        wire[8..16].copy_from_slice(&seq.to_be_bytes());
        wire[16..24].copy_from_slice(&mac.to_be_bytes());
        self.socket
            .try_send(&wire[..UDP_RELAY_HEADER_LEN + sealed_len])
            .is_ok()
    }

    /// Receives and E2EE-decrypts the next peer datagram (transparently absorbs punch packets).
    pub async fn recv_datagram(&self) -> anyhow::Result<Bytes> {
        let mut buf = [0u8; 2048];
        loop {
            let len = match self.socket.recv(&mut buf).await {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            if len < UDP_RELAY_HEADER_LEN + E2EE_TAG_LEN {
                continue;
            }
            let sid = u64::from_be_bytes(buf[0..8].try_into().unwrap());
            if sid != self.session_id_recv {
                continue;
            }
            let seq = u64::from_be_bytes(buf[8..16].try_into().unwrap());
            let Some(pt_len) = e2ee_open_in_place(
                &self.e2ee_cipher,
                sid,
                seq,
                &mut buf[UDP_RELAY_HEADER_LEN..len],
            ) else {
                continue;
            };
            let now_ms = self.epoch.elapsed().as_millis() as u64;
            self.last_peer_rx_ms.store(now_ms, Ordering::Relaxed);
            if !self.ready.swap(true, Ordering::AcqRel) {
                self.ever_ready.store(true, Ordering::Release);
                // Echo one immediate confirmation punch so the remote peer transitions to
                // `ready = true` within 1 RTT instead of waiting for our next 400 ms tick.
                let _ = self.send_punch();
            }
            if pt_len == 1 && buf[UDP_RELAY_HEADER_LEN] == INTERNAL_PUNCH_TAG {
                continue;
            }
            return Ok(Bytes::copy_from_slice(
                &buf[UDP_RELAY_HEADER_LEN..UDP_RELAY_HEADER_LEN + pt_len],
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2ee_seal_and_open_roundtrip_and_tamper_reject() {
        let key = [0x42u8; 32];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let pt = b"4k-hevc-video-shard-payload";
        let mut buf = [0u8; 128];
        let sealed = e2ee_seal_into(&cipher, 999, 7, pt, &mut buf);
        assert_eq!(sealed, pt.len() + E2EE_TAG_LEN);
        assert_ne!(&buf[..pt.len()], pt);

        // Tamper 1 bit -> rejected
        let mut tampered = buf;
        tampered[3] ^= 0x01;
        assert_eq!(e2ee_open_in_place(&cipher, 999, 7, &mut tampered[..sealed]), None);

        // Wrong session_id AAD -> rejected
        let mut wrong_sid = buf;
        assert_eq!(e2ee_open_in_place(&cipher, 1000, 7, &mut wrong_sid[..sealed]), None);

        // Valid open recovers exact plaintext
        let opened = e2ee_open_in_place(&cipher, 999, 7, &mut buf[..sealed]).unwrap();
        assert_eq!(&buf[..opened], pt);
    }

    #[test]
    fn keepalive_punch_budget_beats_legacy_64pkt_xdp_window() {
        // 64 packets at 400 ms = 25.6 s, strictly under the 35 s remaining-TTL renewal window
        // of even legacy `(seq & 63) == 1` XDP relays (60 s TTL - 35 s = 25 s..60 s window).
        let cycle_64 = UDP_FASTPATH_PUNCH_INTERVAL * 64;
        assert!(cycle_64 < Duration::from_secs(30));
        assert!(UDP_FASTPATH_RENEW_INTERVAL <= Duration::from_secs(20));
    }

    #[tokio::test]
    async fn fastpath_punch_establishes_readiness_and_tracks_ever_connected() {
        // Simulate a local loopback UDP relay forwarding A(101) <-> B(202).
        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();
        let relay_task = {
            let sock = relay_sock.clone();
            tokio::spawn(async move {
                let mut peer_a: Option<SocketAddr> = None;
                let mut peer_b: Option<SocketAddr> = None;
                let mut buf = [0u8; 2048];
                while let Ok((len, src)) = sock.recv_from(&mut buf).await {
                    if len < UDP_RELAY_HEADER_LEN {
                        continue;
                    }
                    let sid = u64::from_be_bytes(buf[0..8].try_into().unwrap());
                    if sid == 101 {
                        peer_a = Some(src);
                        if let Some(dst) = peer_b {
                            let _ = sock.send_to(&buf[..len], dst).await;
                        }
                    } else if sid == 202 {
                        peer_b = Some(src);
                        if let Some(dst) = peer_a {
                            let _ = sock.send_to(&buf[..len], dst).await;
                        }
                    }
                }
            })
        };

        let secret = [0x5Au8; 16];
        let key = generate_e2ee_key();
        let fp_a = UdpFastPath::bind(relay_addr, 101, 202, secret, key).await.unwrap();
        let fp_b = UdpFastPath::bind(relay_addr, 202, 101, secret, key).await.unwrap();
        assert!(!fp_a.is_ready());
        assert!(!fp_a.has_ever_connected());

        let fp_a_rx = fp_a.clone();
        let rx_a = tokio::spawn(async move { fp_a_rx.recv_datagram().await });
        let fp_b_rx = fp_b.clone();
        let rx_b = tokio::spawn(async move { fp_b_rx.recv_datagram().await });

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(fp_a.send_punch());
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(fp_b.send_punch());
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(fp_a.send_punch());
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert!(fp_a.is_ready());
        assert!(fp_a.has_ever_connected());
        assert!(fp_b.is_ready());
        assert!(fp_b.has_ever_connected());
        assert!(fp_a.try_send_datagram(b"urgent-click"));
        let got = tokio::time::timeout(Duration::from_millis(200), rx_b)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&got[..], b"urgent-click");

        rx_a.abort();
        relay_task.abort();
    }
}
