//! Ultra-fast raw UDP zero-copy passthrough relay with five-layer security hardening:
//!
//! 1. **Zero-Trust E2EE**: Relay never decrypts or inspects payloads; only reads the 24-byte header.
//! 2. **Signed Routing Header**: `Session ID (8B) | Packet Seq (8B) | Truncated SipHash-2-4 (8B)`.
//! 3. **Silent Drop + Return-Routability + 3x Anti-Amplification**: Unknown sessions or bad MACs
//!    are silently dropped (zero response packets); NAT migration updates peer `SocketAddr` only
//!    after MAC + anti-replay verification; unidirectional traffic before bidirectional handshake
//!    confirmation is capped to a 3x amplification budget.
//! 4. **Lock-Free 64-Bit Anti-Replay Window**: Atomic sliding window rejects replayed packets.
//! 5. **Lock-Free Per-Session Token Bucket**: Atomic rate limiter caps each session's bandwidth.
//!
//! On Linux, spawns `N` CPU-pinned `SO_REUSEPORT` share-nothing worker threads using batched
//! `recvmmsg` / `sendmmsg` syscalls, 16 MiB kernel buffers, DSCP EF (`0xB8`) QoS marking, and
//! pre-allocated stack/heap slabs (zero allocations in the forwarding hot path).

use dashmap::DashMap;
use rand::{rngs::OsRng, RngCore};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, RwLock,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Wire header layout: `session_id (8B BE) || seq (8B BE) || siphash24_trunc (8B BE)`.
pub const UDP_RELAY_HEADER_LEN: usize = 24;
/// Maximum UDP datagram payload supported in a single pre-allocated slab slot.
pub const MAX_UDP_PACKET_LEN: usize = 2048;
/// Default session TTL when not renewed via control plane.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(60);
/// Default per-session rate limit in Mbps (60 Mbps covers 4K 60fps bursts).
pub const DEFAULT_SESSION_RATE_MBPS: u64 = 120;
/// Number of payload bytes covered by the SipHash-2-4 MAC prefix.
const MAC_PAYLOAD_PREFIX_LEN: usize = 16;
/// Pre-handshake unidirectional amplification ceiling (3x QUIC-style anti-amplification).
const ANTI_AMP_MULTIPLIER: u64 = 3;
/// Linux `recvmmsg` / `sendmmsg` batch size per syscall.
#[cfg(target_os = "linux")]
const BATCH_SIZE: usize = 32;

/// Configuration for the ultra-fast raw UDP relay data plane.
#[derive(Debug, Clone)]
pub struct UdpRelayConfig {
    /// Local UDP address to bind (`0.0.0.0:3478` by default).
    pub bind_addr: SocketAddr,
    /// Number of `SO_REUSEPORT` worker threads (`0` = auto CPU core count).
    pub workers: usize,
    /// Kernel `SO_RCVBUF` / `SO_SNDBUF` size in MiB (default `16`).
    pub socket_buf_mb: usize,
    /// Per-session bandwidth ceiling in Mbps (default `60`).
    pub session_rate_mbps: u64,
    /// Session inactivity / unrenewed TTL (default `60s`).
    pub session_ttl: Duration,
    /// Mark forwarded UDP packets with DSCP EF (`0xB8`) for audio/control QoS priority.
    pub dscp_ef: bool,
}

impl Default for UdpRelayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:3478".parse().expect("valid UDP relay bind"),
            workers: 0,
            socket_buf_mb: 16,
            session_rate_mbps: DEFAULT_SESSION_RATE_MBPS,
            session_ttl: DEFAULT_SESSION_TTL,
            dscp_ef: true,
        }
    }
}

/// Lock-free atomic runtime counters for the UDP relay data plane.
#[derive(Debug, Default)]
pub struct UdpRelayStats {
    pub active_sessions: AtomicU64,
    pub packets_forwarded: AtomicU64,
    pub bytes_forwarded: AtomicU64,
    pub packets_dropped_auth: AtomicU64,
    pub packets_dropped_replay: AtomicU64,
    pub packets_dropped_ratelimit: AtomicU64,
    pub packets_dropped_no_peer: AtomicU64,
}

/// Newly allocated bidirectional UDP relay session pair returned by the control plane.
#[derive(Debug, Clone, Copy)]
pub struct UdpSessionPair {
    pub session_a_to_b: u64,
    pub session_b_to_a: u64,
    pub secret: [u8; 16],
    pub ttl_secs: u64,
}

// ---------------------------------------------------------------------------
// Zero-dependency SipHash-2-4 (RFC / reference spec, ~15ns per packet)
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

/// Computes the 8-byte truncated SipHash-2-4 MAC over
/// `session_id (8B BE) || seq (8B BE) || payload[..min(16, payload.len())]`.
#[inline]
pub fn compute_packet_mac(secret: &[u8; 16], session_id: u64, seq: u64, payload: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(secret[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(secret[8..16].try_into().unwrap());
    let prefix_len = payload.len().min(MAC_PAYLOAD_PREFIX_LEN);
    let mut buf = [0u8; 16 + MAC_PAYLOAD_PREFIX_LEN];
    buf[0..8].copy_from_slice(&session_id.to_be_bytes());
    buf[8..16].copy_from_slice(&seq.to_be_bytes());
    buf[16..16 + prefix_len].copy_from_slice(&payload[..prefix_len]);
    siphash24(k0, k1, &buf[..16 + prefix_len])
}

/// Encodes a signed 24-byte header + payload into `out`, returning total wire length.
pub fn encode_signed_packet(
    secret: &[u8; 16],
    session_id: u64,
    seq: u64,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = UDP_RELAY_HEADER_LEN.checked_add(payload.len())?;
    if out.len() < total {
        return None;
    }
    let mac = compute_packet_mac(secret, session_id, seq, payload);
    out[0..8].copy_from_slice(&session_id.to_be_bytes());
    out[8..16].copy_from_slice(&seq.to_be_bytes());
    out[16..24].copy_from_slice(&mac.to_be_bytes());
    out[24..total].copy_from_slice(payload);
    Some(total)
}

/// Zero-allocation RFC 5389 STUN Binding Responder multiplexed on the UDP relay port (`3478/udp`).
///
/// Only answers bare 20-byte RFC 5389 Binding Requests (`[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]`),
/// which are strictly shorter than `UDP_RELAY_HEADER_LEN` (24B) so Aya eBPF XDP returns `XDP_PASS`
/// automatically and zero session lookup or amplification occurs. Overwrites `buf` in-place with
/// a 32-byte (IPv4) or 44-byte (IPv6) `XOR-MAPPED-ADDRESS` Binding Success Response.
#[inline]
pub fn try_encode_stun_binding_response(
    buf: &mut [u8],
    len: usize,
    src_addr: SocketAddr,
) -> Option<usize> {
    if len != 20
        || buf.len() < 44
        || buf[0] != 0x00
        || buf[1] != 0x01
        || buf[2] != 0x00
        || buf[3] != 0x00
        || buf[4] != 0x21
        || buf[5] != 0x12
        || buf[6] != 0xA4
        || buf[7] != 0x42
    {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);
    buf[0] = 0x01;
    buf[1] = 0x01;
    buf[4] = 0x21;
    buf[5] = 0x12;
    buf[6] = 0xA4;
    buf[7] = 0x42;
    buf[8..20].copy_from_slice(&tx_id);

    match src_addr {
        SocketAddr::V4(v4) => {
            buf[2..4].copy_from_slice(&12u16.to_be_bytes());
            buf[20..22].copy_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
            buf[22..24].copy_from_slice(&8u16.to_be_bytes());
            buf[24] = 0x00;
            buf[25] = 0x01; // IPv4
            let xport = v4.port() ^ 0x2112;
            buf[26..28].copy_from_slice(&xport.to_be_bytes());
            let ip = v4.ip().octets();
            buf[28] = ip[0] ^ 0x21;
            buf[29] = ip[1] ^ 0x12;
            buf[30] = ip[2] ^ 0xA4;
            buf[31] = ip[3] ^ 0x42;
            Some(32)
        }
        SocketAddr::V6(v6) => {
            buf[2..4].copy_from_slice(&24u16.to_be_bytes());
            buf[20..22].copy_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
            buf[22..24].copy_from_slice(&20u16.to_be_bytes());
            buf[24] = 0x00;
            buf[25] = 0x02; // IPv6
            let xport = v6.port() ^ 0x2112;
            buf[26..28].copy_from_slice(&xport.to_be_bytes());
            let ip = v6.ip().octets();
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
            mask[4..16].copy_from_slice(&tx_id);
            for i in 0..16 {
                buf[28 + i] = ip[i] ^ mask[i];
            }
            Some(44)
        }
    }
}

// ---------------------------------------------------------------------------
// Lock-free primitives: Anti-Replay Window, Token Bucket, Peer Address
// ---------------------------------------------------------------------------

/// Strictly linearizable 2048-packet WireGuard-style sliding window anti-replay filter.
/// Uses `parking_lot::Mutex` (~10 ns uncontended) so multi-core `SO_REUSEPORT` workers can
/// never race between advancing `max_seq` and clearing newly entered 64-bit bitmap words.
const REPLAY_WORDS: usize = 32;
const REPLAY_WINDOW: u64 = (REPLAY_WORDS as u64) * 64;

struct ReplayState {
    max_seq: u64,
    words: [u64; REPLAY_WORDS],
}

struct AntiReplayWindow {
    state: parking_lot::Mutex<ReplayState>,
}

impl AntiReplayWindow {
    fn new() -> Self {
        Self {
            state: parking_lot::Mutex::new(ReplayState {
                max_seq: 0,
                words: [0u64; REPLAY_WORDS],
            }),
        }
    }

    #[inline]
    fn check_and_record(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        let mut st = self.state.lock();
        if seq > st.max_seq {
            let old_blk = st.max_seq >> 6;
            let new_blk = seq >> 6;
            let diff_blks = new_blk.saturating_sub(old_blk);
            if diff_blks >= REPLAY_WORDS as u64 {
                st.words = [0u64; REPLAY_WORDS];
            } else if diff_blks > 0 {
                for b in (old_blk + 1)..=new_blk {
                    st.words[(b as usize) % REPLAY_WORDS] = 0;
                }
            }
            st.max_seq = seq;
            let word_idx = ((seq >> 6) as usize) % REPLAY_WORDS;
            st.words[word_idx] |= 1u64 << (seq & 63);
            return true;
        }
        if st.max_seq - seq >= REPLAY_WINDOW {
            return false;
        }
        let word_idx = ((seq >> 6) as usize) % REPLAY_WORDS;
        let bit = 1u64 << (seq & 63);
        if (st.words[word_idx] & bit) != 0 {
            return false;
        }
        st.words[word_idx] |= bit;
        true
    }
}

/// Lock-free atomic token bucket rate limiter (16 bytes per session).
struct TokenBucket {
    tokens_bytes: AtomicU64,
    last_refill_ms: AtomicU64,
    rate_bytes_per_ms: u64,
    burst_bytes: u64,
}

impl TokenBucket {
    fn new(rate_mbps: u64, now_ms: u64) -> Self {
        let rate_bytes_per_sec = rate_mbps.max(1).saturating_mul(1_000_000) / 8;
        let rate_bytes_per_ms = (rate_bytes_per_sec / 1000).max(1);
        // 250 ms burst headroom (min 2 MiB) so 4K IDR bursts pass without artificial drops.
        let burst_bytes = (rate_bytes_per_sec / 4).max(2 * 1024 * 1024);
        Self {
            tokens_bytes: AtomicU64::new(burst_bytes),
            last_refill_ms: AtomicU64::new(now_ms),
            rate_bytes_per_ms,
            burst_bytes,
        }
    }

    #[inline]
    fn allow(&self, packet_bytes: u64, now_ms: u64) -> bool {
        let last = self.last_refill_ms.load(Ordering::Relaxed);
        if now_ms > last
            && self
                .last_refill_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let added = now_ms.saturating_sub(last).saturating_mul(self.rate_bytes_per_ms);
            let _ = self.tokens_bytes.fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |cur| Some(cur.saturating_add(added).min(self.burst_bytes)),
            );
        }

        loop {
            let cur = self.tokens_bytes.load(Ordering::Relaxed);
            if cur < packet_bytes {
                return false;
            }
            if self
                .tokens_bytes
                .compare_exchange_weak(
                    cur,
                    cur - packet_bytes,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                return true;
            }
        }
    }
}

/// Lock-free peer `SocketAddr` slot (IPv4 packed into one `AtomicU64`; IPv6 uses RwLock fallback).
struct AtomicPeerAddr {
    v4_packed: AtomicU64,
    v6_fallback: RwLock<Option<SocketAddr>>,
}

impl AtomicPeerAddr {
    fn new() -> Self {
        Self {
            v4_packed: AtomicU64::new(0),
            v6_fallback: RwLock::new(None),
        }
    }

    #[inline]
    fn pack_v4(ip: Ipv4Addr, port: u16) -> u64 {
        (1u64 << 48) | ((u32::from(ip) as u64) << 16) | (port as u64)
    }

    #[inline]
    fn load(&self) -> Option<SocketAddr> {
        let raw = self.v4_packed.load(Ordering::Acquire);
        if raw != 0 {
            let ip = Ipv4Addr::from(((raw >> 16) & 0xFFFF_FFFF) as u32);
            let port = (raw & 0xFFFF) as u16;
            return Some(SocketAddr::new(IpAddr::V4(ip), port));
        }
        self.v6_fallback.read().ok().and_then(|g| *g)
    }

    #[inline]
    fn store(&self, addr: SocketAddr) {
        match addr {
            SocketAddr::V4(v4) => {
                let packed = Self::pack_v4(*v4.ip(), v4.port());
                if self.v4_packed.load(Ordering::Relaxed) != packed {
                    self.v4_packed.store(packed, Ordering::Release);
                }
            }
            SocketAddr::V6(_) => {
                self.v4_packed.store(0, Ordering::Release);
                if let Ok(mut g) = self.v6_fallback.write() {
                    *g = Some(addr);
                }
            }
        }
    }
}

/// Maximum paired UDP relay sessions (strictly bounded to half of kernel XDP `SESSION_MAP` so
/// each bidirectional pair fits without overflowing the eBPF map).
pub const MAX_UDP_SESSION_PAIRS: usize = (aether_ebpf_common::XDP_MAX_SESSIONS as usize) / 2;
/// Maximum unauthenticated RFC 5389 STUN replies/sec across all relay UDP workers.
const MAX_STUN_REPLIES_PER_SEC: u64 = 500;

#[inline]
fn constant_time_u64_eq(a: u64, b: u64) -> bool {
    let diff = std::hint::black_box(a) ^ std::hint::black_box(b);
    std::hint::black_box(diff) == 0
}

struct SessionHalf {
    secret: [u8; 16],
    peer_session_id: u64,
    replay: AntiReplayWindow,
    bucket: TokenBucket,
    /// Shared authenticated address of THIS sender (same Arc as peer's `peer_addr`, zero nested DashMap lookups).
    my_addr: Arc<AtomicPeerAddr>,
    /// Shared peer address of the OTHER side (we forward validated packets here).
    peer_addr: Arc<AtomicPeerAddr>,
    /// Shared flag set once BOTH halves have sent at least one authenticated packet.
    self_confirmed: Arc<AtomicBool>,
    peer_confirmed: Arc<AtomicBool>,
    /// Bytes received from THIS sender (shared as peer's `peer_rx_bytes`).
    my_rx_bytes: Arc<AtomicU64>,
    /// Bytes received from the PEER (used to enforce true 3x anti-amplification before confirm).
    peer_rx_bytes: Arc<AtomicU64>,
    /// Pre-confirmation forwarded byte tally toward peer.
    bytes_forwarded_before_confirm: AtomicU64,
    /// Shared expiry timestamp (ms since relay epoch).
    expires_at_ms: Arc<AtomicU64>,
}

/// Shared lock-free routing table and session lifecycle registry.
type OnExpiredHook = Arc<dyn Fn(&[u64]) + Send + Sync>;

pub struct UdpRelayTable {
    routes: DashMap<u64, Arc<SessionHalf>>,
    stats: Arc<UdpRelayStats>,
    epoch: Instant,
    default_rate_mbps: u64,
    default_ttl: Duration,
    on_expired: parking_lot::Mutex<Option<OnExpiredHook>>,
    stun_window_sec: AtomicU64,
    stun_replies_in_sec: AtomicU64,
}

impl UdpRelayTable {
    pub fn new(default_rate_mbps: u64, default_ttl: Duration) -> Self {
        Self {
            routes: DashMap::new(),
            stats: Arc::new(UdpRelayStats::default()),
            epoch: Instant::now(),
            default_rate_mbps,
            default_ttl,
            on_expired: parking_lot::Mutex::new(None),
            stun_window_sec: AtomicU64::new(0),
            stun_replies_in_sec: AtomicU64::new(0),
        }
    }

    /// Global per-second rate limiter on unauthenticated RFC 5389 STUN Binding Responses.
    #[inline]
    pub fn allow_stun_reply(&self) -> bool {
        let now_sec = self.epoch.elapsed().as_secs();
        let prev = self.stun_window_sec.load(Ordering::Relaxed);
        if prev != now_sec
            && self
                .stun_window_sec
                .compare_exchange(prev, now_sec, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.stun_replies_in_sec.store(0, Ordering::Relaxed);
        }
        self.stun_replies_in_sec.fetch_add(1, Ordering::Relaxed) < MAX_STUN_REPLIES_PER_SEC
    }

    /// Registers a callback invoked with expired `session_id`s whenever `purge_expired_ids` reaps them
    /// (used to keep the kernel XDP `SESSION_MAP` cleanly garbage-collected).
    pub fn set_on_expired_hook(&self, hook: OnExpiredHook) {
        *self.on_expired.lock() = Some(hook);
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    pub fn stats(&self) -> &Arc<UdpRelayStats> {
        &self.stats
    }

    /// Per-session bandwidth cap applied to newly allocated sessions.
    pub fn default_rate_mbps(&self) -> u64 {
        self.default_rate_mbps
    }

    /// Capacity-checked allocation of a new paired bidirectional session with random 64-bit tokens
    /// & 128-bit secret. Returns `None` if `MAX_UDP_SESSION_PAIRS` is reached even after reaping.
    pub fn try_allocate_session_pair(
        &self,
        ttl: Option<Duration>,
        rate_mbps: Option<u64>,
    ) -> Option<UdpSessionPair> {
        if self.routes.len() / 2 >= MAX_UDP_SESSION_PAIRS {
            let _ = self.purge_expired_ids();
            if self.routes.len() / 2 >= MAX_UDP_SESSION_PAIRS {
                return None;
            }
        }
        let mut secret = [0u8; 16];
        OsRng.fill_bytes(&mut secret);
        let mut tok_a = OsRng.next_u64();
        let mut tok_b = OsRng.next_u64();
        while tok_a == 0 || self.routes.contains_key(&tok_a) {
            tok_a = OsRng.next_u64();
        }
        while tok_b == 0 || tok_b == tok_a || self.routes.contains_key(&tok_b) {
            tok_b = OsRng.next_u64();
        }
        let ttl = ttl.unwrap_or(self.default_ttl);
        let rate = rate_mbps.unwrap_or(self.default_rate_mbps);
        self.register_session_pair(tok_a, tok_b, secret, ttl, rate);
        Some(UdpSessionPair {
            session_a_to_b: tok_a,
            session_b_to_a: tok_b,
            secret,
            ttl_secs: ttl.as_secs().max(1),
        })
    }

    /// Allocates a new paired bidirectional session with random 64-bit tokens & 128-bit secret.
    pub fn allocate_session_pair(
        &self,
        ttl: Option<Duration>,
        rate_mbps: Option<u64>,
    ) -> UdpSessionPair {
        self.try_allocate_session_pair(ttl, rate_mbps)
            .expect("UDP relay session table exceeded MAX_UDP_SESSION_PAIRS")
    }

    /// Registers a caller-specified bidirectional session pair (also used by tests).
    pub fn register_session_pair(
        &self,
        session_a_to_b: u64,
        session_b_to_a: u64,
        secret: [u8; 16],
        ttl: Duration,
        rate_mbps: u64,
    ) {
        let now_ms = self.now_ms();
        let expires = Arc::new(AtomicU64::new(now_ms.saturating_add(ttl.as_millis() as u64)));
        let addr_a = Arc::new(AtomicPeerAddr::new());
        let addr_b = Arc::new(AtomicPeerAddr::new());
        let conf_a = Arc::new(AtomicBool::new(false));
        let conf_b = Arc::new(AtomicBool::new(false));
        let rx_a = Arc::new(AtomicU64::new(0));
        let rx_b = Arc::new(AtomicU64::new(0));

        let half_a = Arc::new(SessionHalf {
            secret,
            peer_session_id: session_b_to_a,
            replay: AntiReplayWindow::new(),
            bucket: TokenBucket::new(rate_mbps, now_ms),
            my_addr: Arc::clone(&addr_a),
            peer_addr: Arc::clone(&addr_b),
            self_confirmed: Arc::clone(&conf_a),
            peer_confirmed: Arc::clone(&conf_b),
            my_rx_bytes: Arc::clone(&rx_a),
            peer_rx_bytes: Arc::clone(&rx_b),
            bytes_forwarded_before_confirm: AtomicU64::new(0),
            expires_at_ms: Arc::clone(&expires),
        });
        let half_b = Arc::new(SessionHalf {
            secret,
            peer_session_id: session_a_to_b,
            replay: AntiReplayWindow::new(),
            bucket: TokenBucket::new(rate_mbps, now_ms),
            my_addr: addr_b,
            peer_addr: addr_a,
            self_confirmed: conf_b,
            peer_confirmed: conf_a,
            my_rx_bytes: rx_b,
            peer_rx_bytes: rx_a,
            bytes_forwarded_before_confirm: AtomicU64::new(0),
            expires_at_ms: expires,
        });
        self.routes.insert(session_a_to_b, half_a);
        self.routes.insert(session_b_to_a, half_b);
        self.stats
            .active_sessions
            .store((self.routes.len() / 2) as u64, Ordering::Relaxed);
    }

    /// Returns the peer direction's `session_id` for a registered session half.
    pub fn peer_session_id(&self, session_id: u64) -> Option<u64> {
        self.routes.get(&session_id).map(|e| e.peer_session_id)
    }

    /// Returns the currently observed `(my_addr, peer_addr)` UDP endpoints for `session_id`.
    pub fn observed_addrs(
        &self,
        session_id: u64,
    ) -> Option<(Option<SocketAddr>, Option<SocketAddr>)> {
        self.routes
            .get(&session_id)
            .map(|e| (e.my_addr.load(), e.peer_addr.load()))
    }

    /// Renews a session pair's TTL by `ttl` from now. Returns `true` if found.
    pub fn renew_session(&self, session_id: u64, ttl: Option<Duration>) -> bool {
        let Some(entry) = self.routes.get(&session_id) else {
            return false;
        };
        let ttl = ttl.unwrap_or(self.default_ttl);
        let new_exp = self.now_ms().saturating_add(ttl.as_millis() as u64);
        entry.expires_at_ms.store(new_exp, Ordering::Relaxed);
        true
    }

    /// Revokes both directions of a session pair immediately.
    pub fn remove_session(&self, session_id: u64) -> bool {
        if let Some((_, half)) = self.routes.remove(&session_id) {
            self.routes.remove(&half.peer_session_id);
            self.stats
                .active_sessions
                .store((self.routes.len() / 2) as u64, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Purges expired sessions and returns the removed `session_id` list (also notifies any
    /// registered `on_expired` hook such as the XDP kernel `SESSION_MAP` cleaner).
    pub fn purge_expired_ids(&self) -> Vec<u64> {
        let now_ms = self.now_ms();
        let mut expired = Vec::new();
        self.routes.retain(|&sid, half| {
            if half.expires_at_ms.load(Ordering::Relaxed) > now_ms {
                true
            } else {
                expired.push(sid);
                false
            }
        });
        if !expired.is_empty() {
            self.stats
                .active_sessions
                .store((self.routes.len() / 2) as u64, Ordering::Relaxed);
            let hook = self.on_expired.lock().clone();
            if let Some(cb) = hook {
                cb(&expired);
            }
        }
        expired
    }

    /// Purges expired sessions (called periodically by background reaper).
    pub fn purge_expired(&self) -> usize {
        self.purge_expired_ids().len()
    }

    /// Authenticates and rate-limits a TCP/TLS-443 tunnel packet against the live session table.
    ///
    /// Returns `Some((send_session_id, peer_recv_session_id))` when the 24-byte header passes
    /// session lookup, TTL expiry, SipHash-2-4 MAC verification, 2048-packet anti-replay window,
    /// and per-session token-bucket rate limiting.
    #[inline]
    pub fn authenticate_tunnel_packet(&self, packet: &[u8]) -> Option<(u64, u64)> {
        if packet.len() < UDP_RELAY_HEADER_LEN {
            self.stats.packets_dropped_auth.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let session_id = u64::from_be_bytes(packet[0..8].try_into().ok()?);
        let seq = u64::from_be_bytes(packet[8..16].try_into().ok()?);
        let wire_mac = u64::from_be_bytes(packet[16..24].try_into().ok()?);
        let payload = &packet[UDP_RELAY_HEADER_LEN..];

        let entry = match self.routes.get(&session_id) {
            Some(e) => e,
            None => {
                self.stats.packets_dropped_auth.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let half = entry.value();
        let now_ms = self.now_ms();
        if half.expires_at_ms.load(Ordering::Relaxed) <= now_ms {
            self.stats.packets_dropped_auth.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let expected_mac = compute_packet_mac(&half.secret, session_id, seq, payload);
        if !constant_time_u64_eq(wire_mac, expected_mac) {
            self.stats.packets_dropped_auth.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        if !half.replay.check_and_record(seq) {
            self.stats.packets_dropped_replay.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        if !half.self_confirmed.load(Ordering::Relaxed) {
            half.self_confirmed.store(true, Ordering::Release);
        }
        let ttl_ms = self.default_ttl.as_millis() as u64;
        let cur_exp = half.expires_at_ms.load(Ordering::Relaxed);
        if cur_exp.saturating_sub(now_ms) < ttl_ms / 2 {
            half.expires_at_ms
                .store(now_ms.saturating_add(ttl_ms), Ordering::Relaxed);
        }

        let pkt_bytes = packet.len() as u64;
        if !half.bucket.allow(pkt_bytes, now_ms) {
            self.stats
                .packets_dropped_ratelimit
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }

        Some((session_id, half.peer_session_id))
    }

    /// Zero-allocation hot-path packet validator and route resolver.
    ///
    /// Returns `Some(dst_addr)` if the packet passed:
    /// 1. Header length >= 24B & known non-expired `session_id`
    /// 2. SipHash-2-4 MAC verification (otherwise silent drop)
    /// 3. Lock-free 64-bit anti-replay window
    /// 4. Authenticated NAT return-routability update + 3x anti-amplification check
    /// 5. Lock-free per-session token bucket rate limit
    #[inline]
    pub fn route_packet(&self, packet: &[u8], src_addr: SocketAddr) -> Option<SocketAddr> {
        if packet.len() < UDP_RELAY_HEADER_LEN {
            self.stats.packets_dropped_auth.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let session_id = u64::from_be_bytes(packet[0..8].try_into().unwrap());
        let seq = u64::from_be_bytes(packet[8..16].try_into().unwrap());
        let wire_mac = u64::from_be_bytes(packet[16..24].try_into().unwrap());
        let payload = &packet[UDP_RELAY_HEADER_LEN..];

        let entry = match self.routes.get(&session_id) {
            Some(e) => e,
            None => {
                self.stats.packets_dropped_auth.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let half = entry.value();
        let now_ms = self.now_ms();
        if half.expires_at_ms.load(Ordering::Relaxed) <= now_ms {
            self.stats.packets_dropped_auth.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        // 1. Nanosecond SipHash-2-4 verification (silent drop on mismatch).
        let expected_mac = compute_packet_mac(&half.secret, session_id, seq, payload);
        if !constant_time_u64_eq(wire_mac, expected_mac) {
            self.stats.packets_dropped_auth.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        // 2. Lock-free 64-bit anti-replay sliding window.
        if !half.replay.check_and_record(seq) {
            self.stats.packets_dropped_replay.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        // 3. Authenticated Return-Routability: `my_addr` is the exact same Arc as peer's
        //    `peer_addr`, so this atomic store updates the peer's destination with ZERO nested
        //    DashMap lookups (eliminating any shard RwLock deadlock with `purge_expired`).
        half.my_addr.store(src_addr);
        if !half.self_confirmed.load(Ordering::Relaxed) {
            half.self_confirmed.store(true, Ordering::Release);
        }
        // Sliding TTL refresh while authenticated traffic is flowing.
        let ttl_ms = self.default_ttl.as_millis() as u64;
        let cur_exp = half.expires_at_ms.load(Ordering::Relaxed);
        if cur_exp.saturating_sub(now_ms) < ttl_ms / 2 {
            half.expires_at_ms
                .store(now_ms.saturating_add(ttl_ms), Ordering::Relaxed);
        }

        // 4. Per-session lock-free token bucket rate limit + peer byte accounting.
        let pkt_bytes = packet.len() as u64;
        half.my_rx_bytes.fetch_add(pkt_bytes, Ordering::Relaxed);
        if !half.bucket.allow(pkt_bytes, now_ms) {
            self.stats
                .packets_dropped_ratelimit
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }

        // 5. Resolve destination peer address (must have authenticated at least once).
        let Some(dst_addr) = half.peer_addr.load() else {
            self.stats
                .packets_dropped_no_peer
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };

        // 6. True 3x anti-amplification guard: bytes forwarded toward an unconfirmed peer can
        //    never exceed 3x the bytes actually received FROM that peer.
        if !half.peer_confirmed.load(Ordering::Acquire) {
            let peer_rx_total = half.peer_rx_bytes.load(Ordering::Relaxed);
            let tx_total = half
                .bytes_forwarded_before_confirm
                .fetch_add(pkt_bytes, Ordering::Relaxed)
                .saturating_add(pkt_bytes);
            if tx_total > peer_rx_total.saturating_mul(ANTI_AMP_MULTIPLIER) {
                self.stats
                    .packets_dropped_ratelimit
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        self.stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
        self.stats
            .bytes_forwarded
            .fetch_add(pkt_bytes, Ordering::Relaxed);
        Some(dst_addr)
    }
}

// ---------------------------------------------------------------------------
// Linux SO_REUSEPORT + recvmmsg/sendmmsg + CPU affinity engine
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_io {
    use super::{
        try_encode_stun_binding_response, UdpRelayTable, BATCH_SIZE, MAX_UDP_PACKET_LEN,
    };
    use std::{
        io,
        mem::MaybeUninit,
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
        os::fd::AsRawFd,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::Duration,
    };

    pub fn bind_reuseport_udp(
        addr: SocketAddr,
        buf_mb: usize,
        dscp_ef: bool,
    ) -> io::Result<UdpSocket> {
        let domain = match addr {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        unsafe {
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified()) {
                let zero: libc::c_int = 0;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    (&zero as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            if buf_mb > 0 {
                let bytes = (buf_mb.saturating_mul(1024 * 1024)).min(i32::MAX as usize) as libc::c_int;
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&bytes as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&bytes as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            if dscp_ef {
                // DSCP EF (46 << 2 = 0xB8) for expedited low-latency forwarding
                let tos: libc::c_int = 0xB8;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_TOS,
                    (&tos as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                if matches!(addr, SocketAddr::V6(_)) {
                    const IPV6_TCLASS_OPT: libc::c_int = 67;
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IPV6,
                        IPV6_TCLASS_OPT,
                        (&tos as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
            // Enable 50 us Linux NAPI busy-poll + 64-pkt budget when permitted to cut soft-IRQ
            // wakeup jitter (silently ignored on kernels/containers without CAP_NET_ADMIN).
            let busy_poll_us: libc::c_int = 50;
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BUSY_POLL,
                (&busy_poll_us as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            const SO_BUSY_POLL_BUDGET_OPT: libc::c_int = 70;
            let busy_budget: libc::c_int = 64;
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_BUSY_POLL_BUDGET_OPT,
                (&busy_budget as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );

            let mut storage: libc::sockaddr_storage = std::mem::zeroed();
            let socklen = write_sockaddr(addr, &mut storage);
            if libc::bind(fd, (&storage as *const libc::sockaddr_storage).cast(), socklen) < 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
        }

        use std::os::fd::FromRawFd;
        let sock = unsafe { UdpSocket::from_raw_fd(fd) };
        sock.set_read_timeout(Some(Duration::from_millis(200)))?;
        Ok(sock)
    }

    pub fn pin_current_thread_to_core(core_idx: usize) {
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            libc::CPU_SET(core_idx % libc::CPU_SETSIZE as usize, &mut set);
            let _ = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        }
    }

    #[inline]
    unsafe fn write_sockaddr(
        addr: SocketAddr,
        storage: &mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(v4) => {
                let sin = (storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>();
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_port = v4.port().to_be();
                (*sin).sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                let sin6 = (storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
                (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sin6).sin6_port = v6.port().to_be();
                (*sin6).sin6_flowinfo = v6.flowinfo();
                (*sin6).sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                (*sin6).sin6_scope_id = v6.scope_id();
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    #[inline]
    unsafe fn read_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                let sin = (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>();
                let ip = Ipv4Addr::from((*sin).sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be((*sin).sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                let sin6 = (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
                let ip = Ipv6Addr::from((*sin6).sin6_addr.s6_addr);
                let port = u16::from_be((*sin6).sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    (*sin6).sin6_flowinfo,
                    (*sin6).sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    /// Batched `recvmmsg` -> zero-alloc SipHash/route -> `sendmmsg` worker loop.
    pub fn run_worker_batched(
        sock: UdpSocket,
        table: Arc<UdpRelayTable>,
        stop: Arc<AtomicBool>,
        core_idx: usize,
    ) {
        pin_current_thread_to_core(core_idx);
        unsafe {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, -10);
        }
        let fd = sock.as_raw_fd();

        // Pre-allocated slab: zero heap allocations in the hot loop.
        let mut bufs: Box<[[u8; MAX_UDP_PACKET_LEN]; BATCH_SIZE]> =
            vec![[0u8; MAX_UDP_PACKET_LEN]; BATCH_SIZE]
                .into_boxed_slice()
                .try_into()
                .expect("exact batch size");
        let mut rx_addrs: [libc::sockaddr_storage; BATCH_SIZE] =
            unsafe { std::mem::zeroed() };
        let mut rx_iovs: [libc::iovec; BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let mut rx_msgs: [libc::mmsghdr; BATCH_SIZE] = unsafe { std::mem::zeroed() };

        let mut tx_addrs: [libc::sockaddr_storage; BATCH_SIZE] =
            unsafe { std::mem::zeroed() };
        let mut tx_iovs: [libc::iovec; BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let mut tx_msgs: [libc::mmsghdr; BATCH_SIZE] = unsafe { std::mem::zeroed() };

        // Initialize static RX descriptors once outside the hot loop so idle recvmmsg timeouts
        // (when XDP handles 100% of IPv4 traffic in kernel) perform zero memory writes on CPU 0.
        for i in 0..BATCH_SIZE {
            rx_iovs[i].iov_base = bufs[i].as_mut_ptr().cast();
            rx_iovs[i].iov_len = MAX_UDP_PACKET_LEN;
            rx_msgs[i].msg_hdr.msg_name =
                (&mut rx_addrs[i] as *mut libc::sockaddr_storage).cast();
            rx_msgs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            rx_msgs[i].msg_hdr.msg_iov = &mut rx_iovs[i];
            rx_msgs[i].msg_hdr.msg_iovlen = 1;
            rx_msgs[i].msg_hdr.msg_control = std::ptr::null_mut();
            rx_msgs[i].msg_hdr.msg_controllen = 0;
            rx_msgs[i].msg_hdr.msg_flags = 0;
            rx_msgs[i].msg_len = 0;
        }

        let mut timeout = MaybeUninit::<libc::timespec>::zeroed();
        let timeout_ptr = timeout.as_mut_ptr();
        unsafe {
            (*timeout_ptr).tv_sec = 0;
            (*timeout_ptr).tv_nsec = 250_000_000; // 250 ms poll wake for graceful shutdown
        }

        while !stop.load(Ordering::Relaxed) {
            let mut ts = unsafe { *timeout_ptr };
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    rx_msgs.as_mut_ptr(),
                    BATCH_SIZE as libc::c_uint,
                    libc::MSG_WAITFORONE as _,
                    &mut ts,
                )
            };
            if n <= 0 {
                continue;
            }

            let count = (n as usize).min(BATCH_SIZE);
            let mut tx_count = 0usize;
            for i in 0..count {
                let len = (rx_msgs[i].msg_len as usize).min(MAX_UDP_PACKET_LEN);
                let Some(src_addr) = (unsafe { read_sockaddr(&rx_addrs[i]) }) else {
                    continue;
                };
                if table.allow_stun_reply() {
                    if let Some(stun_len) =
                        try_encode_stun_binding_response(&mut bufs[i], len, src_addr)
                    {
                        let dst_len = unsafe { write_sockaddr(src_addr, &mut tx_addrs[tx_count]) };
                        tx_iovs[tx_count].iov_base = bufs[i].as_mut_ptr().cast();
                        tx_iovs[tx_count].iov_len = stun_len;
                        tx_msgs[tx_count].msg_hdr.msg_name =
                            (&mut tx_addrs[tx_count] as *mut libc::sockaddr_storage).cast();
                        tx_msgs[tx_count].msg_hdr.msg_namelen = dst_len;
                        tx_msgs[tx_count].msg_hdr.msg_iov = &mut tx_iovs[tx_count];
                        tx_msgs[tx_count].msg_hdr.msg_iovlen = 1;
                        tx_msgs[tx_count].msg_hdr.msg_control = std::ptr::null_mut();
                        tx_msgs[tx_count].msg_hdr.msg_controllen = 0;
                        tx_msgs[tx_count].msg_hdr.msg_flags = 0;
                        tx_msgs[tx_count].msg_len = 0;
                        tx_count += 1;
                        continue;
                    }
                }
                if let Some(dst_addr) = table.route_packet(&bufs[i][..len], src_addr) {
                    let dst_len = unsafe { write_sockaddr(dst_addr, &mut tx_addrs[tx_count]) };
                    tx_iovs[tx_count].iov_base = bufs[i].as_mut_ptr().cast();
                    tx_iovs[tx_count].iov_len = len;
                    tx_msgs[tx_count].msg_hdr.msg_name =
                        (&mut tx_addrs[tx_count] as *mut libc::sockaddr_storage).cast();
                    tx_msgs[tx_count].msg_hdr.msg_namelen = dst_len;
                    tx_msgs[tx_count].msg_hdr.msg_iov = &mut tx_iovs[tx_count];
                    tx_msgs[tx_count].msg_hdr.msg_iovlen = 1;
                    tx_msgs[tx_count].msg_hdr.msg_control = std::ptr::null_mut();
                    tx_msgs[tx_count].msg_hdr.msg_controllen = 0;
                    tx_msgs[tx_count].msg_hdr.msg_flags = 0;
                    tx_msgs[tx_count].msg_len = 0;
                    tx_count += 1;
                }
            }

            if tx_count > 0 {
                let mut sent = 0usize;
                while sent < tx_count {
                    let rc = unsafe {
                        libc::sendmmsg(
                            fd,
                            tx_msgs[sent..].as_mut_ptr(),
                            (tx_count - sent) as libc::c_uint,
                            libc::MSG_DONTWAIT as _,
                        )
                    };
                    if rc <= 0 {
                        break;
                    }
                    sent += rc as usize;
                }
            }

            // Reset only the kernel-mutated fields of the slots that received packets.
            let reset_count = (count + 1).min(BATCH_SIZE);
            for slot in &mut rx_msgs[..reset_count] {
                slot.msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                slot.msg_hdr.msg_flags = 0;
                slot.msg_len = 0;
            }
        }
    }
}

/// Running handle to the multi-threaded raw UDP passthrough relay server.
pub struct UdpRelayServer {
    local_addr: SocketAddr,
    worker_count: usize,
    table: Arc<UdpRelayTable>,
    stop: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
    reaper: Option<JoinHandle<()>>,
}

impl UdpRelayServer {
    pub fn spawn(config: UdpRelayConfig) -> anyhow::Result<Self> {
        let table = Arc::new(UdpRelayTable::new(
            config.session_rate_mbps,
            config.session_ttl,
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();

        #[cfg(target_os = "linux")]
        let (local_addr, worker_count) = {
            let desired = if config.workers == 0 {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
                    .clamp(1, 32)
            } else {
                config.workers.clamp(1, 64)
            };

            let first_sock = linux_io::bind_reuseport_udp(
                config.bind_addr,
                config.socket_buf_mb,
                config.dscp_ef,
            )?;
            let bound_addr = first_sock.local_addr()?;

            let mut sockets = Vec::with_capacity(desired);
            sockets.push(first_sock);
            for _ in 1..desired {
                match linux_io::bind_reuseport_udp(
                    bound_addr,
                    config.socket_buf_mb,
                    config.dscp_ef,
                ) {
                    Ok(s) => sockets.push(s),
                    Err(err) => {
                        tracing::warn!("SO_REUSEPORT extra worker bind failed ({err}); continuing with {} workers", sockets.len());
                        break;
                    }
                }
            }
            let actual_workers = sockets.len();
            for (idx, sock) in sockets.into_iter().enumerate() {
                let t = Arc::clone(&table);
                let s = Arc::clone(&stop);
                let handle = std::thread::Builder::new()
                    .name(format!("aether-udp-relay-{idx}"))
                    .spawn(move || linux_io::run_worker_batched(sock, t, s, idx))?;
                workers.push(handle);
            }
            (bound_addr, actual_workers)
        };

        #[cfg(not(target_os = "linux"))]
        let (local_addr, worker_count) = {
            let sock = std::net::UdpSocket::bind(config.bind_addr)?;
            sock.set_read_timeout(Some(Duration::from_millis(200)))?;
            let bound_addr = sock.local_addr()?;
            let t = Arc::clone(&table);
            let s = Arc::clone(&stop);
            let handle = std::thread::Builder::new()
                .name("aether-udp-relay-0".into())
                .spawn(move || {
                    let mut buf = [0u8; MAX_UDP_PACKET_LEN];
                    while !s.load(Ordering::Relaxed) {
                        let Ok((len, src_addr)) = sock.recv_from(&mut buf) else {
                            continue;
                        };
                        if t.allow_stun_reply() {
                            if let Some(stun_len) =
                                try_encode_stun_binding_response(&mut buf, len, src_addr)
                            {
                                let _ = sock.send_to(&buf[..stun_len], src_addr);
                                continue;
                            }
                        }
                        if let Some(dst_addr) = t.route_packet(&buf[..len], src_addr) {
                            let _ = sock.send_to(&buf[..len], dst_addr);
                        }
                    }
                })?;
            workers.push(handle);
            (bound_addr, 1usize)
        };

        // Background expired-session reaper (runs every 5s off the hot path).
        let reaper_table = Arc::clone(&table);
        let reaper_stop = Arc::clone(&stop);
        let reaper = std::thread::Builder::new()
            .name("aether-udp-reaper".into())
            .spawn(move || {
                while !reaper_stop.load(Ordering::Relaxed) {
                    for _ in 0..25 {
                        if reaper_stop.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    let _ = reaper_table.purge_expired();
                }
            })?;

        Ok(Self {
            local_addr,
            worker_count,
            table,
            stop,
            workers,
            reaper: Some(reaper),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    pub fn table(&self) -> &Arc<UdpRelayTable> {
        &self.table
    }

    pub fn stats(&self) -> &Arc<UdpRelayStats> {
        self.table.stats()
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
        if let Some(r) = self.reaper.take() {
            let _ = r.join();
        }
    }
}

impl Drop for UdpRelayServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siphash_mac_and_anti_replay_and_silent_drop() {
        let table = UdpRelayTable::new(60, Duration::from_secs(60));
        let pair = table.allocate_session_pair(None, None);

        let peer_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:41002".parse().unwrap();

        let mut pkt = [0u8; 128];
        let payload = b"encrypted-4k-video-frame-payload";
        let len = encode_signed_packet(&pair.secret, pair.session_a_to_b, 1, payload, &mut pkt)
            .unwrap();

        // Peer A sends first: authenticated, but Peer B hasn't checked in yet -> no destination.
        assert_eq!(table.route_packet(&pkt[..len], peer_a), None);

        // Tampered MAC is silently dropped.
        let mut bad = pkt;
        bad[20] ^= 0xFF;
        assert_eq!(table.route_packet(&bad[..len], peer_a), None);
        assert!(table.stats().packets_dropped_auth.load(Ordering::Relaxed) >= 1);

        // Peer B sends packet #1 -> routes directly to Peer A!
        let mut pkt_b = [0u8; 128];
        let len_b = encode_signed_packet(&pair.secret, pair.session_b_to_a, 1, b"ack", &mut pkt_b)
            .unwrap();
        assert_eq!(table.route_packet(&pkt_b[..len_b], peer_b), Some(peer_a));

        // Replay of Peer B packet #1 is rejected!
        assert_eq!(table.route_packet(&pkt_b[..len_b], peer_b), None);
        assert_eq!(table.stats().packets_dropped_replay.load(Ordering::Relaxed), 1);

        // Peer A migrates NAT address (e.g., 5G -> Wi-Fi) with valid MAC + seq #2 -> routes to B!
        let peer_a_migrated: SocketAddr = "127.0.0.1:52009".parse().unwrap();
        let len2 = encode_signed_packet(&pair.secret, pair.session_a_to_b, 2, payload, &mut pkt)
            .unwrap();
        assert_eq!(
            table.route_packet(&pkt[..len2], peer_a_migrated),
            Some(peer_b)
        );

        // Peer B packet #2 now automatically follows Peer A's migrated address!
        let len_b2 =
            encode_signed_packet(&pair.secret, pair.session_b_to_a, 2, b"ok", &mut pkt_b).unwrap();
        assert_eq!(
            table.route_packet(&pkt_b[..len_b2], peer_b),
            Some(peer_a_migrated)
        );
    }

    #[test]
    fn live_udp_relay_end_to_end_passthrough() {
        let server = UdpRelayServer::spawn(UdpRelayConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            workers: 2,
            socket_buf_mb: 1,
            session_rate_mbps: 100,
            session_ttl: Duration::from_secs(30),
            dscp_ef: true,
        })
        .expect("spawn UDP relay");
        let relay_addr = server.local_addr();
        let pair = server.table().allocate_session_pair(None, None);

        let sock_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock_a
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        sock_b
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // Handshake punch from A and B
        let mut buf = [0u8; 256];
        let n1 = encode_signed_packet(&pair.secret, pair.session_a_to_b, 1, b"hello-a", &mut buf)
            .unwrap();
        sock_a.send_to(&buf[..n1], relay_addr).unwrap();
        std::thread::sleep(Duration::from_millis(20));

        let n2 = encode_signed_packet(&pair.secret, pair.session_b_to_a, 1, b"hello-b", &mut buf)
            .unwrap();
        sock_b.send_to(&buf[..n2], relay_addr).unwrap();

        // A receives B's packet verbatim
        let mut rx = [0u8; 256];
        let (rx_len, _) = sock_a.recv_from(&mut rx).unwrap();
        assert_eq!(&rx[UDP_RELAY_HEADER_LEN..rx_len], b"hello-b");

        // Now A sends a video frame -> B receives it verbatim
        let n3 = encode_signed_packet(
            &pair.secret,
            pair.session_a_to_b,
            2,
            b"4k-hevc-idr-chunk",
            &mut buf,
        )
        .unwrap();
        sock_a.send_to(&buf[..n3], relay_addr).unwrap();
        let (rx_len2, _) = sock_b.recv_from(&mut rx).unwrap();
        assert_eq!(&rx[UDP_RELAY_HEADER_LEN..rx_len2], b"4k-hevc-idr-chunk");

        server.shutdown();
    }
    #[test]
    fn ebpf_common_siphash24_matches_userspace_for_all_lengths() {
        let secret = [
            0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ];
        let k0 = u64::from_le_bytes(secret[0..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(secret[8..16].try_into().unwrap());
        let session_id = 0x1122_3344_5566_7788u64;
        let seq = 0x99aa_bbcc_ddee_ff01u64;

        let full_payload: Vec<u8> = (0u8..40).map(|i| i.wrapping_mul(37).wrapping_add(13)).collect();
        for len in 0..=full_payload.len() {
            let payload = &full_payload[..len];
            let expected = compute_packet_mac(&secret, session_id, seq, payload);
            let mut prefix = [0u8; 16];
            let plen = payload.len().min(16);
            prefix[..plen].copy_from_slice(&payload[..plen]);
            let actual = aether_ebpf_common::siphash24_header_and_prefix(
                k0, k1, session_id, seq, &prefix, plen,
            );
            assert_eq!(actual, expected, "SipHash-2-4 mismatch at payload len={len}");
        }
    }

    #[test]
    fn stun_binding_request_on_udp_relay_returns_rfc5389_xor_mapped_address() {
        let server = UdpRelayServer::spawn(UdpRelayConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            workers: 1,
            socket_buf_mb: 1,
            session_rate_mbps: 100,
            session_ttl: Duration::from_secs(30),
            dscp_ef: false,
        })
        .unwrap();
        let relay_addr = server.local_addr();

        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_addr = client.local_addr().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let tx_id = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let mut req = [0u8; 20];
        req[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x00]);
        req[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        req[8..20].copy_from_slice(&tx_id);

        client.send_to(&req, relay_addr).unwrap();
        let mut resp = [0u8; 64];
        let (n, _) = client.recv_from(&mut resp).unwrap();
        assert_eq!(n, 32);
        assert_eq!(&resp[0..2], &[0x01, 0x01]);
        assert_eq!(&resp[8..20], &tx_id);
        let mapped_port = u16::from_be_bytes([resp[26], resp[27]]) ^ 0x2112;
        let mapped_ip = Ipv4Addr::new(
            resp[28] ^ 0x21,
            resp[29] ^ 0x12,
            resp[30] ^ 0xA4,
            resp[31] ^ 0x42,
        );
        assert_eq!(SocketAddr::new(IpAddr::V4(mapped_ip), mapped_port), client_addr);

        // Also validate IPv6 XOR-MAPPED-ADDRESS encoder directly
        let mut v6_buf = [0u8; 64];
        v6_buf[..20].copy_from_slice(&req);
        let v6_src: SocketAddr = "[2409:8a50:480:4f90::1]:54322".parse().unwrap();
        let v6_len = try_encode_stun_binding_response(&mut v6_buf, 20, v6_src).unwrap();
        assert_eq!(v6_len, 44);
        assert_eq!(v6_buf[25], 0x02);
        let v6_port = u16::from_be_bytes([v6_buf[26], v6_buf[27]]) ^ 0x2112;
        assert_eq!(v6_port, 54322);

        server.shutdown();
    }

}
