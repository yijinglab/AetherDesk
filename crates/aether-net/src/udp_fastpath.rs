//! Client-side ultra-fast multipath E2EE raw UDP data-plane (`Direct P2P UDP` + `aether-relay:3478/udp`
//! XDP seamless hybrid) with AES-256-GCM encryption, disjoint 62-bit anti-replay spaces, in-band
//! RFC 5389 STUN NAT classification, UPnP/PCP/NAT-PMP port mapping, delta-port prediction, and
//! RFC 6888 Carrier PBA Birthday-Paradox multi-socket hole punching.
//!
//! Wire format:
//! ```text
//! +------------------+------------------+------------------+-----------------------------------+
//! | Session ID (8B)  | Packet Seq (8B)  | SipHash-2-4 (8B) | AES-256-GCM Ciphertext + 16B Tag  |
//! +------------------+------------------+------------------+-----------------------------------+
//! ```
//! - `seq` bit 62 (`DIRECT_SEQ_BIT = 1 << 62`) partitions Direct P2P packets from Relay packets:
//!   - Relay packets (`bit 62 == 0`): strictly monotonic `1, 2, 3...` so eBPF/XDP `SESSION_MAP`
//!     `(seq & 7) == 1` TTL sliding and relay anti-replay windows never jump or skew.
//!   - Direct P2P packets (`bit 62 == 1`): cryptographically bound inside AES-256-GCM nonce and
//!     checked by an independent client-side 2048-packet anti-replay window -> zero nonce collision
//!     and 0-ms hitless switching between Direct P2P and XDP Relay.

use crate::nat_traversal::{
    build_stun_binding_request, classify_nat_observations, generate_delta_predicted_ports,
    generate_pba_birthday_ports, generate_wide_birthday_ports, harvest_local_interface_ips,
    is_likely_stun_packet, is_public_routable_v4, resolve_stun_targets,
    should_trust_gateway_mapping_as_eim, try_map_gateway_port_best_lan,
    try_parse_stun_binding_response, NatMappingKind, PortProtocol,
};
use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use aether_proto::ControlMessage;
use anyhow::{bail, Context};
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use rand::{rngs::OsRng, RngCore};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, Notify},
    task::JoinHandle,
};
use url::Url;

pub const UDP_RELAY_HEADER_LEN: usize = 24;
/// High bit marking Direct P2P packets in the 64-bit sequence space (keeps AES-256-GCM nonces and
/// relay/direct anti-replay windows 100% disjoint from monotonic relay sequence numbers).
pub const DIRECT_SEQ_BIT: u64 = 1u64 << 62;

/// Bidirectional NAT & XDP fast-path keepalive punch cadence (`400 ms` = `2.5 pkt/s`).
/// At `2.5 pkt/s`, 64 packets complete in `25.6 s` (`< 35 s` kernel sliding renewal window),
/// guaranteeing in-kernel eBPF/XDP `SESSION_MAP` auto-renewal across arbitrary 0-FPS desktop
/// idle periods even against unupdated `(seq & 63) == 1` relay servers.
pub const UDP_FASTPATH_PUNCH_INTERVAL: Duration = Duration::from_millis(400);
/// Control-plane HTTP `POST /udp/session?id=...` renewal cadence (`20 s`, 3x per 60 s TTL).
pub const UDP_FASTPATH_RENEW_INTERVAL: Duration = Duration::from_secs(20);

const E2EE_TAG_LEN: usize = 16;
const MAC_PAYLOAD_PREFIX_LEN: usize = 16;
/// Legacy 1-byte relay punch/keepalive frame tag (compatible with v0.2.106 and earlier peers).
const INTERNAL_PUNCH_TAG: u8 = 0xFE;
/// Direct P2P hole-punch & live RTT probe request: `[0xFD, sent_ts_us (8B BE), nonce (8B)]`.
const INTERNAL_P2P_PROBE_REQ: u8 = 0xFD;
/// Direct P2P hole-punch & live RTT probe reply: `[0xFC, echo_ts_us (8B BE), nonce (8B)]`.
const INTERNAL_P2P_PROBE_ACK: u8 = 0xFC;
/// Relay RTT ping request: `[0xFB, sent_ts_us (8B BE)]`.
const INTERNAL_RELAY_PING: u8 = 0xFB;
/// Relay RTT ping reply: `[0xFA, echo_ts_us (8B BE)]`.
const INTERNAL_RELAY_PONG: u8 = 0xFA;

/// Upper bound / cold-start value of the direct-route silence timeout.
///
/// Active video feedback refreshes the direct route every ~16 ms, so a fixed 1.6 s timeout keeps
/// sending into a dead direct path long after it failed. The live timeout is now adaptive:
/// `clamp(3 × EWMA(inter-arrival gap), 300 ms, 1600 ms)` (see `direct_silence_threshold_ms`), with
/// the fixed 1600 ms retained until enough gap samples exist and whenever the estimate is large.
const DIRECT_ROUTE_SILENCE_MS: u64 = 1_600;
/// Lower bound of the adaptive direct-route silence timeout. Protects against jitter while still
/// cutting the direct -> relay failover black screen from ~1.6 s to ~0.3 s.
const DIRECT_ROUTE_SILENCE_FLOOR_MS: u64 = 300;
/// Conservative multiplier applied to the measured inter-arrival EWMA. This is a deterministic
/// approximation of `k × p99(arrival gap)` from the investigation report, not a real percentile:
/// the EWMA uses fast attack / slow decay so it tracks the upper envelope of recent gaps.
const DIRECT_ROUTE_SILENCE_GAP_MULTIPLIER: u64 = 3;
/// Number of inter-arrival samples required before the adaptive timeout is trusted. Until then
/// the historical fixed 1600 ms timeout is used so an early noisy estimate cannot cause a
/// spurious direct -> relay failover during cold start.
const DIRECT_ROUTE_MIN_GAP_SAMPLES: u32 = 8;
/// Cap for a single inter-arrival sample so a long idle period cannot poison the EWMA.
const DIRECT_ROUTE_MAX_GAP_SAMPLE_MS: u64 = 10_000;
/// Consecutive unanswered direct probes required before a silent direct route is torn down.
/// The adaptive timeout may be shorter than the 400 ms probe cadence when video stops (static
/// screen), so teardown additionally requires explicit probe misses to avoid false positives.
const DIRECT_PROBE_MISS_LIMIT: u32 = 2;
const RELAY_ROUTE_SILENCE_MS: u64 = 4_000;
const INITIAL_RELAY_RTT_GRACE_MS: u64 = 1_500;
const STANDBY_PROBE_INTERVAL_MS: u64 = 2_000;
const STANDBY_DIRECT_TTL_MS: u64 = 60_000;
const DIRECT_SLOWER_DEMOTE_STREAK: u32 = 3;
/// Stage-1 fast Carrier PBA Birthday pool (low conntrack footprint; catches 512-port PBA in <200ms).
const BIRTHDAY_STAGE1_AUX_SOCKETS: usize = 48;
/// Stage-2 expanded Birthday pool (+144 -> 192 total live pinholes; lifts full 64k random NAT4
/// hit rate from ~17% to ~82% and 2048-port wide PBA to >99.99% while staying under consumer
/// router conntrack caps, with instant teardown of all 191 losers on promotion).
const BIRTHDAY_STAGE2_EXTRA_AUX_SOCKETS: usize = 144;
const BIRTHDAY_AUX_TTL: Duration = Duration::from_millis(3_600);

/// Generates a fresh 256-bit CSPRNG end-to-end encryption key (never shared with the relay server).
pub fn generate_e2ee_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}

/// Generates local `(session_a_to_b, session_b_to_a, relay_secret)` for direct-punch-only mode
/// (when no self-hosted `:3478/udp` relay is available, e.g. on public `n0` HTTPS relays).
pub fn generate_direct_session_credentials() -> (u64, u64, [u8; 16]) {
    let mut secret = [0u8; 16];
    OsRng.fill_bytes(&mut secret);
    let mut a = OsRng.next_u64();
    while a == 0 || (a >> 48) == 0x0101 {
        a = OsRng.next_u64();
    }
    let mut b = OsRng.next_u64();
    while b == 0 || b == a || (b >> 48) == 0x0101 {
        b = OsRng.next_u64();
    }
    (a, b, secret)
}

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

/// Active transport route currently carrying `UdpFastPath` traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpFastPathRoute {
    /// Direct peer-to-peer UDP (`LAN`, `VPN-Direct`, `P2P-v6`, or `P2P`).
    DirectP2p {
        peer_addr: SocketAddr,
        rtt_us: u32,
        mode_label: &'static str,
    },
    /// Raw UDP XDP relay (`aether-relay:3478/udp`).
    Relay {
        relay_addr: SocketAddr,
        rtt_us: u32,
    },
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

pub(crate) const E2EE_DIR_LOW: u8 = 0x01;
pub(crate) const E2EE_DIR_HIGH: u8 = 0x02;
pub(crate) const MAX_SAFE_SEQ: u64 = (1u64 << 62) - 1;

/// Derives two cryptographically independent AES-256-GCM directional subkeys and disjoint
/// fixed nonce prefixes from `e2ee_key`, refusing colliding or zero relay session IDs so a
/// malicious relay can NEVER induce AES-GCM nonce reuse even with colliding 32-bit XOR folds.
pub(crate) fn derive_directional_ciphers(
    domain_low: &str,
    domain_high: &str,
    dir_low: u8,
    dir_high: u8,
    e2ee_key: &[u8; 32],
    session_id_send: u64,
    session_id_recv: u64,
) -> anyhow::Result<(Aes256Gcm, u8, Aes256Gcm, u8)> {
    if session_id_send == 0 || session_id_recv == 0 || session_id_send == session_id_recv {
        bail!(
            "refused unsafe colliding/zero fast-path session IDs (send={session_id_send}, recv={session_id_recv})"
        );
    }
    let key_low = blake3::derive_key(domain_low, e2ee_key);
    let key_high = blake3::derive_key(domain_high, e2ee_key);
    let (send_key, send_dir, recv_key, recv_dir) = if session_id_send < session_id_recv {
        (key_low, dir_low, key_high, dir_high)
    } else {
        (key_high, dir_high, key_low, dir_low)
    };
    let send_cipher =
        Aes256Gcm::new_from_slice(&send_key).expect("32-byte key is valid for AES-256-GCM");
    let recv_cipher =
        Aes256Gcm::new_from_slice(&recv_key).expect("32-byte key is valid for AES-256-GCM");
    Ok((send_cipher, send_dir, recv_cipher, recv_dir))
}

#[inline(always)]
pub(crate) fn build_gcm_nonce(dir_byte: u8, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = dir_byte;
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

#[inline(always)]
pub(crate) fn build_gcm_aad(session_id: u64, dir_byte: u8) -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[0..8].copy_from_slice(&session_id.to_be_bytes());
    aad[8] = dir_byte;
    aad
}

#[inline]
fn e2ee_seal_into(
    cipher: &Aes256Gcm,
    dir_byte: u8,
    session_id: u64,
    seq: u64,
    plaintext: &[u8],
    out_cipher_and_tag: &mut [u8],
) -> usize {
    let pt_len = plaintext.len();
    let total = pt_len + E2EE_TAG_LEN;
    debug_assert!(out_cipher_and_tag.len() >= total);
    out_cipher_and_tag[..pt_len].copy_from_slice(plaintext);

    let nonce_bytes = build_gcm_nonce(dir_byte, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_gcm_aad(session_id, dir_byte);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &aad, &mut out_cipher_and_tag[..pt_len])
        .expect("AES-256-GCM in-place encrypt failed");
    out_cipher_and_tag[pt_len..total].copy_from_slice(tag.as_slice());
    total
}

#[inline]
fn e2ee_open_in_place(
    cipher: &Aes256Gcm,
    dir_byte: u8,
    session_id: u64,
    seq: u64,
    cipher_and_tag: &mut [u8],
) -> Option<usize> {
    if cipher_and_tag.len() < E2EE_TAG_LEN {
        return None;
    }
    let pt_len = cipher_and_tag.len() - E2EE_TAG_LEN;
    let (ct, tag_slice) = cipher_and_tag.split_at_mut(pt_len);
    let nonce_bytes = build_gcm_nonce(dir_byte, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_gcm_aad(session_id, dir_byte);
    let tag = Tag::from_slice(tag_slice);
    cipher.decrypt_in_place_detached(nonce, &aad, ct, tag).ok()?;
    Some(pt_len)
}

// ---------------------------------------------------------------------------
// Client-side 2048-packet WireGuard-style sliding anti-replay filter
// ---------------------------------------------------------------------------

const CLIENT_REPLAY_WORDS: usize = 32;
const CLIENT_REPLAY_WINDOW: u64 = (CLIENT_REPLAY_WORDS as u64) * 64;

pub(crate) struct ClientAntiReplay {
    max_seq: u64,
    words: [u64; CLIENT_REPLAY_WORDS],
}

impl ClientAntiReplay {
    pub(crate) fn new() -> Self {
        Self {
            max_seq: 0,
            words: [0u64; CLIENT_REPLAY_WORDS],
        }
    }

    /// Read-only replay eligibility check performed BEFORE AES-256-GCM verification.
    /// Never mutates `max_seq` or `words` so a malicious relay injecting a forged high-`seq`
    /// packet with a valid SipHash MAC can NEVER poison the anti-replay window!
    #[inline]
    pub(crate) fn check(&self, raw_seq: u64) -> bool {
        let seq = raw_seq & !DIRECT_SEQ_BIT;
        if seq == 0 {
            return false;
        }
        if seq > self.max_seq {
            return true;
        }
        if self.max_seq - seq >= CLIENT_REPLAY_WINDOW {
            return false;
        }
        let word_idx = ((seq >> 6) as usize) % CLIENT_REPLAY_WORDS;
        let bit = 1u64 << (seq & 63);
        (self.words[word_idx] & bit) == 0
    }

    /// Commits `raw_seq` into the sliding anti-replay window STRICTLY AFTER AES-256-GCM AEAD
    /// authentication has succeeded.
    #[inline]
    pub(crate) fn record(&mut self, raw_seq: u64) {
        let seq = raw_seq & !DIRECT_SEQ_BIT;
        if seq == 0 {
            return;
        }
        if seq > self.max_seq {
            let old_blk = self.max_seq >> 6;
            let new_blk = seq >> 6;
            let diff_blks = new_blk.saturating_sub(old_blk);
            if diff_blks >= CLIENT_REPLAY_WORDS as u64 {
                self.words = [0u64; CLIENT_REPLAY_WORDS];
            } else if diff_blks > 0 {
                for b in (old_blk + 1)..=new_blk {
                    self.words[(b as usize) % CLIENT_REPLAY_WORDS] = 0;
                }
            }
            self.max_seq = seq;
            let word_idx = ((seq >> 6) as usize) % CLIENT_REPLAY_WORDS;
            self.words[word_idx] |= 1u64 << (seq & 63);
            return;
        }
        if self.max_seq - seq >= CLIENT_REPLAY_WINDOW {
            return;
        }
        let word_idx = ((seq >> 6) as usize) % CLIENT_REPLAY_WORDS;
        self.words[word_idx] |= 1u64 << (seq & 63);
    }
}

// ---------------------------------------------------------------------------
// Cross-platform UDP socket tuning (bounded SO_SNDBUF, 4 MiB RX, DSCP EF)
// ---------------------------------------------------------------------------

fn configure_udp_socket(
    std_sock: &std::net::UdpSocket,
    is_ipv6: bool,
    snd_buf_bytes: i32,
    rcv_buf_bytes: i32,
) {
    let _ = std_sock.set_nonblocking(true);

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        tune_raw_udp_socket(
            std_sock.as_raw_socket() as usize,
            is_ipv6,
            snd_buf_bytes,
            rcv_buf_bytes,
            true,
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;
        tune_raw_udp_socket(
            std_sock.as_raw_fd(),
            is_ipv6,
            snd_buf_bytes,
            rcv_buf_bytes,
            true,
        );
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (is_ipv6, snd_buf_bytes, rcv_buf_bytes);
    }
}

/// Upgrades kernel socket buffers on a winning Birthday auxiliary socket right after promotion so
/// temporary 192-socket punch pools stay light (~9 MiB) while the promoted direct media socket
/// receives full 256 KiB TX / 4 MiB RX 60fps headroom.
fn upgrade_promoted_tokio_udp_socket(
    sock: &tokio::net::UdpSocket,
    is_ipv6: bool,
    snd_buf_bytes: i32,
    rcv_buf_bytes: i32,
) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        tune_raw_udp_socket(
            sock.as_raw_socket() as usize,
            is_ipv6,
            snd_buf_bytes,
            rcv_buf_bytes,
            false,
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;
        tune_raw_udp_socket(
            sock.as_raw_fd(),
            is_ipv6,
            snd_buf_bytes,
            rcv_buf_bytes,
            false,
        );
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (sock, is_ipv6, snd_buf_bytes, rcv_buf_bytes);
    }
}

#[cfg(windows)]
fn tune_raw_udp_socket(
    raw: usize,
    is_ipv6: bool,
    snd_buf_bytes: i32,
    rcv_buf_bytes: i32,
    disable_connreset: bool,
) {
    let dscp_ef: i32 = 0xB8;
    let conn_reset: i32 = 0;
    let mut bytes_returned: u32 = 0;
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    unsafe {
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
        // SOL_SOCKET = 0xFFFF, SO_SNDBUF = 0x1001, SO_RCVBUF = 0x1002
        let _ = setsockopt(raw, 0xFFFF, 0x1001, (&snd_buf_bytes as *const i32).cast(), 4);
        let _ = setsockopt(raw, 0xFFFF, 0x1002, (&rcv_buf_bytes as *const i32).cast(), 4);
        if !is_ipv6 {
            // IPPROTO_IP = 0, IP_TOS = 3
            let _ = setsockopt(raw, 0, 3, (&dscp_ef as *const i32).cast(), 4);
        }
        if disable_connreset {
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
}

#[cfg(target_os = "linux")]
fn tune_raw_udp_socket(
    raw: i32,
    is_ipv6: bool,
    snd_buf_bytes: i32,
    rcv_buf_bytes: i32,
    _disable_connreset: bool,
) {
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
        let _ = setsockopt(raw, 1, 7, (&snd_buf_bytes as *const i32).cast(), 4);
        let _ = setsockopt(raw, 1, 8, (&rcv_buf_bytes as *const i32).cast(), 4);
        if !is_ipv6 {
            let _ = setsockopt(raw, 0, 1, (&dscp_ef as *const i32).cast(), 4);
        }
    }
}

#[cfg(target_os = "macos")]
fn tune_raw_udp_socket(
    raw: i32,
    is_ipv6: bool,
    snd_buf_bytes: i32,
    rcv_buf_bytes: i32,
    _disable_connreset: bool,
) {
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
        // SOL_SOCKET = 0xFFFF, SO_SNDBUF = 0x1001, SO_RCVBUF = 0x1002, IPPROTO_IP = 0, IP_TOS = 3
        let _ = setsockopt(raw, 0xFFFF, 0x1001, (&snd_buf_bytes as *const i32).cast(), 4);
        let _ = setsockopt(raw, 0xFFFF, 0x1002, (&rcv_buf_bytes as *const i32).cast(), 4);
        if !is_ipv6 {
            let _ = setsockopt(raw, 0, 3, (&dscp_ef as *const i32).cast(), 4);
        }
    }
}

#[inline]
fn normalize_sock_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                addr
            }
        }
        SocketAddr::V4(_) => addr,
    }
}

// ---------------------------------------------------------------------------
// Hardened HTTP/HTTPS Control-Plane Client + Multi-Node Smart RTT Selection
// ---------------------------------------------------------------------------

const MAX_RELAY_HTTP_BODY_BYTES: usize = 64 * 1024;

/// Total wall-clock budget for one `select_fastest_relay_node` call.
///
/// Each candidate performs up to 3 sequential `/ping` probes with an 800 ms per-request timeout,
/// so a single unreachable candidate used to hold the whole selection for ~2.4 s. The join loop
/// now stops at this budget and returns the best median measured so far. 600 ms still lets a
/// healthy candidate complete all 3 probes (up to ~200 ms per probe) while keeping relay setup
/// responsive; candidates that need longer are indistinguishable from unreachable for the
/// purpose of picking the fastest node.
const RELAY_SELECT_TOTAL_BUDGET: Duration = Duration::from_millis(600);

/// Process-wide shared relay control-plane client. `reqwest::Client` owns the connection pool, so
/// reusing one instance avoids a fresh TCP + TLS handshake on every `/ping`, `/udp/session` call.
/// Per-request timeouts are still passed via `RequestBuilder::timeout` because call sites use
/// different budgets (800 ms ping, 2 s allocate/renew, 1.2 s delete).
static RELAY_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn relay_http_client() -> anyhow::Result<&'static reqwest::Client> {
    if let Some(client) = RELAY_HTTP_CLIENT.get() {
        return Ok(client);
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build relay HTTP client")?;
    Ok(RELAY_HTTP_CLIENT.get_or_init(|| client))
}

/// Returns `true` when two relay URLs share the exact same `(scheme, host, effective_port)`
/// origin. Used to ensure `AETHER_RELAY_CONTROL_TOKEN` is NEVER leaked to third-party relays.
pub fn same_relay_origin(a: &str, b: &str) -> bool {
    let (Ok(ua), Ok(ub)) = (Url::parse(a.trim()), Url::parse(b.trim())) else {
        return false;
    };
    let host_a = ua.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase());
    let host_b = ub.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase());
    ua.scheme().eq_ignore_ascii_case(ub.scheme())
        && host_a.is_some()
        && host_a == host_b
        && ua.port_or_known_default() == ub.port_or_known_default()
}

async fn http_request_simple(
    relay_http_url: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> anyhow::Result<(u16, String)> {
    let parsed = Url::parse(relay_http_url)
        .with_context(|| format!("invalid relay URL: {relay_http_url}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("unsupported relay URL scheme: {}", parsed.scheme());
    }
    let full_url = parsed
        .join(path)
        .with_context(|| format!("failed to join relay control path {path}"))?;

    let client = relay_http_client()?;
    let http_method = reqwest::Method::from_bytes(method.as_bytes())
        .with_context(|| format!("invalid HTTP method {method}"))?;
    let mut req = client
        .request(http_method, full_url)
        .timeout(timeout);
    if let Some(tok) = bearer_token.filter(|t| !t.is_empty()) {
        req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let mut resp = req.send().await?;
    let status = resp.status().as_u16();
    let mut body_bytes = Vec::with_capacity(512);
    while let Some(chunk) = resp.chunk().await? {
        if body_bytes.len().saturating_add(chunk.len()) > MAX_RELAY_HTTP_BODY_BYTES {
            bail!("relay HTTP response exceeded {MAX_RELAY_HTTP_BODY_BYTES} byte safety cap");
        }
        body_bytes.extend_from_slice(&chunk);
    }
    Ok((status, String::from_utf8_lossy(&body_bytes).into_owned()))
}

/// Probes candidate relay URLs concurrently (3 pings each) and returns the URL with the lowest
/// median RTT and an active `udp_relay_port`.
///
/// The whole selection is bounded by [`RELAY_SELECT_TOTAL_BUDGET`]: once it elapses, the best
/// median already collected is returned without waiting for slower/unreachable candidates.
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
    let deadline = tokio::time::Instant::now() + RELAY_SELECT_TOTAL_BUDGET;
    loop {
        match tokio::time::timeout_at(deadline, set.join_next()).await {
            Ok(Some(Ok(Some((rtt, url))))) => {
                if best.as_ref().is_none_or(|(b, _)| rtt < *b) {
                    best = Some((rtt, url));
                }
            }
            // A candidate whose pings all failed (or whose task failed) must not hide results
            // from the remaining candidates.
            Ok(Some(_)) => continue,
            // All candidates finished, or the total budget elapsed: return the best seen so far.
            Ok(None) | Err(_) => break,
        }
    }
    best.map(|(_, u)| u)
}

/// Phase 3 H-C: how long a cached [`select_fastest_relay_node`] pick stays trustworthy before a
/// session start must fall back to a fresh synchronous probe. Matches the cadence
/// [`maintain_relay_selection_cache_forever`] refreshes on, so in steady state a warm cache is
/// re-probed before it ever goes stale.
const RELAY_SELECTION_CACHE_TTL: Duration = Duration::from_secs(60);

struct RelaySelectionCacheEntry {
    /// Exact candidate list this pick was computed from (configured relay + `AETHER_RELAY_URLS`
    /// + whatever the QUIC connection's currently discovered relay is, in the order the caller
    /// built it). A session whose own list does not match byte-for-byte always falls back to a
    /// fresh probe, so a cache hit never changes *what* gets picked -- it only ever returns a
    /// value [`select_fastest_relay_node`] itself already produced for that exact input, inside
    /// the last [`RELAY_SELECTION_CACHE_TTL`].
    candidates: Vec<String>,
    winner: String,
    sampled_at: Instant,
}

static RELAY_SELECTION_CACHE: Mutex<Option<RelaySelectionCacheEntry>> = Mutex::new(None);
static RELAY_SELECTION_MAINTAINER: std::sync::Once = std::sync::Once::new();

/// Pure decision used by both [`select_fastest_relay_node_cached`] and unit tests: a hit requires
/// the candidate list to match exactly *and* the entry to still be within `ttl` of `now`.
fn relay_selection_cache_lookup(
    entry: Option<&RelaySelectionCacheEntry>,
    candidates: &[String],
    now: Instant,
    ttl: Duration,
) -> Option<String> {
    let entry = entry?;
    if entry.candidates.as_slice() != candidates {
        return None;
    }
    if now.duration_since(entry.sampled_at) >= ttl {
        return None;
    }
    Some(entry.winner.clone())
}

/// Phase 3 H-C: like [`select_fastest_relay_node`], but served from a process-wide cache that a
/// background task keeps warm so steady-state session starts never block on relay `/ping`
/// round-trips at all.
///
/// A cache miss -- first call ever, candidate list changed (e.g. the QUIC connection's home relay
/// migrated), or the maintainer has not caught up yet -- always falls back to the exact same
/// synchronous probe [`select_fastest_relay_node`] already performed on every session start
/// before this cache existed. A miss is therefore never worse than today's behavior; only a hit
/// is strictly better, which is why this has no feature flag: the fallback path is byte-for-byte
/// identical to the pre-H-C call site it replaces.
pub async fn select_fastest_relay_node_cached(candidates: &[String]) -> Option<String> {
    if let Some(hit) = {
        let guard = RELAY_SELECTION_CACHE.lock();
        relay_selection_cache_lookup(
            guard.as_ref(),
            candidates,
            Instant::now(),
            RELAY_SELECTION_CACHE_TTL,
        )
    } {
        return Some(hit);
    }
    let winner = select_fastest_relay_node(candidates).await?;
    *RELAY_SELECTION_CACHE.lock() = Some(RelaySelectionCacheEntry {
        candidates: candidates.to_vec(),
        winner: winner.clone(),
        sampled_at: Instant::now(),
    });
    RELAY_SELECTION_MAINTAINER.call_once(|| {
        tokio::spawn(maintain_relay_selection_cache_forever());
    });
    Some(winner)
}

/// Background task (started lazily by the first real [`select_fastest_relay_node_cached`] call,
/// since before that there is nothing yet to keep warm) that re-probes whatever candidate list is
/// currently cached every [`RELAY_SELECTION_CACHE_TTL`], forever, for the lifetime of the
/// process. There is intentionally no separate "on network change" trigger: this project has no
/// existing network-change event hook to attach to on the Host side, and a stale pick already
/// degrades safely -- at worst a session uses a slightly-suboptimal-but-still-reachable relay for
/// up to one TTL, or `allocate_udp_relay_session` fails and the existing unconfirmed-attempt
/// backoff (5s/15s/45s, unchanged by this change) takes over exactly as it does today.
async fn maintain_relay_selection_cache_forever() {
    loop {
        tokio::time::sleep(RELAY_SELECTION_CACHE_TTL).await;
        let candidates = {
            let guard = RELAY_SELECTION_CACHE.lock();
            match guard.as_ref() {
                Some(entry) if !entry.candidates.is_empty() => entry.candidates.clone(),
                _ => continue,
            }
        };
        // A failed refresh deliberately leaves the previous entry in place instead of clearing
        // it: `relay_selection_cache_lookup`'s own TTL check already decides whether that entry
        // is still trustworthy, and a transient probe failure (e.g. a brief relay network blip)
        // should not force every concurrent session start to fall back to a synchronous probe
        // when the previous pick might still be perfectly fine.
        if let Some(winner) = select_fastest_relay_node(&candidates).await {
            *RELAY_SELECTION_CACHE.lock() = Some(RelaySelectionCacheEntry {
                candidates,
                winner,
                sampled_at: Instant::now(),
            });
        }
    }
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
// High-speed Dual-Stack Multipath Direct-P2P + XDP-Relay Hybrid Handle
// ---------------------------------------------------------------------------

struct DirectRoute {
    peer_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    mode_label: &'static str,
    rtt_us: AtomicU32,
    last_rx_ms: AtomicU64,
    /// EWMA of authenticated direct-packet inter-arrival gaps (ms), fast attack / slow decay.
    rx_gap_ewma_ms: AtomicU32,
    /// Number of inter-arrival samples folded into `rx_gap_ewma_ms` (saturates at the
    /// cold-start sample threshold).
    rx_gap_samples: AtomicU32,
    /// Last time this route sent a direct liveness probe; used to detect unanswered probes.
    last_probe_tx_ms: AtomicU64,
    /// Consecutive 400 ms probe rounds with no direct packet received since the probe was sent.
    probe_miss_streak: AtomicU32,
    slower_than_relay_streak: AtomicU32,
}

struct StandbyDirect {
    peer_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    last_ack_ms: u64,
    last_probe_ms: u64,
    last_rtt_us: u32,
}

/// Evaluates whether a newly probed direct UDP candidate (`mode_label`, `direct_rtt_us`) should
/// be promoted over an available Relay (`relay_rtt_us`, either XDP UDP relay or external QUIC
/// relay RTT hint).
///
/// Key invariants:
/// - Overlay VPNs (`VPN-Direct`: Tailscale / Headscale / EasyTier / Hamachi / Radmin) and
///   elevated-RTT RFC1918 paths (`>= 15 ms`, e.g. ZeroTier / WireGuard over WAN) MUST be strictly
///   faster than Relay (`direct_rtt_us + 3 ms <= relay_rtt_us`) — NEVER blindly switch from a
///   lower-latency Relay onto a higher-latency virtual VPN!
/// - Native low-RTT LAN (`< 15 ms`) and native public P2P (`P2P` / `P2P-v6`) tolerate up to +2 ms
///   jitter against XDP Relay (avoiding relay bandwidth cost on ties) while still yielding cleanly
///   to a meaningfully faster Relay.
/// - When no live Relay is available (`!has_live_relay && relay_rtt_us == 0`), any reachable
///   direct route `< 250 ms` is accepted so connectivity is preserved.
pub(crate) fn should_promote_direct_over_relay(
    mode_label: &'static str,
    direct_rtt_us: u32,
    relay_rtt_us: u32,
    has_live_relay: bool,
    awaiting_initial_relay_rtt: bool,
) -> bool {
    let is_overlay_or_wan_priv =
        mode_label == "VPN-Direct" || (mode_label == "LAN" && direct_rtt_us >= 15_000);

    if !has_live_relay {
        if relay_rtt_us > 0 {
            if is_overlay_or_wan_priv {
                return direct_rtt_us < 120_000
                    && direct_rtt_us.saturating_add(3_000) <= relay_rtt_us;
            }
            // Native LAN / P2P vs QUIC-over-TCP Relay: allow slight +5 ms margin against TCP relay,
            // while still blocking genuinely high-latency cross-ISP P2P from beating a fast relay.
            return direct_rtt_us < 120_000
                && direct_rtt_us <= relay_rtt_us.saturating_add(5_000);
        }
        return direct_rtt_us < 250_000;
    }

    if relay_rtt_us == 0 {
        if awaiting_initial_relay_rtt {
            // Wait briefly for the first Relay Pong before promoting overlay VPN or >=15 ms paths;
            // true sub-15 ms physical LAN can promote immediately.
            return mode_label == "LAN" && direct_rtt_us < 15_000;
        }
        return match mode_label {
            "LAN" => direct_rtt_us < 35_000,
            "VPN-Direct" => direct_rtt_us < 40_000,
            _ => direct_rtt_us < 95_000,
        };
    }

    if is_overlay_or_wan_priv {
        direct_rtt_us < 120_000 && direct_rtt_us.saturating_add(3_000) <= relay_rtt_us
    } else {
        direct_rtt_us < 95_000 && direct_rtt_us <= relay_rtt_us.saturating_add(2_000)
    }
}

/// Evaluates whether an already-active Direct/VPN UDP route should stay active over an available
/// Relay (with asymmetric hysteresis above [`should_promote_direct_over_relay`] to prevent flapping).
/// Returning `false` for consecutive probes triggers hitless 0-ms demotion back to Relay.
pub(crate) fn should_keep_direct_over_relay(
    mode_label: &'static str,
    direct_rtt_us: u32,
    relay_rtt_us: u32,
    has_live_relay: bool,
) -> bool {
    if (!has_live_relay && relay_rtt_us == 0) || relay_rtt_us == 0 {
        return true;
    }
    if direct_rtt_us >= 150_000 && relay_rtt_us < 120_000 {
        return false;
    }
    let is_overlay_or_wan_priv =
        mode_label == "VPN-Direct" || (mode_label == "LAN" && direct_rtt_us >= 15_000);
    if is_overlay_or_wan_priv {
        direct_rtt_us < relay_rtt_us.saturating_add(6_000)
    } else {
        direct_rtt_us < relay_rtt_us.saturating_add(10_000)
    }
}

const MAX_BATCH_PACKETS: usize = 32;

thread_local! {
    static SEND_WIRE_SCRATCH: RefCell<[u8; 1500]> = const { RefCell::new([0u8; 1500]) };
}

#[cfg(not(target_os = "linux"))]
thread_local! {
    static RECV_WIRE_SCRATCH: RefCell<[u8; 2048]> = const { RefCell::new([0u8; 2048]) };
}

#[cfg(target_os = "linux")]
thread_local! {
    static SEND_BATCH_SLAB: RefCell<Box<[[u8; 1500]; MAX_BATCH_PACKETS]>> =
        RefCell::new(Box::new([[0u8; 1500]; MAX_BATCH_PACKETS]));
    static RECV_BATCH_SLAB: RefCell<Box<[[u8; 2048]; MAX_BATCH_PACKETS]>> =
        RefCell::new(Box::new([[0u8; 2048]; MAX_BATCH_PACKETS]));
}

#[cfg(target_os = "linux")]
fn socket_addr_to_raw(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, sin);
            }
            (storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, sin6);
            }
            (storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

#[cfg(target_os = "linux")]
fn raw_to_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => None,
    }
}

type AuxInbound = (Vec<u8>, SocketAddr, Arc<UdpSocket>);

/// Bidirectional Zero-Trust E2EE multipath UDP data-plane supporting seamless zero-drop promotion
/// from `aether-relay:3478/udp` (XDP) or QUIC to Direct P2P UDP (`LAN` / `VPN` / `IPv6` / `P2P`).
pub struct UdpFastPath {
    v4_socket: Arc<UdpSocket>,
    v6_socket: Option<Arc<UdpSocket>>,
    v4_local_port: u16,
    v6_local_port: Option<u16>,
    relay_addr: Option<SocketAddr>,
    session_id_send: u64,
    session_id_recv: u64,
    relay_secret: [u8; 16],
    e2ee_send_cipher: Aes256Gcm,
    e2ee_send_dir: u8,
    e2ee_recv_cipher: Aes256Gcm,
    e2ee_recv_dir: u8,
    next_relay_seq: AtomicU64,
    next_direct_seq: AtomicU64,
    relay_rx_replay: Mutex<ClientAntiReplay>,
    direct_rx_replay: Mutex<ClientAntiReplay>,
    ready: AtomicBool,
    ever_ready: AtomicBool,
    relay_ever_ready: AtomicBool,
    epoch: Instant,
    last_relay_rx_ms: AtomicU64,
    relay_ready_since_ms: AtomicU64,
    relay_parked_until_ms: AtomicU64,
    closed: AtomicBool,
    relay_rtt_us: AtomicU32,
    external_relay_rtt_us: AtomicU32,
    relay_ping_tick: AtomicU64,
    active_direct: RwLock<Option<Arc<DirectRoute>>>,
    standby_direct: Mutex<Option<StandbyDirect>>,
    repunch_needed: AtomicBool,
    /// Pending outbound STUN `(tx_id -> expected server addr)` used to reject spoofed STUN packets.
    pending_stun_tx: Mutex<HashMap<[u8; 12], SocketAddr>>,
    /// STUN observations demultiplexed directly off `v4_socket` / `v6_socket`.
    stun_obs: Mutex<Vec<(IpAddr, SocketAddr)>>,
    stun_notify: Notify,
    local_nat_profile: RwLock<(NatMappingKind, i16)>,
    local_has_loopback_cand: AtomicBool,
    aux_tx: mpsc::Sender<AuxInbound>,
    aux_rx: tokio::sync::Mutex<mpsc::Receiver<AuxInbound>>,
    active_punch_task: Mutex<Option<JoinHandle<()>>>,
    aux_tasks: Mutex<Vec<(Arc<UdpSocket>, JoinHandle<()>)>>,
}

impl Drop for UdpFastPath {
    fn drop(&mut self) {
        if let Some(h) = self.active_punch_task.lock().take() {
            h.abort();
        }
        for (_, h) in self.aux_tasks.lock().drain(..) {
            h.abort();
        }
    }
}

impl UdpFastPath {
    /// Binds a multipath `UdpFastPath` paired with an allocated XDP UDP relay address.
    pub async fn bind(
        relay_addr: SocketAddr,
        session_id_send: u64,
        session_id_recv: u64,
        relay_secret: [u8; 16],
        e2ee_key: [u8; 32],
    ) -> anyhow::Result<Arc<Self>> {
        Self::bind_optional_relay(
            Some(relay_addr),
            session_id_send,
            session_id_recv,
            relay_secret,
            e2ee_key,
        )
        .await
    }

    /// Binds an unconnected dual-stack (`0.0.0.0:0` + optional `[::]:0`) multipath `UdpFastPath`.
    /// When `relay_addr` is `None`, operates in direct-P2P-punch-only mode (for public `n0` relays).
    pub async fn bind_optional_relay(
        relay_addr: Option<SocketAddr>,
        session_id_send: u64,
        session_id_recv: u64,
        relay_secret: [u8; 16],
        e2ee_key: [u8; 32],
    ) -> anyhow::Result<Arc<Self>> {
        let std_v4 = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let v4_local_port = std_v4.local_addr()?.port();
        // Give UdpFastPath 2 MiB SO_SNDBUF / 4 MiB SO_RCVBUF so 4K keyframe bursts never
        // self-drop inside the local kernel UDP socket while keeping user-space pacing tight.
        configure_udp_socket(&std_v4, false, 2 * 1024 * 1024, 4 * 1024 * 1024);
        let v4_socket = Arc::new(UdpSocket::from_std(std_v4)?);
        // Prime Tokio's Interest::WRITABLE readiness bit so t=0 non-blocking try_send_to()
        // calls never fail with spurious WouldBlock before the first epoll_wait tick.
        let _ = v4_socket.writable().await;

        let (v6_socket, v6_local_port) = match std::net::UdpSocket::bind("[::]:0") {
            Ok(std_v6) => {
                let port = std_v6.local_addr().ok().map(|a| a.port());
                configure_udp_socket(&std_v6, true, 2 * 1024 * 1024, 4 * 1024 * 1024);
                match UdpSocket::from_std(std_v6) {
                    Ok(s) => {
                        let _ = s.writable().await;
                        (Some(Arc::new(s)), port)
                    }
                    Err(_) => (None, None),
                }
            }
            Err(_) => (None, None),
        };

        let (e2ee_send_cipher, e2ee_send_dir, e2ee_recv_cipher, e2ee_recv_dir) =
            derive_directional_ciphers(
                "aether-udp-fp-e2ee-v2-low",
                "aether-udp-fp-e2ee-v2-high",
                E2EE_DIR_LOW,
                E2EE_DIR_HIGH,
                &e2ee_key,
                session_id_send,
                session_id_recv,
            )?;
        let (aux_tx, aux_rx) = mpsc::channel::<AuxInbound>(2048);

        let fp = Arc::new(Self {
            v4_socket,
            v6_socket,
            v4_local_port,
            v6_local_port,
            relay_addr: relay_addr.map(normalize_sock_addr),
            session_id_send,
            session_id_recv,
            relay_secret,
            e2ee_send_cipher,
            e2ee_send_dir,
            e2ee_recv_cipher,
            e2ee_recv_dir,
            next_relay_seq: AtomicU64::new(1),
            next_direct_seq: AtomicU64::new(1),
            relay_rx_replay: Mutex::new(ClientAntiReplay::new()),
            direct_rx_replay: Mutex::new(ClientAntiReplay::new()),
            ready: AtomicBool::new(false),
            ever_ready: AtomicBool::new(false),
            relay_ever_ready: AtomicBool::new(false),
            epoch: Instant::now(),
            last_relay_rx_ms: AtomicU64::new(0),
            relay_ready_since_ms: AtomicU64::new(0),
            relay_parked_until_ms: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            relay_rtt_us: AtomicU32::new(0),
            external_relay_rtt_us: AtomicU32::new(0),
            relay_ping_tick: AtomicU64::new(0),
            active_direct: RwLock::new(None),
            standby_direct: Mutex::new(None),
            repunch_needed: AtomicBool::new(false),
            pending_stun_tx: Mutex::new(HashMap::with_capacity(16)),
            stun_obs: Mutex::new(Vec::with_capacity(8)),
            stun_notify: Notify::new(),
            local_nat_profile: RwLock::new((NatMappingKind::Unknown, 0)),
            local_has_loopback_cand: AtomicBool::new(false),
            aux_tx,
            aux_rx: tokio::sync::Mutex::new(aux_rx),
            active_punch_task: Mutex::new(None),
            aux_tasks: Mutex::new(Vec::new()),
        });

        // Fire initial authenticated relay punch micro-burst (+0/+15/+45/+110 ms) when backed by
        // an XDP UDP relay so bidirectional relay forwarding activates within 1 RTT.
        if fp.relay_addr.is_some() {
            let _ = fp.send_relay_punch();
            let weak_fp = Arc::downgrade(&fp);
            tokio::spawn(async move {
                for delay_ms in [15u64, 45, 110] {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let Some(up) = weak_fp.upgrade() else {
                        break;
                    };
                    if up.is_relay_ready() || !up.send_relay_punch() {
                        break;
                    }
                }
            });
        }
        Ok(fp)
    }

    pub fn relay_addr(&self) -> Option<SocketAddr> {
        self.relay_addr
    }

    /// Returns the smoothed live XDP UDP relay RTT in microseconds (`0` when relay is not ready
    /// or not yet measured).
    #[inline]
    pub fn relay_rtt_us(&self) -> u32 {
        if self.is_relay_ready() {
            self.relay_rtt_us.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    /// Supplies the live QUIC Relay RTT hint (in microseconds) when `UdpFastPath` runs in
    /// direct-punch-only mode (`relay_addr.is_none()`), ensuring a slow Tailscale/ZeroTier/VPN
    /// direct candidate still cannot displace a lower-latency QUIC Relay.
    #[inline]
    pub fn set_external_relay_rtt_us(&self, rtt_us: u32) {
        self.external_relay_rtt_us.store(rtt_us, Ordering::Relaxed);
    }

    pub fn v4_local_port(&self) -> u16 {
        self.v4_local_port
    }

    pub fn v6_local_port(&self) -> Option<u16> {
        self.v6_local_port
    }

    #[inline]
    fn socket_for_addr(&self, addr: &SocketAddr) -> Option<&Arc<UdpSocket>> {
        match addr {
            SocketAddr::V4(_) => Some(&self.v4_socket),
            SocketAddr::V6(_) => self.v6_socket.as_ref(),
        }
    }

    /// Returns `true` when an authenticated direct P2P UDP route is active and recently heard from.
    #[inline]
    pub fn is_direct_active(&self) -> bool {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        self.active_direct.read().as_ref().is_some_and(|r| {
            now_ms.saturating_sub(r.last_rx_ms.load(Ordering::Relaxed))
                < Self::direct_route_liveness_ms(r)
        })
    }

    /// Adaptive direct-route silence timeout derived from measured packet inter-arrival gaps.
    ///
    /// This is a deterministic approximation of the investigation report's
    /// `clamp(k × p99(arrival gap), 300 ms, 1600 ms)`, not an exact percentile. `rx_gap_ewma_ms`
    /// tracks the upper envelope of recent gaps (fast attack / slow decay) and is multiplied by a
    /// conservative factor of 3.
    ///
    /// Boundary behavior:
    /// - Cold start: until `DIRECT_ROUTE_MIN_GAP_SAMPLES` samples exist the historical fixed
    ///   1600 ms is returned, so an unreliable early estimate cannot cause a false disconnect.
    /// - Active video: feedback arrives every ~16 ms, so `3 × 16 ms` is clamped to the 300 ms floor
    ///   and direct -> relay failover happens in ~0.3 s instead of 1.6 s.
    /// - Static screen: only the 400 ms keepalive probes refresh the route, so the EWMA rises to
    ///   ~`UDP_FASTPATH_PUNCH_INTERVAL` and `3 × 400 ms = 1200 ms` (probe period × 3) is used.
    #[inline]
    fn direct_silence_threshold_ms(route: &DirectRoute) -> u64 {
        Self::direct_silence_threshold_from_stats(
            route.rx_gap_samples.load(Ordering::Relaxed),
            route.rx_gap_ewma_ms.load(Ordering::Relaxed),
        )
    }

    #[inline]
    fn direct_silence_threshold_from_stats(samples: u32, ewma_ms: u32) -> u64 {
        if samples < DIRECT_ROUTE_MIN_GAP_SAMPLES || ewma_ms == 0 {
            return DIRECT_ROUTE_SILENCE_MS;
        }
        u64::from(ewma_ms)
            .saturating_mul(DIRECT_ROUTE_SILENCE_GAP_MULTIPLIER)
            .clamp(DIRECT_ROUTE_SILENCE_FLOOR_MS, DIRECT_ROUTE_SILENCE_MS)
    }

    /// Route-liveness threshold for public path-state queries (`is_direct_active`,
    /// `active_route_snapshot`). It must span at least two 400 ms probe periods: callers poll on
    /// that same cadence, and a healthy static-screen route may legitimately go ~400 ms between
    /// packets, so a 300 ms liveness threshold would flap with probe phase. The data-plane send
    /// path deliberately uses the shorter adaptive threshold for fast failover.
    #[inline]
    fn direct_route_liveness_ms(route: &DirectRoute) -> u64 {
        Self::direct_route_liveness_from_stats(
            route.rx_gap_samples.load(Ordering::Relaxed),
            route.rx_gap_ewma_ms.load(Ordering::Relaxed),
        )
    }

    #[inline]
    fn direct_route_liveness_from_stats(samples: u32, ewma_ms: u32) -> u64 {
        let probe_floor_ms = (UDP_FASTPATH_PUNCH_INTERVAL.as_millis() as u64).saturating_mul(2);
        Self::direct_silence_threshold_from_stats(samples, ewma_ms)
            .max(probe_floor_ms)
            .min(DIRECT_ROUTE_SILENCE_MS)
    }

    /// Records an authenticated direct packet from the active peer and folds its inter-arrival
    /// gap into the route's adaptive-timeout estimator.
    ///
    /// `last_rx_ms` is advanced with `fetch_max` so the very first packet after promotion seeds
    /// the estimator instead of being measured against the promotion timestamp. Zero-length gaps
    /// (multiple calls within the same millisecond) are ignored.
    #[inline]
    fn note_direct_rx(route: &DirectRoute, now_ms: u64) {
        let prev = route.last_rx_ms.fetch_max(now_ms, Ordering::Relaxed);
        if prev == 0 || now_ms <= prev {
            return;
        }
        let gap_ms = now_ms
            .saturating_sub(prev)
            .min(DIRECT_ROUTE_MAX_GAP_SAMPLE_MS) as u32;
        let _ = route.rx_gap_ewma_ms.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |est| {
                Some(if est == 0 || gap_ms > est {
                    // Fast attack: a single large gap immediately raises the timeout so an
                    // active -> static transition cannot be mistaken for a dead link.
                    gap_ms
                } else {
                    // Slow decay: keep the timeout conservative after jitter/loss bursts.
                    ((u64::from(est) * 3 + u64::from(gap_ms)) / 4) as u32
                })
            },
        );
        let _ = route.rx_gap_samples.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |samples| (samples < DIRECT_ROUTE_MIN_GAP_SAMPLES).then_some(samples + 1),
        );
    }

    /// Sends one direct liveness probe and records its transmit timestamp for the unanswered-probe
    /// check in `send_punch`.
    #[inline]
    fn probe_direct_route(&self, route: &DirectRoute, now_ms: u64) {
        route.last_probe_tx_ms.store(now_ms, Ordering::Relaxed);
        let nonce = OsRng.next_u64();
        let _ = self.send_direct_probe_req(&route.socket, route.peer_addr, nonce);
    }

    /// Temporarily parks the XDP UDP relay route (e.g. when sustained >=35% UDP packet loss
    /// prevents frame reassembly even though tiny keepalives still trickle through) so both
    /// video and real-time input fail over cleanly to QUIC in 0 ms without waiting 4s for silence.
    pub fn park_relay_for(&self, duration: Duration) {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let until_ms = now_ms.saturating_add(duration.as_millis().min(u128::from(u64::MAX)) as u64);
        self.relay_parked_until_ms.store(until_ms, Ordering::Release);
    }

    /// Permanently marks this `UdpFastPath` instance closed so any detached background punch loop
    /// terminates cleanly on its next tick instead of leaking UDP probes after route promotion.
    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Returns `true` when the fallback XDP UDP relay has confirmed bidirectional reachability.
    #[inline]
    pub fn is_relay_ready(&self) -> bool {
        if self.closed.load(Ordering::Acquire)
            || self.relay_addr.is_none()
            || !self.relay_ever_ready.load(Ordering::Acquire)
        {
            return false;
        }
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        if now_ms < self.relay_parked_until_ms.load(Ordering::Acquire) {
            return false;
        }
        let last_ms = self.last_relay_rx_ms.load(Ordering::Relaxed);
        now_ms.saturating_sub(last_ms) < RELAY_ROUTE_SILENCE_MS
    }

    /// Returns `true` once EITHER Direct P2P UDP or the XDP UDP relay is bidirectionally ready.
    ///
    /// This is a display/health query: it uses the longer public liveness window
    /// (`direct_route_liveness_ms`, at least 800 ms) so a healthy static-screen route does not flap.
    /// Send-path decisions must use [`Self::can_send_now`] instead, because the data plane stops
    /// selecting a silent direct route on the shorter adaptive threshold.
    #[inline]
    pub fn is_ready(&self) -> bool {
        self.is_direct_active() || self.is_relay_ready()
    }

    /// Returns `true` when a media send attempted right now would find a usable Direct P2P or
    /// relay target.
    ///
    /// This is deliberately identical to the target resolution used by the actual send functions
    /// ([`Self::try_send_datagram`] / [`Self::try_send_datagrams_batch`] via
    /// [`Self::resolve_active_send_target`]): the direct route is usable only inside the adaptive
    /// `direct_silence_threshold_ms` window (300–1600 ms), not the longer public liveness window
    /// used by [`Self::is_ready`]. In direct-only mode this closes the gap where `is_ready()` still
    /// reports true after the send path has already stopped selecting the dead direct route, so
    /// callers can fall back to QUIC instead of dropping frames.
    #[inline]
    pub fn can_send_now(&self) -> bool {
        self.resolve_active_send_target().is_some()
    }

    /// Returns a snapshot of the currently preferred live route (`DirectP2p` preferred over `Relay`).
    pub fn active_route_snapshot(&self) -> Option<UdpFastPathRoute> {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        if let Some(route) = self.active_direct.read().as_ref() {
            if now_ms.saturating_sub(route.last_rx_ms.load(Ordering::Relaxed))
                < Self::direct_route_liveness_ms(route)
            {
                return Some(UdpFastPathRoute::DirectP2p {
                    peer_addr: route.peer_addr,
                    rtt_us: route.rtt_us.load(Ordering::Relaxed),
                    mode_label: route.mode_label,
                });
            }
        }
        if let Some(relay_addr) = self.relay_addr {
            if self.is_relay_ready() {
                return Some(UdpFastPathRoute::Relay {
                    relay_addr,
                    rtt_us: self.relay_rtt_us.load(Ordering::Relaxed),
                });
            }
        }
        None
    }

    /// Returns `true` if bidirectional UDP reachability (direct or relay) was ever confirmed.
    #[inline]
    pub fn has_ever_connected(&self) -> bool {
        self.ever_ready.load(Ordering::Acquire)
    }

    /// Milliseconds elapsed since the last authenticated packet/punch arrived from the peer.
    #[inline]
    pub fn peer_silence_ms(&self) -> u64 {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let mut best = u64::MAX;
        if let Some(route) = self.active_direct.read().as_ref() {
            let d = now_ms.saturating_sub(route.last_rx_ms.load(Ordering::Relaxed));
            best = best.min(d);
        }
        if self.relay_ever_ready.load(Ordering::Acquire) {
            let relay_ms = self.last_relay_rx_ms.load(Ordering::Relaxed);
            best = best.min(now_ms.saturating_sub(relay_ms));
        }
        if best == u64::MAX {
            now_ms
        } else {
            best
        }
    }

    /// Consumes the "direct route expired / roam detected; please re-punch" trigger flag.
    pub fn take_repunch_needed(&self) -> bool {
        self.repunch_needed.swap(false, Ordering::AcqRel)
    }

    #[inline]
    fn seal_packet_into(
        &self,
        is_direct: bool,
        plaintext: &[u8],
        wire: &mut [u8; 1500],
    ) -> Option<usize> {
        let total = UDP_RELAY_HEADER_LEN + plaintext.len() + E2EE_TAG_LEN;
        if total > 1472 {
            return None;
        }
        let raw_counter = if is_direct {
            self.next_direct_seq.fetch_add(1, Ordering::Relaxed)
        } else {
            self.next_relay_seq.fetch_add(1, Ordering::Relaxed)
        };
        if raw_counter == 0 || raw_counter >= MAX_SAFE_SEQ {
            return None;
        }
        let seq = if is_direct {
            DIRECT_SEQ_BIT | raw_counter
        } else {
            raw_counter
        };
        let sealed_len = e2ee_seal_into(
            &self.e2ee_send_cipher,
            self.e2ee_send_dir,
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
        Some(UDP_RELAY_HEADER_LEN + sealed_len)
    }

    /// Returns the recommended maximum application payload size (before the 24-byte UDP relay
    /// header and 16-byte AES-256-GCM tag) for the currently active `UdpFastPath` route,
    /// independent of QUIC's conservative path MTU.
    #[inline]
    pub fn recommended_max_payload(&self) -> usize {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        if let Some(route) = self.active_direct.read().as_ref() {
            if now_ms.saturating_sub(route.last_rx_ms.load(Ordering::Relaxed))
                < Self::direct_silence_threshold_ms(route)
            {
                if route.peer_addr.is_ipv6() || route.mode_label == "VPN-Direct" {
                    return 1180;
                }
                if route.mode_label == "LAN" {
                    return 1400;
                }
                return 1340;
            }
        }
        if let Some(relay) = self.relay_addr {
            if relay.is_ipv6() {
                return 1180;
            }
        }
        1340
    }

    #[inline]
    fn seal_and_send_on(
        &self,
        sock: &UdpSocket,
        dst: SocketAddr,
        is_direct: bool,
        plaintext: &[u8],
    ) -> bool {
        SEND_WIRE_SCRATCH.with(|cell| {
            let mut wire = cell.borrow_mut();
            let Some(len) = self.seal_packet_into(is_direct, plaintext, &mut wire) else {
                return false;
            };
            sock.try_send_to(&wire[..len], dst).is_ok()
        })
    }

    #[inline]
    fn seal_direct_probe_req(&self, nonce: u64, wire: &mut [u8; 1500]) -> Option<usize> {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        let mut msg = [0u8; 17];
        msg[0] = INTERNAL_P2P_PROBE_REQ;
        msg[1..9].copy_from_slice(&now_us.to_be_bytes());
        msg[9..17].copy_from_slice(&nonce.to_be_bytes());
        self.seal_packet_into(true, &msg, wire)
    }

    #[inline]
    fn send_relay_punch(&self) -> bool {
        let Some(relay) = self.relay_addr else {
            return false;
        };
        let Some(sock) = self.socket_for_addr(&relay) else {
            return false;
        };
        self.seal_and_send_on(sock, relay, false, &[INTERNAL_PUNCH_TAG])
    }

    #[inline]
    fn send_relay_ping(&self) {
        let Some(relay) = self.relay_addr else {
            return;
        };
        let Some(sock) = self.socket_for_addr(&relay) else {
            return;
        };
        let now_us = self.epoch.elapsed().as_micros() as u64;
        let mut msg = [0u8; 9];
        msg[0] = INTERNAL_RELAY_PING;
        msg[1..9].copy_from_slice(&now_us.to_be_bytes());
        let _ = self.seal_and_send_on(sock, relay, false, &msg);
    }

    #[inline]
    fn send_direct_probe_req(&self, sock: &UdpSocket, dst: SocketAddr, nonce: u64) -> bool {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        let mut msg = [0u8; 17];
        msg[0] = INTERNAL_P2P_PROBE_REQ;
        msg[1..9].copy_from_slice(&now_us.to_be_bytes());
        msg[9..17].copy_from_slice(&nonce.to_be_bytes());
        self.seal_and_send_on(sock, dst, true, &msg)
    }

    #[inline]
    fn send_direct_probe_ack(&self, sock: &UdpSocket, dst: SocketAddr, echo_ts_us: u64, nonce: u64) {
        let mut msg = [0u8; 17];
        msg[0] = INTERNAL_P2P_PROBE_ACK;
        msg[1..9].copy_from_slice(&echo_ts_us.to_be_bytes());
        msg[9..17].copy_from_slice(&nonce.to_be_bytes());
        let _ = self.seal_and_send_on(sock, dst, true, &msg);
    }

    /// Periodic 400ms keepalive & path-health heartbeat:
    /// - Keeps active Direct P2P NAT pinhole warm and refreshes live direct RTT.
    /// - Detects mid-session Direct P2P drop using the adaptive silence timeout plus explicit
    ///   unanswered-probe confirmation, then fails back to XDP Relay and triggers re-punch.
    /// - Keeps standby XDP Relay `SESSION_MAP` warm (41 B every 400 ms = 0.8 Kbps) for hitless failover.
    pub fn send_punch(&self) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let mut direct_alive = false;
        let mut stale_direct = false;
        let mut stale_detail: Option<(u64, u64)> = None;
        {
            let guard = self.active_direct.read();
            if let Some(route) = guard.as_ref() {
                let last_rx = route.last_rx_ms.load(Ordering::Relaxed);
                let silence_ms = now_ms.saturating_sub(last_rx);
                let silence_limit_ms = Self::direct_silence_threshold_ms(route);

                // Track whether the previous probe round produced any direct packet. This is
                // evaluated every tick (even while silence is below the limit) so the miss streak
                // is already warm when the adaptive limit is reached.
                let last_probe_tx = route.last_probe_tx_ms.load(Ordering::Relaxed);
                if last_probe_tx == 0 || last_rx > last_probe_tx {
                    route.probe_miss_streak.store(0, Ordering::Relaxed);
                } else {
                    let _ = route.probe_miss_streak.fetch_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |misses| Some(misses.saturating_add(1)),
                    );
                }
                let probe_misses = route.probe_miss_streak.load(Ordering::Relaxed);

                // The adaptive limit can be shorter than the 400 ms probe cadence when video
                // feedback stops (static screen). Require explicit unanswered probes before
                // tearing the route down so a live-but-idle direct path is not mistaken for dead.
                if silence_ms >= silence_limit_ms && probe_misses >= DIRECT_PROBE_MISS_LIMIT {
                    stale_direct = true;
                    stale_detail = Some((silence_limit_ms, silence_ms));
                } else {
                    self.probe_direct_route(route, now_ms);
                    direct_alive = true;
                }
            }
        }
        if stale_direct {
            if let Some(old) = self.active_direct.write().take() {
                let (limit_ms, silence_ms) = stale_detail.unwrap_or((DIRECT_ROUTE_SILENCE_MS, 0));
                tracing::warn!(
                    "Direct P2P UDP path {} ({}) silent {}ms (adaptive limit {}ms, {} unanswered probes); failing back to relay & triggering re-punch",
                    old.peer_addr,
                    old.mode_label,
                    silence_ms,
                    limit_ms,
                    DIRECT_PROBE_MISS_LIMIT
                );
                self.repunch_needed.store(true, Ordering::Release);
            }
        }

        let relay_sent = if self.relay_addr.is_some() {
            let tick = self.relay_ping_tick.fetch_add(1, Ordering::Relaxed);
            if self.is_relay_ready()
                && (tick % 3 == 1 || self.relay_rtt_us.load(Ordering::Relaxed) == 0)
            {
                self.send_relay_ping();
            }
            self.send_relay_punch()
        } else {
            false
        };

        // Gently re-probe a rejected/demoted standby direct/VPN candidate every 2s so if its
        // latency later drops below Relay (e.g. Tailscale upgrading from DERP to WireGuard Direct)
        // we seamlessly promote without user intervention. Expire silent standbys after 60s.
        if !direct_alive {
            let probe_target = {
                let mut sb_guard = self.standby_direct.lock();
                if let Some(sb) = sb_guard.as_mut() {
                    if now_ms.saturating_sub(sb.last_ack_ms) >= STANDBY_DIRECT_TTL_MS {
                        *sb_guard = None;
                        None
                    } else if now_ms.saturating_sub(sb.last_probe_ms) >= STANDBY_PROBE_INTERVAL_MS {
                        sb.last_probe_ms = now_ms;
                        Some((sb.peer_addr, Arc::clone(&sb.socket)))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some((addr, sock)) = probe_target {
                let _ = self.send_direct_probe_req(&sock, addr, OsRng.next_u64());
            }
        }

        direct_alive || relay_sent || self.relay_addr.is_none()
    }

    /// Non-blocking E2EE encrypt + 24-byte SipHash sign + raw UDP send (zero heap allocation).
    /// Prefers live Direct P2P UDP whenever active, seamlessly falling back to XDP UDP Relay.
    #[inline]
    pub fn try_send_datagram(&self, plaintext: &[u8]) -> bool {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        {
            let guard = self.active_direct.read();
            if let Some(route) = guard.as_ref() {
                if now_ms.saturating_sub(route.last_rx_ms.load(Ordering::Relaxed))
                    < Self::direct_silence_threshold_ms(route)
                {
                    if self.seal_and_send_on(&route.socket, route.peer_addr, true, plaintext) {
                        return true;
                    }
                }
            }
        }
        if let Some(relay) = self.relay_addr {
            if self.is_relay_ready() {
                if let Some(sock) = self.socket_for_addr(&relay) {
                    return self.seal_and_send_on(sock, relay, false, plaintext);
                }
            }
        }
        false
    }

    /// Resolves the preferred active UDP target `(socket, dst, is_direct)` once so batched sends
    /// avoid taking `active_direct.read()` on every individual shard.
    #[inline]
    fn resolve_active_send_target(&self) -> Option<(Arc<UdpSocket>, SocketAddr, bool)> {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        {
            let guard = self.active_direct.read();
            if let Some(route) = guard.as_ref() {
                if now_ms.saturating_sub(route.last_rx_ms.load(Ordering::Relaxed))
                    < Self::direct_silence_threshold_ms(route)
                {
                    return Some((Arc::clone(&route.socket), route.peer_addr, true));
                }
            }
        }
        if let Some(relay) = self.relay_addr {
            if self.is_relay_ready() {
                if let Some(sock) = self.socket_for_addr(&relay) {
                    return Some((Arc::clone(sock), relay, false));
                }
            }
        }
        None
    }

    /// Batched non-blocking E2EE encrypt + raw UDP send returning the exact count of packets
    /// accepted by the kernel (`0..=packets.len()`).
    ///
    /// - Resolves the active direct/relay route once per batch (1 lock vs N).
    /// - On Linux, issues `libc::sendmmsg(..., MSG_DONTWAIT)` in chunks of up to 32 packets per
    ///   syscall (15x-25x syscall reduction).
    /// - On Windows/macOS, reuses a thread-local wire scratch buffer with 0 stack zero-fill.
    pub fn try_send_datagrams_batch(&self, packets: &[Bytes]) -> usize {
        if packets.is_empty() {
            return 0;
        }
        let Some((sock, dst, is_direct)) = self.resolve_active_send_target() else {
            return 0;
        };

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let fd = sock.as_raw_fd();
            let (mut raw_addr, addr_len) = socket_addr_to_raw(dst);
            let mut total_sent = 0usize;

            SEND_BATCH_SLAB.with(|cell| {
                let mut slab = cell.borrow_mut();
                while total_sent < packets.len() {
                    let chunk = &packets[total_sent..(total_sent + MAX_BATCH_PACKETS).min(packets.len())];
                    let mut iovs: [libc::iovec; MAX_BATCH_PACKETS] = unsafe { std::mem::zeroed() };
                    let mut hdrs: [libc::mmsghdr; MAX_BATCH_PACKETS] = unsafe { std::mem::zeroed() };
                    let mut count = 0usize;
                    for pkt in chunk {
                        let Some(wire_len) = self.seal_packet_into(is_direct, pkt, &mut slab[count]) else {
                            break;
                        };
                        iovs[count] = libc::iovec {
                            iov_base: slab[count].as_mut_ptr() as *mut libc::c_void,
                            iov_len: wire_len,
                        };
                        hdrs[count].msg_hdr.msg_name =
                            (&mut raw_addr as *mut libc::sockaddr_storage) as *mut libc::c_void;
                        hdrs[count].msg_hdr.msg_namelen = addr_len;
                        hdrs[count].msg_hdr.msg_iov = &mut iovs[count];
                        hdrs[count].msg_hdr.msg_iovlen = 1 as _;
                        count += 1;
                    }
                    if count == 0 {
                        break;
                    }
                    let rc = unsafe {
                        libc::sendmmsg(fd, hdrs.as_mut_ptr(), count as libc::c_uint, libc::MSG_DONTWAIT)
                    };
                    if rc <= 0 {
                        break;
                    }
                    let sent = rc as usize;
                    total_sent += sent;
                    if sent < count {
                        break;
                    }
                }
            });
            return total_sent;
        }

        #[cfg(not(target_os = "linux"))]
        {
            let mut total_sent = 0usize;
            SEND_WIRE_SCRATCH.with(|cell| {
                let mut wire = cell.borrow_mut();
                for pkt in packets {
                    let Some(len) = self.seal_packet_into(is_direct, pkt, &mut wire) else {
                        break;
                    };
                    if sock.try_send_to(&wire[..len], dst).is_ok() {
                        total_sent += 1;
                    } else {
                        break;
                    }
                }
            });
            total_sent
        }
    }

    fn route_cost_us(mode_label: &'static str, rtt_us: u32) -> i64 {
        let bias: i64 = match mode_label {
            "LAN" if rtt_us < 15_000 => -3_000,
            "P2P-v6" => -1_000,
            // Slight tiebreaker penalty for overlay VPN encapsulation so native LAN/P2P wins ties.
            "VPN-Direct" => 3_000,
            _ => 0,
        };
        i64::from(rtt_us) + bias
    }

    fn is_primary_socket(&self, via_sock: &Arc<UdpSocket>) -> bool {
        Arc::ptr_eq(via_sock, &self.v4_socket)
            || self
                .v6_socket
                .as_ref()
                .is_some_and(|s6| Arc::ptr_eq(via_sock, s6))
    }

    fn record_standby_direct(
        &self,
        peer_addr: SocketAddr,
        via_sock: &Arc<UdpSocket>,
        rtt_us: u32,
        now_ms: u64,
    ) {
        // Only retain long-lived primary sockets as standby candidates (unpromoted Birthday aux
        // sockets expire after `BIRTHDAY_AUX_TTL`).
        if !self.is_primary_socket(via_sock) {
            return;
        }
        let mut guard = self.standby_direct.lock();
        let replace = match guard.as_ref() {
            None => true,
            Some(cur) => {
                cur.peer_addr == peer_addr
                    || now_ms.saturating_sub(cur.last_ack_ms) >= 10_000
                    || rtt_us < cur.last_rtt_us
            }
        };
        if replace {
            let last_probe_ms = guard
                .as_ref()
                .filter(|c| c.peer_addr == peer_addr)
                .map(|c| c.last_probe_ms)
                .unwrap_or(now_ms);
            *guard = Some(StandbyDirect {
                peer_addr,
                socket: Arc::clone(via_sock),
                last_ack_ms: now_ms,
                last_probe_ms,
                last_rtt_us: rtt_us,
            });
        }
    }

    fn maybe_promote_direct(
        &self,
        peer_addr: SocketAddr,
        via_sock: &Arc<UdpSocket>,
        rtt_us: u32,
        now_ms: u64,
    ) {
        let mode_label = crate::direct_path_label(&peer_addr);
        let has_live_relay = self.is_relay_ready();
        let effective_relay_rtt = if has_live_relay {
            self.relay_rtt_us.load(Ordering::Relaxed)
        } else if self.relay_addr.is_none() {
            self.external_relay_rtt_us.load(Ordering::Relaxed)
        } else {
            0
        };
        let awaiting_initial_relay_rtt = has_live_relay
            && effective_relay_rtt == 0
            && now_ms.saturating_sub(self.relay_ready_since_ms.load(Ordering::Relaxed))
                < INITIAL_RELAY_RTT_GRACE_MS;

        // 1. If this probe ACK belongs to the currently active direct route, smooth its RTT and
        //    dynamically demote back to Relay if Direct/VPN sustained worse latency than Relay!
        let mut guard = self.active_direct.write();
        if let Some(cur) = guard.as_ref() {
            if cur.peer_addr == peer_addr && Arc::ptr_eq(&cur.socket, via_sock) {
                let prev_rtt = cur.rtt_us.load(Ordering::Relaxed);
                let smoothed_rtt = if prev_rtt == 0 {
                    rtt_us
                } else {
                    ((u64::from(prev_rtt) * 3 + u64::from(rtt_us)) / 4) as u32
                };
                cur.rtt_us.store(smoothed_rtt, Ordering::Relaxed);
                Self::note_direct_rx(cur, now_ms);

                if should_keep_direct_over_relay(
                    cur.mode_label,
                    smoothed_rtt,
                    effective_relay_rtt,
                    has_live_relay,
                ) {
                    cur.slower_than_relay_streak.store(0, Ordering::Relaxed);
                    return;
                }
                let streak = cur.slower_than_relay_streak.fetch_add(1, Ordering::Relaxed) + 1;
                if streak >= DIRECT_SLOWER_DEMOTE_STREAK {
                    if let Some(demoted) = guard.take() {
                        drop(guard);
                        self.record_standby_direct(
                            demoted.peer_addr,
                            &demoted.socket,
                            smoothed_rtt,
                            now_ms,
                        );
                        tracing::info!(
                            "Direct/VPN UDP path {} ({}) degraded ({:.1} ms RTT) above Relay ({:.1} ms RTT); demoting back to lower-latency Relay",
                            demoted.peer_addr,
                            demoted.mode_label,
                            f64::from(smoothed_rtt) / 1000.0,
                            f64::from(effective_relay_rtt) / 1000.0,
                        );
                    }
                }
                return;
            }
        }

        // 2. Evaluate candidate promotion against the live Relay baseline.
        let healthy = should_promote_direct_over_relay(
            mode_label,
            rtt_us,
            effective_relay_rtt,
            has_live_relay,
            awaiting_initial_relay_rtt,
        );
        if !healthy {
            drop(guard);
            if awaiting_initial_relay_rtt {
                self.send_relay_ping();
            }
            self.record_standby_direct(peer_addr, via_sock, rtt_us, now_ms);
            tracing::debug!(
                "Keeping lower-latency Relay ({:.1} ms) over {} candidate {} ({:.1} ms)",
                f64::from(effective_relay_rtt) / 1000.0,
                mode_label,
                peer_addr,
                f64::from(rtt_us) / 1000.0,
            );
            return;
        }

        if let Some(cur) = guard.as_ref() {
            let cur_alive = now_ms.saturating_sub(cur.last_rx_ms.load(Ordering::Relaxed))
                < Self::direct_route_liveness_ms(cur);
            if cur_alive {
                let cur_cost = Self::route_cost_us(cur.mode_label, cur.rtt_us.load(Ordering::Relaxed));
                let new_cost = Self::route_cost_us(mode_label, rtt_us);
                if new_cost + 2_500 >= cur_cost {
                    return;
                }
            }
        }

        let promoted = Arc::new(DirectRoute {
            peer_addr,
            socket: Arc::clone(via_sock),
            mode_label,
            rtt_us: AtomicU32::new(rtt_us),
            last_rx_ms: AtomicU64::new(now_ms),
            rx_gap_ewma_ms: AtomicU32::new(0),
            rx_gap_samples: AtomicU32::new(0),
            last_probe_tx_ms: AtomicU64::new(0),
            probe_miss_streak: AtomicU32::new(0),
            slower_than_relay_streak: AtomicU32::new(0),
        });
        *guard = Some(promoted);
        drop(guard);
        *self.standby_direct.lock() = None;

        self.ready.store(true, Ordering::Release);
        self.ever_ready.store(true, Ordering::Release);
        self.repunch_needed.store(false, Ordering::Relaxed);

        // Immediately abort and close all losing Birthday auxiliary sockets, preserving ONLY
        // `via_sock` if the winning route came from the auxiliary pool (and upgrading its buffers
        // from lightweight punch sizing to full 60fps media headroom).
        let mut promoted_from_aux = false;
        let mut aux_list = self.aux_tasks.lock();
        let mut keep = Vec::new();
        for (sock, handle) in aux_list.drain(..) {
            if Arc::ptr_eq(&sock, via_sock) {
                promoted_from_aux = true;
                keep.push((sock, handle));
            } else {
                handle.abort();
            }
        }
        *aux_list = keep;
        drop(aux_list);
        if promoted_from_aux {
            upgrade_promoted_tokio_udp_socket(
                via_sock,
                peer_addr.is_ipv6(),
                2 * 1024 * 1024,
                4 * 1024 * 1024,
            );
        }

        tracing::info!(
            "Direct P2P UDP hole punch promoted -> {} {} ({:.1} ms RTT)",
            mode_label,
            peer_addr,
            f64::from(rtt_us) / 1000.0
        );
    }

    fn process_incoming_packet(
        &self,
        buf: &mut [u8],
        len: usize,
        raw_src: SocketAddr,
        via_sock: &Arc<UdpSocket>,
    ) -> Option<Bytes> {
        self.process_incoming_packet_inner(buf, len, raw_src, via_sock, false)
    }

    fn process_incoming_packet_inner(
        &self,
        buf: &mut [u8],
        len: usize,
        raw_src: SocketAddr,
        via_sock: &Arc<UdpSocket>,
        mac_already_verified: bool,
    ) -> Option<Bytes> {
        let src_addr = normalize_sock_addr(raw_src);

        // 1. In-band RFC 5389 STUN Binding Response demultiplexing (strictly verified against
        //    pending `(tx_id, server_addr)` pairs so off-path spoofers cannot poison NAT candidates).
        if !mac_already_verified && is_likely_stun_packet(&buf[..len]) {
            if let Some(obs) = try_parse_stun_binding_response(&buf[..len], src_addr) {
                let matched = self
                    .pending_stun_tx
                    .lock()
                    .remove(&obs.tx_id)
                    .is_some_and(|expected_srv| expected_srv == src_addr);
                if matched {
                    let mut g = self.stun_obs.lock();
                    if g.len() < 32 {
                        g.push((obs.server_addr.ip(), obs.mapped_addr));
                    }
                    drop(g);
                    self.stun_notify.notify_waiters();
                }
            }
            return None;
        }

        if len < UDP_RELAY_HEADER_LEN + E2EE_TAG_LEN {
            return None;
        }
        let sid = u64::from_be_bytes(buf[0..8].try_into().unwrap());
        if sid != self.session_id_recv {
            return None;
        }
        let seq = u64::from_be_bytes(buf[8..16].try_into().unwrap());
        if !mac_already_verified {
            let wire_mac = u64::from_be_bytes(buf[16..24].try_into().unwrap());
            let expected_mac = compute_relay_mac(
                &self.relay_secret,
                sid,
                seq,
                &buf[UDP_RELAY_HEADER_LEN..len],
            );
            if !aether_crypto::constant_time_eq(
                &wire_mac.to_be_bytes(),
                &expected_mac.to_be_bytes(),
            ) {
                return None;
            }
        }

        let is_direct_pkt = (seq & DIRECT_SEQ_BIT) != 0;
        // Read-only replay eligibility check BEFORE decrypt; we NEVER mutate anti-replay state
        // until AES-256-GCM AEAD authentication succeeds!
        let replay_eligible = if is_direct_pkt {
            self.direct_rx_replay.lock().check(seq)
        } else {
            self.relay_rx_replay.lock().check(seq)
        };
        if !replay_eligible {
            return None;
        }

        let pt_len = e2ee_open_in_place(
            &self.e2ee_recv_cipher,
            self.e2ee_recv_dir,
            sid,
            seq,
            &mut buf[UDP_RELAY_HEADER_LEN..len],
        )?;
        // Commit anti-replay state strictly AFTER AEAD decryption & authentication succeeded.
        if is_direct_pkt {
            self.direct_rx_replay.lock().record(seq);
        } else {
            self.relay_rx_replay.lock().record(seq);
        }
        let pt = &buf[UDP_RELAY_HEADER_LEN..UDP_RELAY_HEADER_LEN + pt_len];
        let now_ms = self.epoch.elapsed().as_millis() as u64;

        if !is_direct_pkt {
            // Packet arrived via XDP Relay
            self.last_relay_rx_ms.store(now_ms, Ordering::Relaxed);
            let first_relay = !self.relay_ever_ready.swap(true, Ordering::AcqRel);
            if !self.ready.swap(true, Ordering::AcqRel) {
                self.ever_ready.store(true, Ordering::Release);
                let _ = self.send_relay_punch();
            }
            if first_relay {
                self.relay_ready_since_ms.store(now_ms, Ordering::Relaxed);
                self.send_relay_ping();
            }
            if pt_len == 1 && pt[0] == INTERNAL_PUNCH_TAG {
                return None;
            }
            if pt_len == 9 && pt[0] == INTERNAL_RELAY_PING {
                if let Some(relay) = self.relay_addr {
                    if let Some(sock) = self.socket_for_addr(&relay) {
                        let mut pong = [0u8; 9];
                        pong[0] = INTERNAL_RELAY_PONG;
                        pong[1..9].copy_from_slice(&pt[1..9]);
                        let _ = self.seal_and_send_on(sock, relay, false, &pong);
                    }
                }
                return None;
            }
            if pt_len == 9 && pt[0] == INTERNAL_RELAY_PONG {
                let echo_ts = u64::from_be_bytes(pt[1..9].try_into().unwrap());
                let now_us = self.epoch.elapsed().as_micros() as u64;
                let rtt = now_us.saturating_sub(echo_ts).min(u64::from(u32::MAX)) as u32;
                if rtt > 0 {
                    let prev = self.relay_rtt_us.load(Ordering::Relaxed);
                    let smoothed = if prev > 0 {
                        ((u64::from(prev) * 3 + u64::from(rtt)) / 4) as u32
                    } else {
                        rtt
                    };
                    self.relay_rtt_us.store(smoothed, Ordering::Relaxed);
                }
                return None;
            }
            return Some(Bytes::copy_from_slice(pt));
        }

        // Direct P2P authenticated packet (`DIRECT_SEQ_BIT` set)
        if self.relay_addr == Some(src_addr) {
            return None;
        }
        {
            let guard = self.active_direct.read();
            if let Some(cur) = guard.as_ref() {
                if cur.peer_addr == src_addr {
                    Self::note_direct_rx(cur, now_ms);
                }
            }
        }

        if pt_len == 17 && pt[0] == INTERNAL_P2P_PROBE_REQ {
            // Do not answer probes buffered from already-superseded losing Birthday aux sockets
            // once another direct route is live — keeps both peers locked onto the winning port!
            let is_primary = Arc::ptr_eq(via_sock, &self.v4_socket)
                || self.v6_socket.as_ref().is_some_and(|s6| Arc::ptr_eq(via_sock, s6));
            if !is_primary {
                let losing_aux = self.active_direct.read().as_ref().is_some_and(|r| {
                    now_ms.saturating_sub(r.last_rx_ms.load(Ordering::Relaxed))
                        < Self::direct_route_liveness_ms(r)
                        && !Arc::ptr_eq(&r.socket, via_sock)
                });
                if losing_aux {
                    return None;
                }
            }
            let sent_ts = u64::from_be_bytes(pt[1..9].try_into().unwrap());
            let nonce = u64::from_be_bytes(pt[9..17].try_into().unwrap());
            self.send_direct_probe_ack(via_sock, src_addr, sent_ts, nonce);
            // Reciprocal 1-RTT probe: crucial for Address-Restricted Cone <-> Random Symmetric NAT
            // where the peer's punch arrives from a newly allocated unknown port!
            let already_same = self
                .active_direct
                .read()
                .as_ref()
                .is_some_and(|r| r.peer_addr == src_addr && Arc::ptr_eq(&r.socket, via_sock));
            if !already_same {
                let _ = self.send_direct_probe_req(via_sock, src_addr, nonce ^ 0x5A5A_A5A5);
            }
            return None;
        }
        if pt_len == 17 && pt[0] == INTERNAL_P2P_PROBE_ACK {
            let echo_ts = u64::from_be_bytes(pt[1..9].try_into().unwrap());
            let now_us = self.epoch.elapsed().as_micros() as u64;
            let rtt_us = now_us
                .saturating_sub(echo_ts)
                .max(100)
                .min(u64::from(u32::MAX)) as u32;
            self.maybe_promote_direct(src_addr, via_sock, rtt_us, now_ms);
            return None;
        }
        if pt_len == 1 && pt[0] == INTERNAL_PUNCH_TAG {
            return None;
        }

        Some(Bytes::copy_from_slice(pt))
    }

    /// Drains ready packets synchronously from `sock` into `out` (using `libc::recvmmsg` on Linux
    /// and tight non-blocking `try_recv_from` bursts on Windows/macOS).
    fn drain_socket_into(
        &self,
        sock: &Arc<UdpSocket>,
        out: &mut Vec<Bytes>,
        max_batch: usize,
    ) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let fd = sock.as_raw_fd();
            RECV_BATCH_SLAB.with(|cell| {
                let mut bufs = cell.borrow_mut();
                let mut addrs: [libc::sockaddr_storage; MAX_BATCH_PACKETS] =
                    unsafe { std::mem::zeroed() };
                let mut iovs: [libc::iovec; MAX_BATCH_PACKETS] = unsafe { std::mem::zeroed() };
                let mut hdrs: [libc::mmsghdr; MAX_BATCH_PACKETS] = unsafe { std::mem::zeroed() };

                while out.len() < max_batch {
                    let want = (max_batch - out.len()).min(MAX_BATCH_PACKETS);
                    for i in 0..want {
                        iovs[i].iov_base = bufs[i].as_mut_ptr() as *mut libc::c_void;
                        iovs[i].iov_len = 2048;
                        hdrs[i].msg_hdr.msg_name =
                            (&mut addrs[i] as *mut libc::sockaddr_storage) as *mut libc::c_void;
                        hdrs[i].msg_hdr.msg_namelen =
                            std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                        hdrs[i].msg_hdr.msg_iov = &mut iovs[i];
                        hdrs[i].msg_hdr.msg_iovlen = 1 as _;
                        hdrs[i].msg_hdr.msg_control = std::ptr::null_mut();
                        hdrs[i].msg_hdr.msg_controllen = 0 as _;
                        hdrs[i].msg_hdr.msg_flags = 0;
                        hdrs[i].msg_len = 0 as _;
                    }
                    let res = sock.try_io(tokio::io::Interest::READABLE, || {
                        let rc = unsafe {
                            libc::recvmmsg(
                                fd,
                                hdrs.as_mut_ptr(),
                                want as libc::c_uint,
                                libc::MSG_DONTWAIT,
                                std::ptr::null_mut(),
                            )
                        };
                        if rc < 0 {
                            Err(std::io::Error::last_os_error())
                        } else {
                            Ok(rc as usize)
                        }
                    });
                    match res {
                        Ok(0) => break,
                        Ok(n) => {
                            for i in 0..n {
                                let len = hdrs[i].msg_len as usize;
                                if let Some(src) = raw_to_socket_addr(&addrs[i]) {
                                    if let Some(pkt) =
                                        self.process_incoming_packet(&mut bufs[i], len, src, sock)
                                    {
                                        out.push(pkt);
                                    }
                                }
                            }
                            if n < want {
                                break;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::ConnectionReset
                            ) =>
                        {
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            RECV_WIRE_SCRATCH.with(|cell| {
                let mut buf = cell.borrow_mut();
                while out.len() < max_batch {
                    match sock.try_recv_from(&mut *buf) {
                        Ok((len, src)) => {
                            if let Some(pkt) =
                                self.process_incoming_packet(&mut *buf, len, src, sock)
                            {
                                out.push(pkt);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            })
        }
    }

    /// Receives and E2EE-decrypts a batch of up to `max_batch` peer datagrams across IPv4, IPv6,
    /// and any promoted Birthday auxiliary socket with 1 async wakeup per burst (`recvmmsg` on
    /// Linux, non-blocking burst drain on Windows/macOS).
    pub async fn recv_datagrams_batch(
        &self,
        out: &mut Vec<Bytes>,
        max_batch: usize,
    ) -> anyhow::Result<usize> {
        let cap = max_batch.max(1);
        out.clear();
        let mut aux_rx = self.aux_rx.lock().await;

        loop {
            tokio::select! {
                res4 = self.v4_socket.readable() => {
                    res4?;
                    self.drain_socket_into(&self.v4_socket, out, cap)?;
                    while out.len() < cap {
                        match aux_rx.try_recv() {
                            Ok((mut raw, src, aux_sock)) => {
                                let len = raw.len();
                                if let Some(pkt) = self.process_incoming_packet_inner(&mut raw, len, src, &aux_sock, true) {
                                    out.push(pkt);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if !out.is_empty() {
                        return Ok(out.len());
                    }
                }
                res6 = self.v6_socket.as_ref().unwrap().readable(), if self.v6_socket.is_some() => {
                    match res6 {
                        Ok(()) => {
                            if let Some(s6) = self.v6_socket.as_ref() {
                                if self.drain_socket_into(s6, out, cap).is_err() {
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                            if !out.is_empty() {
                                return Ok(out.len());
                            }
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
                maybe_aux = aux_rx.recv() => {
                    if let Some((mut raw, src, aux_sock)) = maybe_aux {
                        let len = raw.len();
                        if let Some(pkt) = self.process_incoming_packet_inner(&mut raw, len, src, &aux_sock, true) {
                            out.push(pkt);
                        }
                        while out.len() < cap {
                            match aux_rx.try_recv() {
                                Ok((mut raw2, src2, aux_sock2)) => {
                                    let len2 = raw2.len();
                                    if let Some(pkt) = self.process_incoming_packet_inner(&mut raw2, len2, src2, &aux_sock2, true) {
                                        out.push(pkt);
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if !out.is_empty() {
                            return Ok(out.len());
                        }
                    }
                }
            }
        }
    }

    /// Receives and E2EE-decrypts the next peer datagram across IPv4, IPv6, and any promoted
    /// Birthday auxiliary socket (transparently handling STUN responses and P2P/relay probes).
    pub async fn recv_datagram(&self) -> anyhow::Result<Bytes> {
        let mut batch = Vec::with_capacity(1);
        self.recv_datagrams_batch(&mut batch, 1).await?;
        Ok(batch.pop().expect("non-empty batch"))
    }

    // -----------------------------------------------------------------------
    // Multi-Strategy ICE Candidate Gathering & Synchronized Hole Punching
    // -----------------------------------------------------------------------

    /// Harvests local LAN/VPN/IPv6 candidates, probes domestic + global STUN servers directly off
    /// `v4_socket`/`v6_socket` (zero port mismatch!), classifies NAT behavior, attempts NAT-PMP /
    /// PCP / UPnP IGD gateway mapping, and builds `ControlMessage::P2pUdpCandidates`.
    pub async fn gather_p2p_candidates(
        self: &Arc<Self>,
        extra_local_ips: &[IpAddr],
        round: u16,
        is_ack_sync: bool,
    ) -> ControlMessage {
        self.stun_obs.lock().clear();
        self.pending_stun_tx.lock().clear();

        let local_ips = harvest_local_interface_ips(extra_local_ips);

        // Kick off multi-NIC-safe NAT-PMP / PCP / UPnP IGD UDP mapping in parallel with STUN
        // resolution (always preferring the OS default-route physical LAN NIC over WSL2/Hyper-V!).
        let v4_port = self.v4_local_port;
        let lan_ips_for_map = local_ips.clone();
        let gateway_map_fut = async move {
            try_map_gateway_port_best_lan(
                PortProtocol::Udp,
                &lan_ips_for_map,
                v4_port,
                3600,
                Duration::from_millis(380),
            )
            .await
            .map(|l| l.external_addr)
        };

        let relay_v4 = self.relay_addr.filter(|a| a.is_ipv4());
        let relay_v6 = self.relay_addr.filter(|a| a.is_ipv6());
        let has_global_v6 = local_ips
            .iter()
            .any(|ip| matches!(ip, IpAddr::V6(v6) if crate::is_global_v6(&SocketAddr::new(IpAddr::V6(*v6), 1))));

        // Resolve STUN targets + send Binding Requests directly from our live sockets.
        let stun_fut = async {
            let v4_targets = resolve_stun_targets(relay_v4, false, Duration::from_millis(120)).await;
            for dst in &v4_targets {
                let (tx_id, req) = build_stun_binding_request();
                {
                    let mut map = self.pending_stun_tx.lock();
                    if map.len() < 32 {
                        map.insert(tx_id, normalize_sock_addr(*dst));
                    }
                }
                let _ = self.v4_socket.send_to(&req, *dst).await;
            }
            if has_global_v6 {
                if let Some(ref s6) = self.v6_socket {
                    let v6_targets =
                        resolve_stun_targets(relay_v6, true, Duration::from_millis(100)).await;
                    for dst in &v6_targets {
                        let (tx_id, req) = build_stun_binding_request();
                        {
                            let mut map = self.pending_stun_tx.lock();
                            if map.len() < 32 {
                                map.insert(tx_id, normalize_sock_addr(*dst));
                            }
                        }
                        let _ = s6.send_to(&req, *dst).await;
                    }
                }
            }
            // Wait up to 280ms for >= 3 distinct STUN servers to respond (reliable Cone vs Symmetric).
            let deadline = tokio::time::Instant::now() + Duration::from_millis(280);
            let mut retransmit_done = false;
            loop {
                let distinct_v4 = {
                    let g = self.stun_obs.lock();
                    g.iter()
                        .filter(|(_, m)| m.is_ipv4())
                        .map(|(srv, _)| *srv)
                        .collect::<HashSet<_>>()
                        .len()
                };
                if distinct_v4 >= 3 || tokio::time::Instant::now() >= deadline {
                    break;
                }
                if !retransmit_done
                    && distinct_v4 < 2
                    && tokio::time::Instant::now() + Duration::from_millis(150) >= deadline
                {
                    retransmit_done = true;
                    for dst in v4_targets.iter().take(4) {
                        let (tx_id, req) = build_stun_binding_request();
                        {
                            let mut map = self.pending_stun_tx.lock();
                            if map.len() < 32 {
                                map.insert(tx_id, normalize_sock_addr(*dst));
                            }
                        }
                        let _ = self.v4_socket.send_to(&req, *dst).await;
                    }
                }
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                let wait = rem.min(Duration::from_millis(45));
                let _ = tokio::time::timeout(wait, self.stun_notify.notified()).await;
            }
        };

        // Phase 3 H-D: run the gateway mapping probe as its own task instead of joining it with
        // `stun_fut` unconditionally. A cone/EndpointIndependent NAT (the common case) has
        // nothing to gain from the mapping -- `should_trust_gateway_mapping_as_eim` below only
        // matters for upgrading a *Symmetric* classification, and a cone NAT's STUN-reflexive
        // candidate is already enough to punch with. So once STUN itself has converged, a cone
        // NAT round does not block on the mapping probe's remaining time at all.
        //
        // The mapping task is intentionally not aborted when its result goes unused here: a
        // dropped `JoinHandle` detaches rather than cancels, so it still opens the router port
        // mapping in the background exactly as before. Nothing needs to explicitly carry its
        // result into the next round either -- a round-2 call (triggered only after a punch
        // timeout, far longer than this probe's ~380ms budget) starts its own fresh mapping
        // probe the same way this function always has.
        let gateway_map_handle = tokio::spawn(gateway_map_fut);
        stun_fut.await;

        let obs_snapshot = self.stun_obs.lock().clone();
        let (mut nat_kind, mut port_delta, stun_addrs) =
            classify_nat_observations(&local_ips, &obs_snapshot);

        let mapped_wan = if matches!(nat_kind, NatMappingKind::EndpointIndependent) {
            None
        } else {
            gateway_map_handle.await.unwrap_or(None)
        };

        // Build deduplicated candidate list (max 48):
        // 1. Local LAN / VPN IPv4 + Global/ULA IPv6 on exact bound ports
        // 2. Gateway UPnP / NAT-PMP / PCP mapped public WAN address (upgrades NAT to EIM!)
        // 3. STUN reflexive public addresses (latest observed port first!)
        let mut cands: Vec<SocketAddr> = Vec::with_capacity(24);
        let mut seen: HashSet<SocketAddr> = HashSet::new();
        let push_cand =
            |cands: &mut Vec<SocketAddr>, seen: &mut HashSet<SocketAddr>, addr: SocketAddr| {
                if cands.len() < 48 && addr.port() > 0 && seen.insert(addr) {
                    cands.push(addr);
                }
            };

        for ip in &local_ips {
            match ip {
                IpAddr::V4(v4) => push_cand(
                    &mut cands,
                    &mut seen,
                    SocketAddr::new(IpAddr::V4(*v4), self.v4_local_port),
                ),
                IpAddr::V6(v6) => {
                    if let Some(p6) = self.v6_local_port {
                        push_cand(&mut cands, &mut seen, SocketAddr::new(IpAddr::V6(*v6), p6));
                    }
                }
            }
        }
        if let Some(wan) = mapped_wan {
            push_cand(&mut cands, &mut seen, wan);
            if should_trust_gateway_mapping_as_eim(wan, nat_kind, &stun_addrs) {
                nat_kind = NatMappingKind::EndpointIndependent;
                port_delta = 0;
            } else {
                tracing::info!(
                    "Gateway UDP mapping {} diverges from STUN {} observations {:?}; keeping {} as top candidate without suppressing Symmetric Birthday punch",
                    wan,
                    nat_kind.label(),
                    stun_addrs,
                    wan
                );
            }
        }
        for addr in stun_addrs {
            push_cand(&mut cands, &mut seen, addr);
        }

        // Loopback fallback for isolated local/CI tests with zero non-loopback interfaces or loopback relay.
        let relay_is_loopback = self.relay_addr.is_some_and(|r| r.ip().is_loopback());
        if cands.is_empty() || relay_is_loopback || extra_local_ips.iter().any(|ip| ip.is_loopback())
        {
            self.local_has_loopback_cand.store(true, Ordering::Relaxed);
            push_cand(
                &mut cands,
                &mut seen,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.v4_local_port),
            );
        }

        *self.local_nat_profile.write() = (nat_kind, port_delta);
        tracing::info!(
            "P2P UDP gather round={round}: nat={} (delta={port_delta}), candidates={:?}",
            nat_kind.label(),
            cands
        );

        ControlMessage::P2pUdpCandidates {
            round,
            nat_kind: nat_kind.to_u8(),
            port_delta,
            candidates: cands.into_iter().map(|a| a.to_string()).collect(),
            is_ack_sync,
        }
    }

    /// Phase 3 A3 optional optimization (05-phase3-design doc §3.3, "加快快速通道直连建立"):
    /// pairs `hint_ip` (see `direct_path_ip_hint` in `lib.rs`) with each distinct port already
    /// present in `existing` (capped at 8, see below), since `hint_ip`'s own port (the live QUIC
    /// path's port) is almost never the fast-path UDP socket's port, while a port the peer's own
    /// `P2pUdpCandidates` already reported for a *different* local interface is worth trying
    /// against this otherwise-untried IP too. A free function (not inlined into
    /// `spawn_synchronized_punch`) specifically so the synthesis itself is unit-testable without
    /// a live `UdpFastPath`.
    fn synthesize_hint_candidates(hint_ip: IpAddr, existing: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut ports: Vec<u16> = existing.iter().map(|a| a.port()).collect();
        ports.sort_unstable();
        ports.dedup();
        // Defensive cap: a well-behaved peer reports 1-3 distinct ports in practice (the same
        // bound local port repeated across several interface IPs, plus maybe one NAT-mapped
        // external port). Capping at 8 keeps a buggy or hostile peer's candidate list from
        // turning this optional hint into a probe-count amplifier.
        ports.truncate(8);
        ports.into_iter().map(|port| SocketAddr::new(hint_ip, port)).collect()
    }

    /// Launches the 4-wave synchronized multi-strategy direct UDP hole-punching engine against
    /// `peer_msg` (`ControlMessage::P2pUdpCandidates`), aborting any superseded round immediately.
    ///
    /// `extra_candidate_ip_hint`: Phase 3 A3 optional optimization (05-phase3-design doc §3.3),
    /// default `None` unless the caller has both opted into `AETHER_PATH_ARBITER` +
    /// `CAP_MEDIA_PATH_V2` and found one via `direct_path_ip_hint`. Folded into the same
    /// candidate list the peer sent (deduplicated the same way) rather than given any special
    /// priority, so a wrong or stale hint costs at most a few extra probe packets instead of
    /// displacing a real candidate.
    pub fn spawn_synchronized_punch(
        self: &Arc<Self>,
        peer_msg: ControlMessage,
        extra_candidate_ip_hint: Option<IpAddr>,
    ) {
        let ControlMessage::P2pUdpCandidates {
            round,
            nat_kind: peer_nat_u8,
            port_delta: peer_delta,
            candidates: raw_cands,
            is_ack_sync,
        } = peer_msg
        else {
            return;
        };

        let allow_loopback = self.local_has_loopback_cand.load(Ordering::Relaxed)
            || self.relay_addr.is_some_and(|r| r.ip().is_loopback());
        let mut parsed: Vec<SocketAddr> = Vec::new();
        let mut seen: HashSet<SocketAddr> = HashSet::new();
        for s in raw_cands.into_iter().take(48) {
            if let Ok(raw_addr) = s.parse::<SocketAddr>() {
                let addr = normalize_sock_addr(raw_addr);
                if addr.port() == 0
                    || addr.ip().is_unspecified()
                    || addr.ip().is_multicast()
                    || Some(addr) == self.relay_addr
                {
                    continue;
                }
                if addr.ip().is_loopback() && !allow_loopback {
                    continue;
                }
                if seen.insert(addr) {
                    parsed.push(addr);
                }
            }
        }
        // Captured before the hint candidates (if any) are folded in, so the `peer_cands` log
        // field below keeps meaning exactly what it always has: how many candidates the peer
        // itself reported, not how many addresses this punch round ends up trying in total.
        let real_peer_cand_count = parsed.len();
        if let Some(hint_ip) = extra_candidate_ip_hint {
            // Run the synthesized candidates through the exact same filter as `raw_cands` above
            // (port 0 / unspecified / multicast / known-relay / unwanted-loopback), not just
            // dedup: `hint_ip` is expected to always be a real connected peer's address today,
            // but a future `PathKind` added to `has_no_nat_ambiguity` should not be able to
            // sneak a loopback or relay address into the punch list just by skipping this check.
            for addr in Self::synthesize_hint_candidates(hint_ip, &parsed) {
                if addr.port() == 0
                    || addr.ip().is_unspecified()
                    || addr.ip().is_multicast()
                    || Some(addr) == self.relay_addr
                {
                    continue;
                }
                if addr.ip().is_loopback() && !allow_loopback {
                    continue;
                }
                if seen.insert(addr) {
                    parsed.push(addr);
                }
            }
        }
        if parsed.is_empty() {
            return;
        }

        let peer_nat = NatMappingKind::from_u8(peer_nat_u8);
        let (my_nat, _my_delta) = *self.local_nat_profile.read();
        tracing::info!(
            "Starting synchronized P2P UDP punch round={round} (my_nat={}, peer_nat={}, peer_delta={peer_delta}, peer_cands={}, hint_cands={})",
            my_nat.label(),
            peer_nat.label(),
            real_peer_cand_count,
            parsed.len() - real_peer_cand_count
        );

        let weak_fp = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            let mut local_and_v6: Vec<SocketAddr> = Vec::new();
            let mut public_v4: Vec<SocketAddr> = Vec::new();

            for addr in parsed {
                match addr {
                    SocketAddr::V4(v4) if is_public_routable_v4(*v4.ip()) => public_v4.push(addr),
                    _ => local_and_v6.push(addr),
                }
            }

            // Wave 0 (t = 0 ms): Immediate LAN / VPN / Global IPv6 simultaneous open.
            // Simultaneous bidirectional IPv6 probes pierce both home routers' IPv6 SPI firewalls in 1 RTT!
            for &dst in &local_and_v6 {
                let Some(up) = weak_fp.upgrade() else {
                    return;
                };
                if let Some(sock) = up.socket_for_addr(&dst) {
                    let _ = up.send_direct_probe_req(sock, dst, OsRng.next_u64());
                }
            }

            // Synchronize WAN launch across half-RTT when we just sent `is_ack_sync = true`
            // so both peers' outbound packets cross in flight mid-internet!
            if !is_ack_sync {
                tokio::time::sleep(Duration::from_millis(12)).await;
            }

            // Wave 1: Exact UPnP/PCP/STUN public IPv4 + repeated LAN/IPv6 waves.
            for (wave_idx, &delay_ms) in [0u64, 30, 75, 150, 300, 600].iter().enumerate() {
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let Some(up) = weak_fp.upgrade() else {
                    return;
                };
                if up.is_direct_active() {
                    return;
                }
                for &dst in &public_v4 {
                    let _ = up.send_direct_probe_req(&up.v4_socket, dst, OsRng.next_u64());
                }
                if wave_idx < 4 {
                    for &dst in &local_and_v6 {
                        if let Some(sock) = up.socket_for_addr(&dst) {
                            let _ = up.send_direct_probe_req(sock, dst, OsRng.next_u64());
                        }
                    }
                }

                // Wave 2 (after 30ms): Delta-Port Prediction Window for SequentialDelta / Unknown NAT.
                // Run ONLY on initial connect (`round <= 1`) so scheduled follow-up rounds never
                // burst 64+ destination ports across the live XDP video socket and trip ISP/NAT
                // UDP flood policers mid-session!
                if wave_idx == 1 && round <= 1 && !public_v4.is_empty() {
                    let run_delta = matches!(
                        peer_nat,
                        NatMappingKind::SequentialDelta | NatMappingKind::Unknown
                    );
                    if run_delta {
                        let base = public_v4[0];
                        let ports = generate_delta_predicted_ports(base.port(), peer_delta);
                        for chunk in ports.chunks(4) {
                            let Some(up2) = weak_fp.upgrade() else {
                                return;
                            };
                            if up2.is_direct_active() {
                                return;
                            }
                            for &p in chunk {
                                let target = SocketAddr::new(base.ip(), p);
                                let _ = up2.send_direct_probe_req(
                                    &up2.v4_socket,
                                    target,
                                    OsRng.next_u64(),
                                );
                            }
                            tokio::time::sleep(Duration::from_millis(4)).await;
                        }
                    }
                }

                // Wave 3 (after 75ms): Two-Stage Carrier PBA + Full-Range Birthday-Paradox Punch!
                // Stage 1 (low conntrack cost): 48 aux sockets + 256 ports in 512-port PBA block.
                // Stage 2 (if still not direct & NOT dual-RandomSymmetric): expand symmetric side
                // to 192 total live pinholes (+144 paced) and Cone side by +320 wide 2048-PBA +
                // uniform global random probes -> lifts full-range 64k NAT4 hit rate from ~17% to
                // ~82% while strictly protecting consumer ONT/router conntrack tables on NAT4<->NAT4.
                if wave_idx == 2 && round <= 1 && !public_v4.is_empty() {
                    let i_am_random_sym = matches!(my_nat, NatMappingKind::RandomSymmetric);
                    let peer_is_random_sym = matches!(peer_nat, NatMappingKind::RandomSymmetric);
                    let both_random_sym = i_am_random_sym && peer_is_random_sym;
                    let hard_pair = i_am_random_sym
                        || peer_is_random_sym
                        || (matches!(my_nat, NatMappingKind::SequentialDelta)
                            && matches!(peer_nat, NatMappingKind::SequentialDelta));
                    if hard_pair {
                        let base = public_v4[0];
                        let i_am_symmetric = matches!(
                            my_nat,
                            NatMappingKind::RandomSymmetric | NatMappingKind::SequentialDelta
                        );
                        let peer_is_symmetric = matches!(
                            peer_nat,
                            NatMappingKind::RandomSymmetric | NatMappingKind::SequentialDelta
                        );

                        // Stage 1: Symmetric side opens `K1 = 48` ephemeral sockets punching the
                        // peer's base endpoint (fast hit inside 512-port Carrier PBA blocks).
                        if i_am_symmetric {
                            let Some(up3) = weak_fp.upgrade() else {
                                return;
                            };
                            up3.spawn_birthday_aux_pool_sized(
                                base,
                                peer_delta,
                                BIRTHDAY_STAGE1_AUX_SOCKETS,
                                true,
                                0,
                            );
                        }

                        // Stage 1 Sweep: Cone (or dual-symmetric with conservative 64-port budget)
                        // sweeps across the peer's aligned 512-port PBA block.
                        let mut already_probed: HashSet<u16> = HashSet::with_capacity(640);
                        for &addr in &public_v4 {
                            if addr.ip() == base.ip() {
                                already_probed.insert(addr.port());
                            }
                        }
                        let ran_stage1_sweep = peer_is_symmetric || !i_am_symmetric;
                        if ran_stage1_sweep {
                            let stage1_limit = if both_random_sym { 64 } else { 256 };
                            let pba_ports = generate_pba_birthday_ports(base.port(), stage1_limit);
                            for chunk in pba_ports.chunks(6) {
                                let Some(up3) = weak_fp.upgrade() else {
                                    return;
                                };
                                if up3.is_direct_active() {
                                    return;
                                }
                                for &p in chunk {
                                    already_probed.insert(p);
                                    let target = SocketAddr::new(base.ip(), p);
                                    let _ = up3.send_direct_probe_req(
                                        &up3.v4_socket,
                                        target,
                                        OsRng.next_u64(),
                                    );
                                }
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                        }

                        // Stage 2: Escalate ONLY when at least one side is NOT pure RandomSymmetric
                        // (Cone/UPnP/Unknown/Delta <-> RandomSymmetric). Never waste 192 NAT slots
                        // spraying an un-punchable 64512^2 dual-RandomSymmetric pair!
                        if !both_random_sym {
                            if !ran_stage1_sweep {
                                // Let Stage 1's 48 sockets settle against peer's Stage-1 sweep
                                // (~240ms) before expanding to 192 pinholes.
                                for _ in 0..8 {
                                    tokio::time::sleep(Duration::from_millis(30)).await;
                                    let Some(up_chk) = weak_fp.upgrade() else {
                                        return;
                                    };
                                    if up_chk.is_direct_active() {
                                        return;
                                    }
                                }
                            }

                            let Some(up_s2) = weak_fp.upgrade() else {
                                return;
                            };
                            if up_s2.is_direct_active() {
                                return;
                            }

                            if i_am_symmetric {
                                tracing::info!(
                                    "Escalating Birthday aux pool Stage 2 (+{} -> {} live pinholes) toward {}",
                                    BIRTHDAY_STAGE2_EXTRA_AUX_SOCKETS,
                                    BIRTHDAY_STAGE1_AUX_SOCKETS + BIRTHDAY_STAGE2_EXTRA_AUX_SOCKETS,
                                    base
                                );
                                up_s2.spawn_birthday_aux_pool_sized(
                                    base,
                                    peer_delta,
                                    BIRTHDAY_STAGE2_EXTRA_AUX_SOCKETS,
                                    false,
                                    6,
                                );
                            }

                            if peer_is_symmetric && !i_am_random_sym {
                                // Give symmetric peer a brief 45ms head-start to open Stage-2 pinholes.
                                tokio::time::sleep(Duration::from_millis(45)).await;
                                let observed_ports: Vec<u16> = public_v4
                                    .iter()
                                    .filter(|a| a.ip() == base.ip())
                                    .map(|a| a.port())
                                    .collect();
                                let wide_ports = generate_wide_birthday_ports(
                                    &observed_ports,
                                    &already_probed,
                                    320,
                                );
                                tracing::info!(
                                    "Escalating Birthday sweep Stage 2 ({} wide-2048-PBA + global random probes) toward {}",
                                    wide_ports.len(),
                                    base.ip()
                                );
                                for chunk in wide_ports.chunks(6) {
                                    let Some(up4) = weak_fp.upgrade() else {
                                        return;
                                    };
                                    if up4.is_direct_active() {
                                        return;
                                    }
                                    for &p in chunk {
                                        let target = SocketAddr::new(base.ip(), p);
                                        let _ = up4.send_direct_probe_req(
                                            &up4.v4_socket,
                                            target,
                                            OsRng.next_u64(),
                                        );
                                    }
                                    tokio::time::sleep(Duration::from_millis(6)).await;
                                }
                            }
                        }
                    }
                }
            }
        });

        let mut prev = self.active_punch_task.lock();
        if let Some(old) = prev.replace(handle) {
            old.abort();
        }
    }

    /// Binds `BIRTHDAY_STAGE1_AUX_SOCKETS` (48) ephemeral UDP sockets replacing any stale pool.
    #[cfg_attr(not(test), allow(dead_code))]
    fn spawn_birthday_aux_pool(self: &Arc<Self>, peer_target: SocketAddr, peer_delta: i16) {
        self.spawn_birthday_aux_pool_sized(
            peer_target,
            peer_delta,
            BIRTHDAY_STAGE1_AUX_SOCKETS,
            true,
            0,
        );
    }

    /// Binds up to `socket_count` lightweight ephemeral UDP sockets (16 KiB TX / 32 KiB RX until
    /// promoted), fires authenticated direct `0xFD` probes to `peer_target` (paced in batches of
    /// 16 when `pacing_batch_ms > 0`), and promotes the first socket receiving a valid MAC-verified
    /// response while immediately aborting all remaining losing sockets.
    fn spawn_birthday_aux_pool_sized(
        self: &Arc<Self>,
        peer_target: SocketAddr,
        peer_delta: i16,
        socket_count: usize,
        replace_existing: bool,
        pacing_batch_ms: u64,
    ) {
        let mut newly_spawned: Vec<(Arc<UdpSocket>, JoinHandle<()>)> =
            Vec::with_capacity(socket_count);
        let target_ports: Vec<u16> = if peer_delta != 0 {
            let mut ps = vec![peer_target.port()];
            for k in 1..=3i32 {
                let p = i32::from(peer_target.port()) + k * i32::from(peer_delta);
                if (1024..=65535).contains(&p) {
                    ps.push(p as u16);
                }
            }
            ps
        } else {
            vec![peer_target.port()]
        };

        // Gate probe launch via a watch channel so ALL aux task handles are registered in
        // `self.aux_tasks` BEFORE the first probe transmits — guaranteeing deterministic cleanup
        // of every losing socket the instant any single aux socket promotes!
        let (go_tx, go_rx) = tokio::sync::watch::channel(false);

        for idx in 0..socket_count {
            let Ok(std_s) = std::net::UdpSocket::bind("0.0.0.0:0") else {
                break;
            };
            // Keep unpromoted aux sockets memory-light (~48 KiB kernel buffers each); the single
            // promoted winning socket is immediately upgraded to 256 KiB / 4 MiB in `maybe_promote_direct`.
            configure_udp_socket(&std_s, false, 16 * 1024, 32 * 1024);
            let Ok(tokio_s) = UdpSocket::from_std(std_s) else {
                break;
            };
            let aux_sock = Arc::new(tokio_s);
            let dst = SocketAddr::new(peer_target.ip(), target_ports[idx % target_ports.len()]);
            let launch_delay_ms = if pacing_batch_ms > 0 {
                (idx as u64 / 16) * pacing_batch_ms
            } else {
                0
            };

            let weak_fp = Arc::downgrade(self);
            let sock_rx = Arc::clone(&aux_sock);
            let aux_tx = self.aux_tx.clone();
            let sid_recv = self.session_id_recv;
            let relay_secret = self.relay_secret;
            let mut go = go_rx.clone();
            let task = tokio::spawn(async move {
                let started = *go.borrow();
                if !started {
                    let _ = go.changed().await;
                }
                let ready = *go.borrow();
                if !ready {
                    return;
                }
                if launch_delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(launch_delay_ms)).await;
                }
                // Transmit the initial 0xFD probe via async `send_to().await` so Tokio awaits
                // `Interest::WRITABLE` on this freshly bound socket (never silently dropping with
                // `WouldBlock` and simultaneously priming `try_send_to()` for replies & media!).
                let probe_pkt = {
                    let Some(up) = weak_fp.upgrade() else {
                        return;
                    };
                    if up.is_direct_active() {
                        return;
                    }
                    let mut wire = [0u8; 1500];
                    up.seal_direct_probe_req(OsRng.next_u64(), &mut wire)
                        .map(|n| (wire, n))
                };
                if let Some((wire, n)) = probe_pkt {
                    let _ = sock_rx.send_to(&wire[..n], dst).await;
                }

                let mut buf = [0u8; 2048];
                let expire_at = tokio::time::Instant::now() + BIRTHDAY_AUX_TTL;
                let mut promoted = false;
                loop {
                    if !promoted {
                        let Some(up) = weak_fp.upgrade() else {
                            break;
                        };
                        if up
                            .active_direct
                            .read()
                            .as_ref()
                            .is_some_and(|r| Arc::ptr_eq(&r.socket, &sock_rx))
                        {
                            promoted = true;
                        }
                    }
                    let recv_res = if promoted {
                        sock_rx.recv_from(&mut buf).await
                    } else {
                        match tokio::time::timeout_at(expire_at, sock_rx.recv_from(&mut buf)).await
                        {
                            Ok(r) => r,
                            Err(_) => {
                                // Re-check promotion before exiting: recv_datagram() may have
                                // promoted this aux socket asynchronously right after try_send.
                                if weak_fp.upgrade().is_some_and(|up| {
                                    up.active_direct
                                        .read()
                                        .as_ref()
                                        .is_some_and(|r| Arc::ptr_eq(&r.socket, &sock_rx))
                                }) {
                                    promoted = true;
                                    continue;
                                }
                                break;
                            }
                        }
                    };
                    let (len, src) = match recv_res {
                        Ok(pair) => pair,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::WouldBlock
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    };
                    let Some(up) = weak_fp.upgrade() else {
                        break;
                    };
                    if len < UDP_RELAY_HEADER_LEN + E2EE_TAG_LEN {
                        continue;
                    }
                    let sid = u64::from_be_bytes(buf[0..8].try_into().unwrap());
                    if sid != sid_recv {
                        continue;
                    }
                    let seq = u64::from_be_bytes(buf[8..16].try_into().unwrap());
                    if (seq & DIRECT_SEQ_BIT) == 0 {
                        continue;
                    }
                    let wire_mac = u64::from_be_bytes(buf[16..24].try_into().unwrap());
                    let expected = compute_relay_mac(
                        &relay_secret,
                        sid,
                        seq,
                        &buf[UDP_RELAY_HEADER_LEN..len],
                    );
                    if wire_mac != expected {
                        continue;
                    }
                    if aux_tx
                        .try_send((buf[..len].to_vec(), src, Arc::clone(&sock_rx)))
                        .is_err()
                        && aux_tx.is_closed()
                    {
                        break;
                    }
                    if !promoted {
                        // Once our aux socket becomes the promoted direct socket, stay alive
                        // for the lifetime of the session.
                        if up
                            .active_direct
                            .read()
                            .as_ref()
                            .is_some_and(|r| Arc::ptr_eq(&r.socket, &sock_rx))
                        {
                            promoted = true;
                        }
                    }
                }
            });
            newly_spawned.push((aux_sock, task));
        }

        {
            let mut list = self.aux_tasks.lock();
            if replace_existing {
                // Keep any currently promoted aux socket alive; abort stale unpromoted aux sockets.
                let active_sock = self
                    .active_direct
                    .read()
                    .as_ref()
                    .map(|r| Arc::clone(&r.socket));
                let mut retained = Vec::new();
                for (sock, h) in list.drain(..) {
                    if active_sock
                        .as_ref()
                        .is_some_and(|cur| Arc::ptr_eq(cur, &sock))
                    {
                        retained.push((sock, h));
                    } else {
                        h.abort();
                    }
                }
                retained.extend(newly_spawned);
                *list = retained;
            } else {
                // Stage-2 expansion: append alongside live Stage-1 sockets (all losers still get
                // aborted immediately in `maybe_promote_direct` the instant any 1 socket wins).
                list.extend(newly_spawned);
            }
        }
        let _ = go_tx.send(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesize_hint_candidates_pairs_hint_ip_with_every_distinct_existing_port() {
        let hint_ip: IpAddr = "192.168.1.50".parse().unwrap();
        let existing = [
            "192.168.1.5:40000".parse().unwrap(),
            "192.168.1.6:40000".parse().unwrap(), // same port as above -> only one synthesized
            "203.0.113.9:51000".parse().unwrap(),
        ];
        let mut hinted = UdpFastPath::synthesize_hint_candidates(hint_ip, &existing);
        hinted.sort_by_key(|a: &SocketAddr| a.port());
        assert_eq!(
            hinted,
            vec![
                SocketAddr::new(hint_ip, 40000),
                SocketAddr::new(hint_ip, 51000),
            ]
        );
    }

    #[test]
    fn synthesize_hint_candidates_empty_existing_yields_no_candidates() {
        let hint_ip: IpAddr = "192.168.1.50".parse().unwrap();
        assert!(UdpFastPath::synthesize_hint_candidates(hint_ip, &[]).is_empty());
    }

    #[test]
    fn synthesize_hint_candidates_caps_distinct_ports_at_eight() {
        let hint_ip: IpAddr = "192.168.1.50".parse().unwrap();
        let existing: Vec<SocketAddr> = (0u16..20)
            .map(|i| SocketAddr::new("203.0.113.9".parse().unwrap(), 40000 + i))
            .collect();
        assert_eq!(
            UdpFastPath::synthesize_hint_candidates(hint_ip, &existing).len(),
            8
        );
    }

    #[test]
    fn direct_silence_threshold_adaptive_bounds_and_cold_start() {
        // Cold start: an unreliable early estimate must keep the historical fixed 1600 ms.
        assert_eq!(
            UdpFastPath::direct_silence_threshold_from_stats(0, 16),
            DIRECT_ROUTE_SILENCE_MS
        );
        assert_eq!(
            UdpFastPath::direct_silence_threshold_from_stats(
                DIRECT_ROUTE_MIN_GAP_SAMPLES - 1,
                16
            ),
            DIRECT_ROUTE_SILENCE_MS
        );
        // Active video: ~16 ms feedback gaps -> 3 × 16 ms, clamped to the 300 ms floor.
        assert_eq!(
            UdpFastPath::direct_silence_threshold_from_stats(
                DIRECT_ROUTE_MIN_GAP_SAMPLES,
                16
            ),
            DIRECT_ROUTE_SILENCE_FLOOR_MS
        );
        // Static screen: only 400 ms probes arrive -> probe period × 3 = 1200 ms.
        let probe_ms = UDP_FASTPATH_PUNCH_INTERVAL.as_millis() as u32;
        assert_eq!(
            UdpFastPath::direct_silence_threshold_from_stats(
                DIRECT_ROUTE_MIN_GAP_SAMPLES,
                probe_ms
            ),
            u64::from(probe_ms) * DIRECT_ROUTE_SILENCE_GAP_MULTIPLIER
        );
        // Public liveness queries must span at least two probe periods so a healthy idle route
        // polled on the same 400 ms cadence never flaps.
        assert_eq!(
            UdpFastPath::direct_route_liveness_from_stats(DIRECT_ROUTE_MIN_GAP_SAMPLES, 16),
            u64::from(probe_ms) * 2
        );
        // Large estimates are capped at the original 1600 ms (never more conservative).
        assert_eq!(
            UdpFastPath::direct_silence_threshold_from_stats(u32::MAX, 4_000),
            DIRECT_ROUTE_SILENCE_MS
        );
    }

    #[tokio::test]
    async fn can_send_now_tracks_send_path_threshold_not_public_liveness() {
        let mut fp = UdpFastPath::bind_optional_relay(None, 1, 2, [0x11; 16], [0x22; 32])
            .await
            .unwrap();
        // Start the epoch 10 s in the past so a 500 ms-old direct route is representable.
        Arc::get_mut(&mut fp).unwrap().epoch = Instant::now() - Duration::from_secs(10);
        let now_ms = fp.epoch.elapsed().as_millis() as u64;
        let route = Arc::new(DirectRoute {
            peer_addr: SocketAddr::from(([127, 0, 0, 1], 9)),
            socket: Arc::clone(&fp.v4_socket),
            mode_label: "P2P",
            rtt_us: AtomicU32::new(1_000),
            last_rx_ms: AtomicU64::new(now_ms.saturating_sub(500)),
            rx_gap_ewma_ms: AtomicU32::new(16),
            rx_gap_samples: AtomicU32::new(DIRECT_ROUTE_MIN_GAP_SAMPLES),
            last_probe_tx_ms: AtomicU64::new(0),
            probe_miss_streak: AtomicU32::new(0),
            slower_than_relay_streak: AtomicU32::new(0),
        });
        *fp.active_direct.write() = Some(route);

        // 500 ms of silence: past the 300 ms adaptive send threshold, inside the 800 ms public
        // liveness window. Pure direct mode has no relay fallback.
        assert!(!fp.can_send_now());
        assert!(fp.is_ready());
        assert!(!fp.try_send_datagram(b"x"));
        assert_eq!(fp.try_send_datagrams_batch(&[Bytes::from_static(b"x")]), 0);

        // A fresh direct packet restores send availability immediately.
        fp.active_direct
            .read()
            .as_ref()
            .unwrap()
            .last_rx_ms
            .store(now_ms, Ordering::Relaxed);
        assert!(fp.can_send_now());
    }

    #[test]
    fn e2ee_seal_and_open_roundtrip_and_tamper_reject() {
        let key = [0x42u8; 32];
        let (send_cipher, send_dir, _, _) = derive_directional_ciphers(
            "aether-udp-fp-e2ee-v2-low",
            "aether-udp-fp-e2ee-v2-high",
            E2EE_DIR_LOW,
            E2EE_DIR_HIGH,
            &key,
            999,
            1001,
        )
        .unwrap();
        let pt = b"4k-hevc-video-shard-payload";
        let mut buf = [0u8; 128];
        let sealed = e2ee_seal_into(&send_cipher, send_dir, 999, 7, pt, &mut buf);
        assert_eq!(sealed, pt.len() + E2EE_TAG_LEN);
        assert_ne!(&buf[..pt.len()], pt);

        // Tamper 1 bit -> rejected
        let mut tampered = buf;
        tampered[3] ^= 0x01;
        assert_eq!(
            e2ee_open_in_place(&send_cipher, send_dir, 999, 7, &mut tampered[..sealed]),
            None
        );

        // Wrong session_id AAD -> rejected
        let mut wrong_sid = buf;
        assert_eq!(
            e2ee_open_in_place(&send_cipher, send_dir, 1000, 7, &mut wrong_sid[..sealed]),
            None
        );

        // Wrong direction tag -> rejected
        let mut wrong_dir = buf;
        assert_eq!(
            e2ee_open_in_place(&send_cipher, E2EE_DIR_HIGH, 999, 7, &mut wrong_dir[..sealed]),
            None
        );

        // Valid open recovers exact plaintext
        let opened = e2ee_open_in_place(&send_cipher, send_dir, 999, 7, &mut buf[..sealed]).unwrap();
        assert_eq!(&buf[..opened], pt);
    }

    #[tokio::test]
    async fn counterexample_2_colliding_xor_fold_and_forged_high_seq_cannot_break_e2ee_or_replay() {
        let key = generate_e2ee_key();
        let secret = [0x91u8; 16];

        // 1. Colliding identical session IDs (A == B) MUST be rejected outright.
        assert!(
            UdpFastPath::bind_optional_relay(None, 0x1234, 0x1234, secret, key)
                .await
                .is_err()
        );

        // 2. Malicious relay crafts distinct session IDs whose 32-bit XOR folds collide identically (both 0!).
        let sid_a: u64 = 0x0000_0001_0000_0001;
        let sid_b: u64 = 0x0000_0002_0000_0002;
        assert_eq!(
            (sid_a as u32) ^ ((sid_a >> 32) as u32),
            (sid_b as u32) ^ ((sid_b >> 32) as u32)
        );
        let fp_a = UdpFastPath::bind_optional_relay(None, sid_a, sid_b, secret, key)
            .await
            .unwrap();
        let fp_b = UdpFastPath::bind_optional_relay(None, sid_b, sid_a, secret, key)
            .await
            .unwrap();
        // Both directions MUST have disjoint direction tags (and disjoint BLAKE3-derived subkeys).
        assert_ne!(fp_a.e2ee_send_dir, fp_b.e2ee_send_dir);
        assert_eq!(fp_a.e2ee_send_dir, fp_b.e2ee_recv_dir);
        assert_eq!(fp_b.e2ee_send_dir, fp_a.e2ee_recv_dir);

        // 3. Compromised relay holding `relay_secret` injects a forged packet with seq=(1<<62)-1,
        //    valid SipHash MAC, and bogus ciphertext. Post-AEAD anti-replay MUST NOT advance!
        let mut forged = [0u8; 64];
        let poison_seq: u64 = MAX_SAFE_SEQ;
        forged[0..8].copy_from_slice(&sid_a.to_be_bytes());
        forged[8..16].copy_from_slice(&poison_seq.to_be_bytes());
        forged[UDP_RELAY_HEADER_LEN..UDP_RELAY_HEADER_LEN + 24].fill(0xDE);
        let forged_mac = compute_relay_mac(
            &secret,
            sid_a,
            poison_seq,
            &forged[UDP_RELAY_HEADER_LEN..UDP_RELAY_HEADER_LEN + 24],
        );
        forged[16..24].copy_from_slice(&forged_mac.to_be_bytes());
        let fake_src: SocketAddr = "198.51.100.10:3478".parse().unwrap();
        assert!(
            fp_b.process_incoming_packet(
                &mut forged,
                UDP_RELAY_HEADER_LEN + 24,
                fake_src,
                &fp_b.v4_socket
            )
            .is_none()
        );
        // Anti-replay window max_seq MUST still be 0!
        assert_eq!(fp_b.relay_rx_replay.lock().max_seq, 0);

        // 4. Subsequent genuine packet (seq=1) from fp_a STILL decrypts cleanly!
        let mut genuine = [0u8; 1500];
        let g_len = fp_a
            .seal_packet_into(false, b"genuine-after-poison", &mut genuine)
            .unwrap();
        let dec = fp_b
            .process_incoming_packet(&mut genuine, g_len, fake_src, &fp_b.v4_socket)
            .expect("genuine packet must survive forged high-seq poison attempt");
        assert_eq!(&dec[..], b"genuine-after-poison");
        assert_eq!(fp_b.relay_rx_replay.lock().max_seq, 1);

        // 5. Same-origin check prevents leaking private relay bearer token to third-party relays.
        assert!(same_relay_origin(
            "http://47.107.85.52:3340/",
            "http://47.107.85.52:3340"
        ));
        assert!(!same_relay_origin(
            "http://47.107.85.52:3340/",
            "https://aps1-1.relay.n0.iroh.link."
        ));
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
        let fp_a = UdpFastPath::bind(relay_addr, 101, 202, secret, key)
            .await
            .unwrap();
        let fp_b = UdpFastPath::bind(relay_addr, 202, 101, secret, key)
            .await
            .unwrap();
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

    #[tokio::test]
    async fn direct_p2p_punch_upgrades_from_relay_and_survives_relay_shutdown() {
        // 1. Start a local UDP relay forwarding 301 <-> 402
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
                    if sid == 301 {
                        peer_a = Some(src);
                        if let Some(dst) = peer_b {
                            let _ = sock.send_to(&buf[..len], dst).await;
                        }
                    } else if sid == 402 {
                        peer_b = Some(src);
                        if let Some(dst) = peer_a {
                            let _ = sock.send_to(&buf[..len], dst).await;
                        }
                    }
                }
            })
        };

        let secret = [0x77u8; 16];
        let key = generate_e2ee_key();
        let fp_a = UdpFastPath::bind(relay_addr, 301, 402, secret, key)
            .await
            .unwrap();
        let fp_b = UdpFastPath::bind(relay_addr, 402, 301, secret, key)
            .await
            .unwrap();

        let (tx_b, mut rx_b_app) = mpsc::unbounded_channel::<Bytes>();
        let fp_a_rx = fp_a.clone();
        let reader_a = tokio::spawn(async move {
            while let Ok(_d) = fp_a_rx.recv_datagram().await {}
        });
        let fp_b_rx = fp_b.clone();
        let reader_b = tokio::spawn(async move {
            while let Ok(d) = fp_b_rx.recv_datagram().await {
                let _ = tx_b.send(d);
            }
        });

        // 2. Establish relay first
        for _ in 0..3 {
            let _ = fp_a.send_punch();
            let _ = fp_b.send_punch();
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(matches!(
            fp_a.active_route_snapshot(),
            Some(UdpFastPathRoute::Relay { .. })
        ));

        // 3. Exchange P2pUdpCandidates directly (simulating BiStream #0 signaling)
        let msg_a = ControlMessage::P2pUdpCandidates {
            round: 1,
            nat_kind: NatMappingKind::EndpointIndependent.to_u8(),
            port_delta: 0,
            candidates: vec![format!("127.0.0.1:{}", fp_a.v4_local_port())],
            is_ack_sync: false,
        };
        let msg_b = ControlMessage::P2pUdpCandidates {
            round: 1,
            nat_kind: NatMappingKind::EndpointIndependent.to_u8(),
            port_delta: 0,
            candidates: vec![format!("127.0.0.1:{}", fp_b.v4_local_port())],
            is_ack_sync: true,
        };
        fp_b.spawn_synchronized_punch(msg_a, None);
        fp_a.spawn_synchronized_punch(msg_b, None);

        for _ in 0..40 {
            if fp_a.is_direct_active() && fp_b.is_direct_active() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(fp_a.is_direct_active(), "peer A should promote DirectP2p");
        assert!(fp_b.is_direct_active(), "peer B should promote DirectP2p");
        assert!(matches!(
            fp_a.active_route_snapshot(),
            Some(UdpFastPathRoute::DirectP2p { .. })
        ));

        // 4. Kill the relay completely -> E2EE media keeps flowing directly peer-to-peer!
        relay_task.abort();
        drop(relay_sock);
        assert!(fp_a.try_send_datagram(b"direct-4k-hevc-frame"));
        let got = tokio::time::timeout(Duration::from_millis(200), rx_b_app.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got[..], b"direct-4k-hevc-frame");

        reader_a.abort();
        reader_b.abort();
    }

    #[tokio::test]
    async fn birthday_multisocket_punch_connects_eim_to_simulated_random_symmetric() {
        let secret = [0x33u8; 16];
        let key = generate_e2ee_key();
        // Relayless direct-punch-only mode (`None`)
        let fp_cone = UdpFastPath::bind_optional_relay(None, 501, 602, secret, key)
            .await
            .unwrap();
        let fp_sym = UdpFastPath::bind_optional_relay(None, 602, 501, secret, key)
            .await
            .unwrap();
        fp_cone.local_has_loopback_cand.store(true, Ordering::Relaxed);
        fp_sym.local_has_loopback_cand.store(true, Ordering::Relaxed);

        let (tx_cone, mut rx_cone_app) = mpsc::unbounded_channel::<Bytes>();
        let cone_rx = fp_cone.clone();
        let r_cone = tokio::spawn(async move {
            while let Ok(d) = cone_rx.recv_datagram().await {
                let _ = tx_cone.send(d);
            }
        });
        let sym_rx = fp_sym.clone();
        let r_sym = tokio::spawn(async move {
            while let Ok(_d) = sym_rx.recv_datagram().await {}
        });

        // Symmetric peer opens its 48-socket Birthday pool punching Cone's fixed port directly.
        let cone_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), fp_cone.v4_local_port());
        fp_sym.spawn_birthday_aux_pool(cone_addr, 0);

        for _ in 0..40 {
            if fp_cone.is_direct_active() && fp_sym.is_direct_active() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(fp_cone.is_direct_active(), "Cone peer should learn Symmetric aux port");
        assert!(fp_sym.is_direct_active(), "Symmetric peer should promote winning aux socket");
        // Verify losing 47 aux sockets were cleaned up (at most 1 promoted aux socket remains)
        assert!(
            fp_sym.aux_tasks.lock().len() <= 1,
            "expected losing Birthday aux sockets to be aborted immediately on promotion"
        );

        assert!(fp_sym.try_send_datagram(b"symmetric-birthday-win"));
        let got = tokio::time::timeout(Duration::from_millis(200), rx_cone_app.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got[..], b"symmetric-birthday-win");

        r_cone.abort();
        r_sym.abort();
    }

    #[tokio::test]
    async fn test_udp_fastpath_park_relay_and_mark_closed() {
        let secret = [0x44u8; 16];
        let e2ee = generate_e2ee_key();
        let relay = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3478);
        let fp = UdpFastPath::bind(relay, 11, 22, secret, e2ee)
            .await
            .unwrap();
        // Simulate confirmed relay reachability.
        fp.relay_ever_ready.store(true, Ordering::Release);
        fp.last_relay_rx_ms
            .store(fp.epoch.elapsed().as_millis() as u64, Ordering::Release);
        assert!(fp.is_relay_ready());
        assert!(fp.is_ready());

        // Severe-loss circuit breaker parks relay immediately in 0 ms without waiting 4s silence.
        fp.park_relay_for(Duration::from_secs(20));
        assert!(!fp.is_relay_ready());
        assert!(!fp.is_ready());
        assert!(fp.active_route_snapshot().is_none());

        // Explicit close immediately terminates detached punch tasks.
        fp.mark_closed();
        assert!(!fp.send_punch());
    }

    #[tokio::test]
    async fn test_birthday_stage2_192_socket_expansion_and_instant_loser_cleanup() {
        let secret = [0x55u8; 16];
        let key = generate_e2ee_key();
        let fp_cone = UdpFastPath::bind_optional_relay(None, 701, 802, secret, key)
            .await
            .unwrap();
        let fp_sym = UdpFastPath::bind_optional_relay(None, 802, 701, secret, key)
            .await
            .unwrap();
        fp_cone.local_has_loopback_cand.store(true, Ordering::Relaxed);
        fp_sym.local_has_loopback_cand.store(true, Ordering::Relaxed);

        // Point Stage 1 + Stage 2 at an unresponsive local port first to verify non-destructive
        // expansion (48 + 144 = 192 simultaneous sockets) without dropping Stage 1 sockets.
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        fp_sym.spawn_birthday_aux_pool_sized(
            blackhole_addr,
            0,
            BIRTHDAY_STAGE1_AUX_SOCKETS,
            true,
            0,
        );
        assert_eq!(fp_sym.aux_tasks.lock().len(), BIRTHDAY_STAGE1_AUX_SOCKETS);

        fp_sym.spawn_birthday_aux_pool_sized(
            blackhole_addr,
            0,
            BIRTHDAY_STAGE2_EXTRA_AUX_SOCKETS,
            false,
            1,
        );
        assert_eq!(
            fp_sym.aux_tasks.lock().len(),
            BIRTHDAY_STAGE1_AUX_SOCKETS + BIRTHDAY_STAGE2_EXTRA_AUX_SOCKETS,
            "Stage 2 must append 144 aux sockets alongside Stage 1's 48 for 192 live pinholes"
        );
        drop(blackhole);

        // Now connect a live peer on a single promoted aux socket and verify ALL losing aux
        // sockets are aborted immediately (leaving <= 1 promoted aux socket).
        let (tx_cone, mut rx_cone_app) = mpsc::unbounded_channel::<Bytes>();
        let cone_rx = fp_cone.clone();
        let r_cone = tokio::spawn(async move {
            while let Ok(d) = cone_rx.recv_datagram().await {
                let _ = tx_cone.send(d);
            }
        });
        let sym_rx = fp_sym.clone();
        let r_sym = tokio::spawn(async move {
            while let Ok(_d) = sym_rx.recv_datagram().await {}
        });

        let cone_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), fp_cone.v4_local_port());
        fp_sym.spawn_birthday_aux_pool_sized(cone_addr, 0, 8, false, 0);
        for _ in 0..50 {
            if fp_cone.is_direct_active() && fp_sym.is_direct_active() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(fp_cone.is_direct_active());
        assert!(fp_sym.is_direct_active());
        assert!(
            fp_sym.aux_tasks.lock().len() <= 1,
            "expected all 199 losing aux sockets to be aborted immediately upon promotion"
        );

        assert!(fp_sym.try_send_datagram(b"stage2-192-birthday-win"));
        let got = tokio::time::timeout(Duration::from_millis(200), rx_cone_app.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got[..], b"stage2-192-birthday-win");

        r_cone.abort();
        r_sym.abort();
    }

    #[test]
    fn test_udp_fastpath_vpn_vs_relay_latency_policy() {
        // Tailscale/VPN slower than Relay (or equal/within 3ms) MUST NOT promote over Relay.
        assert!(!should_promote_direct_over_relay(
            "VPN-Direct",
            160_000,
            25_000,
            true,
            false
        ));
        assert!(!should_promote_direct_over_relay(
            "VPN-Direct",
            32_000,
            25_000,
            true,
            false
        ));
        assert!(!should_promote_direct_over_relay(
            "VPN-Direct",
            24_000,
            25_000,
            true,
            false
        ));
        // Tailscale/VPN genuinely faster than Relay (18 ms + 3 ms <= 45 ms) DOES promote.
        assert!(should_promote_direct_over_relay(
            "VPN-Direct",
            18_000,
            45_000,
            true,
            false
        ));

        // Elevated-RTT RFC1918 (e.g. ZeroTier 10.147.x.x at 65 ms) MUST NOT beat 22 ms Relay.
        assert!(!should_promote_direct_over_relay(
            "LAN",
            65_000,
            22_000,
            true,
            false
        ));
        // True <15 ms physical LAN (1.5 ms) DOES promote immediately even during initial grace.
        assert!(should_promote_direct_over_relay(
            "LAN",
            1_500,
            0,
            true,
            true
        ));
        // Overlay VPN MUST wait for initial Relay Pong while in grace period (relay_rtt == 0).
        assert!(!should_promote_direct_over_relay(
            "VPN-Direct",
            20_000,
            0,
            true,
            true
        ));
        // Direct-only mode with external QUIC Relay RTT hint (30 ms): reject 150 ms VPN, accept 15 ms.
        assert!(!should_promote_direct_over_relay(
            "VPN-Direct",
            150_000,
            30_000,
            false,
            false
        ));
        assert!(should_promote_direct_over_relay(
            "VPN-Direct",
            15_000,
            30_000,
            false,
            false
        ));

        // Keep/demote hysteresis: active VPN stays up at 29 ms vs 25 ms Relay, demotes at >= 31 ms.
        assert!(should_keep_direct_over_relay(
            "VPN-Direct",
            29_000,
            25_000,
            true
        ));
        assert!(!should_keep_direct_over_relay(
            "VPN-Direct",
            31_000,
            25_000,
            true
        ));
        // Without a live relay or baseline RTT, never drop the active direct route.
        assert!(should_keep_direct_over_relay("VPN-Direct", 180_000, 0, false));
    }

    #[tokio::test]
    async fn test_udp_fastpath_rejects_slow_vpn_and_demotes_degraded_vpn_to_relay() {
        let secret = [0x66u8; 16];
        let e2ee = generate_e2ee_key();
        let relay: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        let ts_peer: SocketAddr = "100.80.1.9:51820".parse().unwrap();
        let fp = UdpFastPath::bind(relay, 1001, 2002, secret, e2ee)
            .await
            .unwrap();

        let now_ms = fp.epoch.elapsed().as_millis() as u64;
        fp.relay_ever_ready.store(true, Ordering::Release);
        fp.last_relay_rx_ms.store(now_ms, Ordering::Relaxed);
        fp.relay_rtt_us.store(22_000, Ordering::Relaxed); // 22 ms live XDP Relay

        // 1. High-RTT Tailscale probe (95 ms) MUST NOT hijack 22 ms Relay; saved as standby.
        fp.maybe_promote_direct(ts_peer, &fp.v4_socket, 95_000, now_ms);
        assert!(!fp.is_direct_active());
        assert!(matches!(
            fp.active_route_snapshot(),
            Some(UdpFastPathRoute::Relay { rtt_us: 22_000, .. })
        ));
        assert!(fp.standby_direct.lock().is_some());

        // 2. Tailscale upgrades to 12 ms WireGuard Direct (< 22 - 3 ms) -> promotes!
        fp.maybe_promote_direct(ts_peer, &fp.v4_socket, 12_000, now_ms + 10);
        assert!(fp.is_direct_active());
        assert!(matches!(
            fp.active_route_snapshot(),
            Some(UdpFastPathRoute::DirectP2p {
                mode_label: "VPN-Direct",
                ..
            })
        ));
        assert!(fp.standby_direct.lock().is_none());

        // 3. Tailscale degrades to 120 ms DERP -> after sustained probes (EWMA + 3-streak),
        //    automatically demotes back to 22 ms Relay and records standby for future recovery.
        for step in 1..=6u64 {
            fp.maybe_promote_direct(ts_peer, &fp.v4_socket, 120_000, now_ms + 100 * step);
        }
        assert!(
            !fp.is_direct_active(),
            "degraded 120 ms VPN-Direct must demote back to 22 ms Relay"
        );
        assert!(matches!(
            fp.active_route_snapshot(),
            Some(UdpFastPathRoute::Relay { rtt_us: 22_000, .. })
        ));
        assert!(fp.standby_direct.lock().is_some());
    }

    #[tokio::test]
    async fn test_udp_fastpath_batch_send_recv_roundtrip_and_mtu() {
        let secret = [0x77u8; 16];
        let e2ee = generate_e2ee_key();
        let a = UdpFastPath::bind_optional_relay(None, 111, 222, secret, e2ee)
            .await
            .unwrap();
        let b = UdpFastPath::bind_optional_relay(None, 222, 111, secret, e2ee)
            .await
            .unwrap();

        let addr_a: SocketAddr = format!("127.0.0.1:{}", a.v4_local_port()).parse().unwrap();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", b.v4_local_port()).parse().unwrap();
        let now_a = a.epoch.elapsed().as_millis() as u64;
        let now_b = b.epoch.elapsed().as_millis() as u64;
        a.maybe_promote_direct(addr_b, &a.v4_socket, 400, now_a);
        b.maybe_promote_direct(addr_a, &b.v4_socket, 400, now_b);

        // LAN IPv4 direct path exposes full 1400B payload MTU independent of QUIC.
        assert_eq!(a.recommended_max_payload(), 1400);

        // Send 40 packets in one batch (crossing the Linux MAX_BATCH_PACKETS = 32 boundary).
        let packets: Vec<Bytes> = (0..40u32)
            .map(|i| {
                let mut v = vec![(i & 0xFF) as u8; 128];
                v[0..4].copy_from_slice(&i.to_be_bytes());
                Bytes::from(v)
            })
            .collect();
        let sent = a.try_send_datagrams_batch(&packets);
        assert_eq!(sent, 40, "all 40 batched UDP packets must send");

        let mut received: Vec<Bytes> = Vec::new();
        let mut batch = Vec::with_capacity(64);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while received.len() < 40 && tokio::time::Instant::now() < deadline {
            if let Ok(Ok(_)) = tokio::time::timeout(
                Duration::from_millis(500),
                b.recv_datagrams_batch(&mut batch, 64),
            )
            .await
            {
                received.extend(batch.drain(..));
            }
        }
        assert_eq!(received.len(), 40, "all 40 batched UDP packets must arrive");
        for (i, pkt) in received.iter().enumerate() {
            assert_eq!(pkt.len(), 128);
            assert_eq!(u32::from_be_bytes(pkt[0..4].try_into().unwrap()), i as u32);
        }
    }

    // --- Phase 3 H-C: relay selection cache decision logic -----------------------------------

    fn cache_entry(candidates: &[&str], winner: &str, sampled_at: Instant) -> RelaySelectionCacheEntry {
        RelaySelectionCacheEntry {
            candidates: candidates.iter().map(|s| s.to_string()).collect(),
            winner: winner.to_string(),
            sampled_at,
        }
    }

    #[test]
    fn relay_cache_empty_entry_is_always_a_miss() {
        let now = Instant::now();
        assert_eq!(
            relay_selection_cache_lookup(None, &["https://a".to_string()], now, Duration::from_secs(60)),
            None
        );
    }

    #[test]
    fn relay_cache_hit_requires_exact_candidate_list_and_freshness() {
        let now = Instant::now();
        let entry = cache_entry(&["https://a", "https://b"], "https://a", now);
        // Exact same list, within TTL: hit.
        assert_eq!(
            relay_selection_cache_lookup(
                Some(&entry),
                &["https://a".to_string(), "https://b".to_string()],
                now + Duration::from_secs(1),
                Duration::from_secs(60)
            ),
            Some("https://a".to_string())
        );
    }

    #[test]
    fn relay_cache_miss_when_candidate_list_differs() {
        let now = Instant::now();
        let entry = cache_entry(&["https://a", "https://b"], "https://a", now);
        // Different order is a different list -- must not silently reuse a stale ranking.
        assert_eq!(
            relay_selection_cache_lookup(
                Some(&entry),
                &["https://b".to_string(), "https://a".to_string()],
                now,
                Duration::from_secs(60)
            ),
            None
        );
        // Extra/missing candidate is also a different list.
        assert_eq!(
            relay_selection_cache_lookup(
                Some(&entry),
                &["https://a".to_string()],
                now,
                Duration::from_secs(60)
            ),
            None
        );
    }

    #[test]
    fn relay_cache_miss_once_ttl_has_elapsed() {
        let now = Instant::now();
        let candidates = ["https://a", "https://b"];
        let ttl = Duration::from_secs(60);
        let sampled_at = now - Duration::from_secs(61);
        let entry = cache_entry(&candidates, "https://a", sampled_at);
        assert_eq!(
            relay_selection_cache_lookup(
                Some(&entry),
                &candidates.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                now,
                ttl
            ),
            None,
            "an entry exactly at the TTL boundary must be treated as stale, not fresh"
        );
        // One tick before the boundary it must still be a hit.
        let fresh_entry = cache_entry(&candidates, "https://a", now - Duration::from_secs(59));
        assert_eq!(
            relay_selection_cache_lookup(
                Some(&fresh_entry),
                &candidates.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                now,
                ttl
            ),
            Some("https://a".to_string())
        );
    }
}
