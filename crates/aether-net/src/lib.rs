pub mod clipboard_lazy;
pub mod dir_browse;
pub mod file_transfer_v2;
pub mod lan_discovery;
pub mod nat_traversal;
pub mod path_policy;
pub mod tcp_tunnel;
pub mod udp_fastpath;

use aether_crypto::{
    generate_auth_nonce, sign_trusted_auth_challenge, verify_trusted_auth_response, DeviceIdentity,
    HostPakeHandshake, TrustedPeerStore, ViewerPakeHandshake,
};
use aether_proto::{
    derive_short_code_from_pubkey, normalize_short_code, sanitize_filename,
    sanitize_relative_clipboard_path, AudioDatagram, ClipboardFileEntry, ControlMessage,
    CursorPosDatagram, FileTransferFrame, InputEvent, SequencedInputFrame,
    SignedNodeLease, AETHER_ALPN, AUTH_REJECT_INVALID_DUAL_PASSCODE, AUTH_REJECT_INVALID_PASSCODE,
    AUTH_REJECT_MANUAL_DECLINED, AUTH_REJECT_MANUAL_TIMEOUT, CAP_AUDIO_CONTROL,
    CAP_CLIPBOARD_LAZY, CAP_CLIPBOARD_MEDIA, CAP_CODEC_NEGOTIATION, CAP_CURSOR_SHAPE_RESYNC, CAP_DEFAULT_INTERACTIVE,
    CAP_DRAG_DROP_FILES, CAP_FILE_RESUME, CAP_INTRA_REFRESH, CAP_AV1_CODEC, CAP_MANUAL_APPROVAL_NOTICE, CAP_MEDIA_PATH_V2, CAP_P2P_UDP_PUNCH,
    CAP_PRIVACY_SCREEN, CAP_REMOTE_TERMINAL, CAP_TRUSTED_AUTH, CAP_VIDEO_PAUSE,
    CAP_VIDEO_PIPELINE_WATCHDOG, CAP_VIDEO_PIPELINE_WATCHDOG_V2,
    CAP_VIEW_ONLY_CONTROL, CAP_VIEWER_HW_YUV444_DEC, CAP_VIRTUAL_DISPLAY, CAP_YUV444_NEGOTIATION,
    FILE_CHUNK_BYTES,
    MAX_CLIPBOARD_FILE_BATCH_BYTES, MAX_CLIPBOARD_FILE_BATCH_ITEMS, MAX_CLIPBOARD_IMAGE_PIXELS,
    MAX_CLIPBOARD_IMAGE_PNG_BYTES, MAX_DROP_FILE_BATCH_ITEMS, MAX_FILE_TRANSFER_BYTES,
    PACKET_TYPE_AUDIO, PACKET_TYPE_CURSOR_POS, PACKET_TYPE_RECEIVER_FEEDBACK,
    PACKET_TYPE_URGENT_INPUT, PACKET_TYPE_VIDEO, PACKET_TYPE_VIDEO_NACK, PROTOCOL_VERSION,
    ProtoError, ReceiverFeedbackDatagram, SEQUENCED_INPUT_STREAM_MAGIC, TerminalStreamMsg,
    VideoNackDatagram,
};
pub use aether_signal::SignalClient;
use anyhow::Context;
use bytes::Bytes;
use iroh::{
    endpoint::{
        presets,
        transports::{
            FourTuple, PathSelection, PathSelectionContext, PathSelectionData, PathSelector,
        },
        AckFrequencyConfig, Connection, Controller, ControllerFactory, ControllerMetrics, Incoming,
        QuicTransportConfig, RecvStream, RttEstimator, SendStream, VarInt,
    },
    tls::CaTlsConfig,
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
};
pub use iroh::endpoint::{
    Connection as QuicConnection, RecvStream as QuicRecvStream, SendStream as QuicSendStream,
};
use iroh_relay::RelayQuicConfig;
use parking_lot::RwLock;
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    future::Future,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    str::FromStr,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
};
use url::Url;

/// Thread-safe slot holding an optional Zero-Trust raw UDP fast-path (`3478/udp`) handle
/// shared across Viewer mouse/key senders, NACK senders, and HUD telemetry.
pub type SharedUdpFastPath = Arc<RwLock<Option<Arc<udp_fastpath::UdpFastPath>>>>;

/// Per-step timeout for incoming Host QUIC + BiStream #0 + PAKE/Ed25519 handshakes (excluding the
/// interactive 30s manual host approval dialog) so slow WAN relays or cold host wakes never trip
/// spurious `dual pake timeout` closes while half-open zombies still reap cleanly.
const HOST_HANDSHAKE_STEP_TIMEOUT: Duration = Duration::from_secs(15);
const VIEWER_HANDSHAKE_STEP_TIMEOUT: Duration = Duration::from_secs(15);

/// Opaque wrapper around an accepted incoming QUIC connection so Host accept loops can spawn
/// concurrent handshake tasks without head-of-line blocking subsequent reconnect attempts.
pub struct IncomingHostConn(Incoming);

/// Creates an initially empty [`SharedUdpFastPath`] handle.
pub fn new_shared_udp_fastpath() -> SharedUdpFastPath {
    Arc::new(RwLock::new(None))
}

#[inline]
pub fn send_datagram_prefer_fastpath(
    udp_fp: &SharedUdpFastPath,
    conn: &Connection,
    dgram: Bytes,
) {
    let sent_fp = {
        let guard = udp_fp.read();
        guard
            .as_ref()
            .is_some_and(|fp| fp.is_ready() && fp.try_send_datagram(&dgram))
    };
    if !sent_fp {
        let _ = conn.send_datagram(dgram);
    }
}

/// Parsed incoming unreliable datagram multiplexed over the QUIC connection.
pub enum IncomingDatagram {
    VideoShard(Bytes),
    CursorPos(CursorPosDatagram),
    AudioPacket(AudioDatagram),
    UrgentInput(SequencedInputFrame),
    VideoNack(VideoNackDatagram),
    ReceiverFeedback(ReceiverFeedbackDatagram),
    Other(Bytes),
}

/// Live QUIC transport path snapshot reported directly by `iroh` (`Direct` UDP vs `Relay` + path RTT).
#[derive(Debug, Clone)]
pub struct ActivePathStats {
    pub is_direct: bool,
    pub rtt: Duration,
    /// `LAN`, `P2P` (public IPv4, usually hole-punched), `P2P-v6` (global IPv6) or `Relay`.
    pub mode_label: &'static str,
    /// Remote address of the selected path (e.g. `192.168.1.20:51820` or `[2408:...]:51820`).
    pub peer_addr: String,
}

/// Extracts a `SocketAddr` from a transport address `Debug` string such as `Ip(1.2.3.4:5)`.
fn socket_from_debug(raw: &str) -> Option<SocketAddr> {
    if let Ok(sock) = raw.trim().parse() {
        return Some(sock);
    }
    let start = raw.find('(')? + 1;
    let end = raw.rfind(')')?;
    raw.get(start..end)?.trim().parse().ok()
}

fn is_private_v4(v4: &std::net::Ipv4Addr) -> bool {
    let oct = v4.octets();
    oct[0] == 10 || (oct[0] == 172 && (16..=31).contains(&oct[1])) || (oct[0] == 192 && oct[1] == 168)
}

/// Unique local IPv6 (`fc00::/7`), i.e. a LAN-scoped IPv6 address.
fn is_ula_v6(v6: &std::net::Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

/// Virtual-LAN / mesh VPN overlay IPv4 ranges whose underlying transport may traverse third-party
/// relays (`100.64.0.0/10` Tailscale / Headscale / EasyTier / NetBird, `25.0.0.0/8` Hamachi,
/// `26.0.0.0/8` Radmin VPN) and therefore MUST be latency-evaluated against our Relay.
fn is_overlay_vpn_v4(v4: &std::net::Ipv4Addr) -> bool {
    let oct = v4.octets();
    (oct[0] == 100 && (64..=127).contains(&oct[1])) || oct[0] == 25 || oct[0] == 26
}

/// Tailscale unique-local IPv6 mesh prefix (`fd7a:115c:a1e0::/48`).
fn is_tailscale_v6(v6: &std::net::Ipv6Addr) -> bool {
    let seg = v6.segments();
    seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
}

/// HUD label for a direct path given the peer's socket address.
pub(crate) fn direct_path_label(sock: &SocketAddr) -> &'static str {
    match sock.ip() {
        IpAddr::V4(v4) if is_overlay_vpn_v4(&v4) => "VPN-Direct",
        IpAddr::V4(v4) if is_private_v4(&v4) || v4.is_loopback() => "LAN",
        IpAddr::V4(_) => "P2P",
        IpAddr::V6(v6) if is_tailscale_v6(&v6) => "VPN-Direct",
        IpAddr::V6(v6) if is_ula_v6(&v6) || v6.is_loopback() => "LAN",
        IpAddr::V6(_) => "P2P-v6",
    }
}

/// Returns true for publicly routable global unicast IPv6 addresses (`2000::/3`), excluding
/// loopback, ULA (`fc00::/7`), Tailscale, and link-local (`fe80::/10`).
pub fn is_global_v6(sock: &SocketAddr) -> bool {
    match sock.ip() {
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !is_ula_v6(&v6)
                && !is_tailscale_v6(&v6)
                && (seg0 & 0xffc0) != 0xfe80
                && (seg0 & 0xe000) == 0x2000
        }
        IpAddr::V4(_) => false,
    }
}

/// Heuristic "same link" test between a local interface address and a peer candidate: private
/// IPv4 in the same /24 (`192.168.x`) or /16 (`10.x`, `172.16-31.x`), IPv6 in the same /64 (ULA or
/// global, since a shared /64 means a shared link), or both loopback (same machine).
fn same_lan(local: &SocketAddr, remote: &SocketAddr) -> bool {
    match (local.ip(), remote.ip()) {
        (IpAddr::V4(l), IpAddr::V4(r)) => {
            if l.is_loopback() && r.is_loopback() {
                return true;
            }
            if !is_private_v4(&l) || !is_private_v4(&r) {
                return false;
            }
            let (lo, ro) = (l.octets(), r.octets());
            if lo[0] == 192 {
                lo[..3] == ro[..3]
            } else {
                lo[..2] == ro[..2]
            }
        }
        (IpAddr::V6(l), IpAddr::V6(r)) => {
            if l.is_loopback() && r.is_loopback() {
                return true;
            }
            !l.is_unspecified() && l.segments()[..4] == r.segments()[..4]
        }
        _ => false,
    }
}

/// Overlay / virtual-LAN reachability check (Tailscale `100.64.0.0/10` or `fd7a:115c:a1e0::/48`,
/// plus cross-subnet ZeroTier/WireGuard `10/8` or `172.16/12` meshes not matched by [`same_lan`]).
fn same_overlay_vpn(local: &SocketAddr, remote: &SocketAddr) -> bool {
    match (local.ip(), remote.ip()) {
        (IpAddr::V4(l), IpAddr::V4(r)) => {
            if is_overlay_vpn_v4(&l) && is_overlay_vpn_v4(&r) {
                return true;
            }
            let (lo, ro) = (l.octets(), r.octets());
            (lo[0] == 10 && ro[0] == 10)
                || ((16..=31).contains(&lo[1])
                    && lo[0] == 172
                    && ro[0] == 172
                    && (16..=31).contains(&ro[1]))
        }
        (IpAddr::V6(l), IpAddr::V6(r)) => is_tailscale_v6(&l) && is_tailscale_v6(&r),
        _ => false,
    }
}

/// Summarizes which publicly routable candidates a set of addresses contains, e.g. `IPv4+IPv6`,
/// `IPv6`, `IPv4(CGNAT)` or `none`. Carrier-grade NAT (`100.64.0.0/10`) addresses are not
/// reachable from the internet, so they are flagged separately.
pub fn public_candidate_summary(addrs: impl IntoIterator<Item = SocketAddr>) -> String {
    let (mut v4, mut cgnat, mut v6) = (false, false, false);
    for sock in addrs {
        match sock.ip() {
            IpAddr::V4(ip) => {
                let o = ip.octets();
                if o[0] == 100 && (64..=127).contains(&o[1]) {
                    cgnat = true;
                } else if o[0] == 25 || o[0] == 26 {
                    // Virtual mesh VPN ranges (Hamachi 25/8, Radmin VPN 26/8) are not internet-public.
                } else if !is_private_v4(&ip)
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && !ip.is_unspecified()
                {
                    v4 = true;
                }
            }
            IpAddr::V6(ip) => {
                let seg0 = ip.segments()[0];
                if !is_ula_v6(&ip)
                    && !ip.is_loopback()
                    && !ip.is_unspecified()
                    && (seg0 & 0xffc0) != 0xfe80
                {
                    v6 = true;
                }
            }
        }
    }
    let mut parts = Vec::new();
    if v4 {
        parts.push("IPv4");
    } else if cgnat {
        parts.push("IPv4(CGNAT)");
    }
    if v6 {
        parts.push("IPv6");
    }
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join("+")
    }
}

/// Endpoint with no UDP sockets, only the given relay: every packet must traverse the relay, so
/// QUIC NAT traversal has no local IP path to promote.
async fn bind_relay_only_endpoint(
    identity: &DeviceIdentity,
    relay_cfg: RelayConfig,
    pinned_qad_certs: &PinnedQadCerts,
) -> anyhow::Result<Endpoint> {
    Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&identity.secret_bytes()))
        .transport_config(build_quic_transport_config())
        .alpns(vec![AETHER_ALPN.to_vec()])
        .ca_tls_config(build_ca_tls_config(pinned_qad_certs))
        .clear_ip_transports()
        .relay_mode(RelayMode::Custom(RelayMap::from_iter([relay_cfg])))
        .bind()
        .await
        .context("failed to bind relay-only endpoint")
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
    let raw_addr = format!("{:?}", selected.remote_addr());
    let sock = socket_from_debug(&raw_addr);
    let mode_label = match (is_direct, sock.as_ref()) {
        (true, Some(s)) => direct_path_label(s),
        (true, None) => "Direct",
        (false, _) => "Relay",
    };
    Some(ActivePathStats {
        is_direct,
        rtt: selected.rtt(),
        mode_label,
        peer_addr: sock.map(|s| s.to_string()).unwrap_or(raw_addr),
    })
}

/// Phase 3 A3 optional optimization (05-phase3-design doc §3.3, "加快快速通道直连建立"):
/// when the QUIC connection is itself already a confirmed no-NAT-ambiguity direct path (LAN,
/// overlay VPN, or global IPv6 -- the three `PathKind`s `path_policy::PathKind::
/// has_no_nat_ambiguity` calls out as never port-translated), extracts just that peer's IP so a
/// caller can try it against whatever port the peer's own `P2pUdpCandidates` already reported
/// for a *different* local interface. Returns `None` for every other case (relayed, public IPv4
/// direct where NAT port mapping is a real possibility, or a `peer_addr` this module could not
/// parse back into a `SocketAddr`) rather than guessing: a wrong guess here only costs a few
/// wasted punch packets (`spawn_synchronized_punch` already tolerates bad candidates), but a
/// caller must never read `None` as "this connection has no good path" -- this is purely an
/// optional hint layered on top of the peer's own candidate list, never a replacement for it.
pub fn direct_path_ip_hint(stats: &ActivePathStats) -> Option<IpAddr> {
    if !stats.is_direct {
        return None;
    }
    if !path_policy::PathKind::from_direct_mode_label(stats.mode_label).has_no_nat_ambiguity() {
        return None;
    }
    stats.peer_addr.parse::<SocketAddr>().ok().map(|s| s.ip())
}

fn extract_http_url_from_debug(raw: &str) -> Option<String> {
    let start = raw.find("http://").or_else(|| raw.find("https://"))?;
    let tail = &raw[start..];
    let end = tail
        .find(|c: char| c == ')' || c == '"' || c == '\'' || c.is_whitespace())
        .unwrap_or(tail.len());
    Some(tail[..end].to_string())
}

/// Minimum biased-RTT improvement required before switching QUIC away from the currently active
/// path, preventing route flapping under minor WAN jitter.
const QUIC_PATH_SWITCH_HYSTERESIS_NS: i128 = 5_000_000; // 5 ms

/// Computes a unified latency-aware score (in nanoseconds, lower is better) comparing Direct IP
/// paths (LAN / overlay VPN / P2P) and Relay on the same scale.
///
/// Unlike `iroh`'s default `BiasedRttPathSelector` (which puts Relay in an unconditional `Backup`
/// tier so turning on Tailscale/ZeroTier/WireGuard immediately hijacks a 25 ms Relay onto a
/// 150 ms+ DERP/VPN tunnel):
/// - Overlay VPNs (`VPN-Direct`: Tailscale/Headscale/EasyTier/Hamachi/Radmin) and elevated-RTT
///   RFC1918 subnets (`>= 15 ms`, e.g. ZeroTier/WireGuard/OpenVPN over WAN) receive `0 ms` bias,
///   so combined with 5 ms hysteresis they ONLY displace an active Relay when measured RTT is at
///   least 5 ms lower than Relay.
/// - True physical low-RTT LAN (`< 15 ms`) receives `-8 ms` preference.
/// - Native global IPv6 P2P (`-6 ms`) and native public IPv4 P2P (`-5 ms`) beat equal-RTT TCP
///   Relays while still yielding cleanly to a significantly lower-latency Relay on poor cross-ISP
///   peering.
pub(crate) fn quic_path_score_ns(
    is_direct: bool,
    remote_ip: Option<&SocketAddr>,
    rtt: Duration,
) -> i128 {
    let base_ns = rtt.as_nanos() as i128;
    if !is_direct {
        return base_ns;
    }
    let Some(sock) = remote_ip else {
        return base_ns;
    };
    let bias_ms: i128 = match direct_path_label(sock) {
        "LAN" if rtt > Duration::ZERO && rtt < Duration::from_millis(15) => -8,
        "LAN" if rtt.is_zero() && sock.ip().is_loopback() => -8,
        "LAN" => {
            if rtt.is_zero() {
                50
            } else {
                0
            }
        }
        "VPN-Direct" => {
            if rtt.is_zero() {
                50
            } else {
                0
            }
        }
        "P2P-v6" => {
            if rtt.is_zero() {
                50
            } else {
                -6
            }
        }
        _ => {
            if rtt.is_zero() {
                50
            } else {
                -5
            }
        }
    };
    base_ns.saturating_add(bias_ms * 1_000_000)
}

/// Pure path-choice evaluator mirroring [`AetherLatencyPathSelector::select`] for unit testing.
/// Returns `Some(best_idx)` when switching (or initializing), or `None` to keep `current_idx`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn choose_quic_path_index(
    candidates: &[(bool, Option<SocketAddr>, Duration)],
    current_idx: Option<usize>,
) -> Option<usize> {
    let mut best: Option<(usize, i128)> = None;
    let mut current_score: Option<i128> = None;

    for (idx, &(is_direct, remote_ip, rtt)) in candidates.iter().enumerate() {
        let score = quic_path_score_ns(is_direct, remote_ip.as_ref(), rtt);
        if Some(idx) == current_idx && current_score.is_none_or(|c| score < c) {
            current_score = Some(score);
        }
        if best.as_ref().is_none_or(|&(_, b)| score < b) {
            best = Some((idx, score));
        }
    }

    let (best_idx, best_score) = best?;
    let Some(cur_score) = current_score else {
        return Some(best_idx);
    };
    if best_score + QUIC_PATH_SWITCH_HYSTERESIS_NS <= cur_score {
        Some(best_idx)
    } else {
        None
    }
}

/// Latency-aware `iroh` QUIC [`PathSelector`] preventing high-RTT overlay VPNs (Tailscale,
/// ZeroTier, WireGuard, EasyTier, Hamachi, Radmin) or poor cross-ISP P2P routes from blindly
/// displacing a lower-latency Relay path.
#[derive(Debug, Default)]
struct AetherLatencyPathSelector;

impl PathSelector for AetherLatencyPathSelector {
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection {
        let current = ctx.current();
        let mut best: Option<(PathSelectionData<'_>, i128)> = None;
        let mut current_score: Option<i128> = None;

        for psd in ctx.paths() {
            let network_path = psd.network_path();
            let Some(stats) = psd.stats() else {
                continue;
            };
            let (is_direct, remote_ip) = match network_path {
                FourTuple::Ip { remote, .. } => (true, Some(*remote)),
                FourTuple::Relay { .. } => (false, None),
                _ => (false, None),
            };
            let score = quic_path_score_ns(is_direct, remote_ip.as_ref(), stats.rtt);

            if Some(network_path) == current && current_score.is_none_or(|c| score < c) {
                current_score = Some(score);
            }
            if best.as_ref().is_none_or(|(_, b)| score < *b) {
                best = Some((psd, score));
            }
        }

        let mut selection = PathSelection::none();
        let Some((best_psd, best_score)) = best else {
            return selection;
        };
        let Some(cur_score) = current_score else {
            selection.set(&best_psd);
            return selection;
        };
        if best_score + QUIC_PATH_SWITCH_HYSTERESIS_NS <= cur_score {
            selection.set(&best_psd);
        }
        selection
    }
}

/// Returns `true` only when `stats` is a genuinely low-latency direct IP path:
/// - `"LAN"`: measured RTT `< 35 ms` (keeps real local LAN fast while filtering high-RTT RFC1918
///   ZeroTier/WireGuard tunnels);
/// - `"VPN-Direct"` (Tailscale / Headscale / EasyTier / Hamachi / Radmin): MUST have measured RTT
///   `> 0` and `< 45 ms` (never blindly treats a slow DERP/mesh VPN tunnel as fast!);
/// - `"P2P"` / `"P2P-v6"`: measured RTT `> 0` and `< 95 ms`.
pub fn is_fast_direct_path(stats: Option<&ActivePathStats>) -> bool {
    stats.is_some_and(|s| {
        if !s.is_direct {
            return false;
        }
        match s.mode_label {
            "LAN" => s.rtt < Duration::from_millis(35),
            "VPN-Direct" => s.rtt > Duration::ZERO && s.rtt < Duration::from_millis(45),
            _ => s.rtt > Duration::ZERO && s.rtt < Duration::from_millis(95),
        }
    })
}

/// Returns the lowest measured RTT among any open Relay paths on `conn`, used to compare direct
/// IP / VPN paths against the live Relay baseline even when QUIC temporarily selected an IP path.
pub fn best_relay_path_rtt(conn: &Connection) -> Option<Duration> {
    let paths = conn.paths();
    paths
        .iter()
        .filter(|p| !p.is_ip() && p.rtt() > Duration::ZERO)
        .map(|p| p.rtt())
        .min()
}

/// Evaluates whether an active QUIC direct IP path (`stats`) genuinely outperforms an available
/// Relay (`relay_rtt`, from live XDP UDP relay or QUIC backup relay) and is clean enough to park
/// or skip the Tier-4 XDP UDP fast-path relay.
pub fn should_prefer_quic_direct(
    stats: Option<&ActivePathStats>,
    relay_rtt: Option<Duration>,
    loss_permille: u32,
) -> bool {
    let Some(s) = stats else {
        return false;
    };
    if !is_fast_direct_path(Some(s)) {
        return false;
    }
    let is_true_lan = s.mode_label == "LAN" && s.rtt < Duration::from_millis(15);
    if !is_true_lan && loss_permille >= 50 {
        return false;
    }
    if let Some(r_rtt) = relay_rtt.filter(|r| !r.is_zero()) {
        let is_overlay_or_wan_priv =
            s.mode_label == "VPN-Direct" || (s.mode_label == "LAN" && s.rtt >= Duration::from_millis(15));
        if is_overlay_or_wan_priv {
            // Overlay VPN / high-RTT virtual RFC1918 mesh must be genuinely faster than Relay
            // (>= 3 ms margin) to displace it.
            return s.rtt + Duration::from_millis(3) <= r_rtt;
        }
        // Native LAN / P2P / P2P-v6: tolerate up to +2 ms jitter on tie (zero relay cost),
        // but never let a slower cross-ISP P2P route displace a faster Relay.
        return s.rtt <= r_rtt + Duration::from_millis(2);
    }
    true
}

/// Extracts the active relay HTTP(S) base URL when `conn` is currently using a relay path.
pub fn active_relay_url(conn: &Connection) -> Option<String> {
    let stats = active_path_stats(conn)?;
    if stats.is_direct {
        return None;
    }
    extract_http_url_from_debug(stats.peer_addr.as_str())
}

/// Extracts any relay HTTP(S) base URL associated with `conn` (checking the selected path first,
/// then any backup relay path in `conn.paths()`), so `UdpFastPath` negotiation still succeeds
/// even if `iroh` temporarily selected a cached high-RTT direct candidate on quick reconnect.
pub fn any_relay_url(conn: &Connection) -> Option<String> {
    if let Some(active) = active_relay_url(conn) {
        return Some(active);
    }
    let paths = conn.paths();
    for p in paths.iter() {
        if !p.is_ip() {
            let raw = format!("{:?}", p.remote_addr());
            if let Some(url) = extract_http_url_from_debug(&raw) {
                return Some(url);
            }
        }
    }
    None
}

/// Candidate ordering: private LAN IPv4, overlay VPN (`100.64/10`) & ULA/Tailscale IPv6,
/// global IPv6 (no NAT, best for internet P2P), then public IPv4 (NAT reflexive, needs hole punching).
fn addr_priority(sock: &SocketAddr) -> u8 {
    match sock.ip() {
        IpAddr::V4(v4) if is_private_v4(&v4) => 0,
        IpAddr::V4(v4) if is_overlay_vpn_v4(&v4) => 1,
        IpAddr::V6(v6) if is_ula_v6(&v6) => 1,
        IpAddr::V6(_) => 2,
        IpAddr::V4(_) => 3,
    }
}

/// Filters candidate local SocketAddrs before publishing to `aether-signal` or `aether://` tickets.
/// Drops Clash/Sing-box TUN Fake-IPs (`198.18.0.0/15`), APIPA link-local (`169.254.0.0/16`, `fe80::/10`),
/// unspecified/multicast addresses, IPv6 site-local/Teredo, and loopback (unless loopback is the only
/// available interface). Orders private LAN IPv4, ULA IPv6, global IPv6, then public IPv4.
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
                // Filter IPv6 unicast link-local fe80::/10 and deprecated site-local fec0::/10
                let seg0 = v6.segments()[0];
                if (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xffc0) == 0xfec0 {
                    continue;
                }
                // Teredo (2001:0::/32) tunnels through a public UDP relay: slow and flaky for
                // real-time video, and a native IPv4/IPv6 path is always preferable.
                if seg0 == 0x2001 && v6.segments()[1] == 0 {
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
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub last_status: String,
}

/// Persistent local known-peer directory enabling zero-downtime reconnection by 9-digit short code
/// even if the `aether-signal` server container is offline or unreachable, as well as a visual
/// Recent / Favorites address book.
#[derive(Debug, Clone)]
pub struct KnownPeerStore {
    file_path: PathBuf,
}

impl Default for KnownPeerStore {
    fn default() -> Self {
        #[cfg(target_os = "windows")]
        let file_path = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AetherDesk")
            .join("known_peers.json");
        #[cfg(target_os = "macos")]
        let file_path = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .map(|h| h.join("Library").join("Application Support").join("AetherDesk"))
            .unwrap_or_else(|| PathBuf::from("/Library/Application Support/AetherDesk"))
            .join("known_peers.json");
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let file_path = std::env::var_os("XDG_DATA_HOME")
            .filter(|x| !x.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|h| !h.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join("aetherdesk")
            .join("known_peers.json");
        Self { file_path }
    }
}

impl KnownPeerStore {
    pub fn with_path(file_path: PathBuf) -> Self {
        Self { file_path }
    }

    pub fn remember(&self, mut record: KnownPeerRecord) {
        // Never persist a record whose short_code is not cryptographically bound to node_id_hex.
        let Ok(pk_bytes) = hex::decode(&record.node_id_hex) else {
            return;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
            return;
        };
        let Ok(norm_code) = normalize_short_code(&record.short_code) else {
            return;
        };
        if derive_short_code_from_pubkey(&pk_arr, 0) != norm_code {
            tracing::warn!(
                "refused to cache peer record with mismatched short_code/pubkey binding ({norm_code})"
            );
            return;
        }
        record.short_code = norm_code;
        let mut map = self.load_all();
        if let Some(prev) = map.get(&record.short_code) {
            if record.alias.is_empty() {
                record.alias = prev.alias.clone();
            }
            if !record.favorite {
                record.favorite = prev.favorite;
            }
            if record.last_status.is_empty() {
                record.last_status = prev.last_status.clone();
            }
        }
        map.insert(record.short_code.clone(), record);
        self.save_all(&map);
    }

    pub fn list(&self) -> Vec<KnownPeerRecord> {
        let mut items: Vec<KnownPeerRecord> = self.load_all().into_values().collect();
        items.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| b.updated_at_unix.cmp(&a.updated_at_unix))
        });
        items
    }

    pub fn set_alias_and_favorite(&self, short_code: &str, alias: Option<String>, favorite: Option<bool>) -> bool {
        let Ok(norm) = normalize_short_code(short_code) else {
            return false;
        };
        let mut map = self.load_all();
        let Some(rec) = map.get_mut(&norm) else {
            return false;
        };
        if let Some(a) = alias {
            rec.alias = a.trim().to_string();
        }
        if let Some(f) = favorite {
            rec.favorite = f;
        }
        self.save_all(&map);
        true
    }

    pub fn update_status(&self, short_code: &str, status: &str) {
        let Ok(norm) = normalize_short_code(short_code) else {
            return;
        };
        let mut map = self.load_all();
        if let Some(rec) = map.get_mut(&norm) {
            rec.last_status = status.to_string();
            rec.updated_at_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.save_all(&map);
        }
    }

    pub fn remove(&self, short_code: &str) -> bool {
        let Ok(norm) = normalize_short_code(short_code) else {
            return false;
        };
        let mut map = self.load_all();
        let removed = map.remove(&norm).is_some();
        if removed {
            self.save_all(&map);
        }
        Ok::<bool, std::convert::Infallible>(removed).unwrap_or(false)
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

    fn save_all(&self, map: &BTreeMap<String, KnownPeerRecord>) {
        if let Some(parent) = self.file_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Ok(json) = serde_json::to_vec_pretty(map) {
            let _ = std::fs::write(&self.file_path, json);
        }
    }
}

/// Phase 3 A3 (`CAP_MEDIA_PATH_V2`, `aether-proto`): the one capability bit a Host grants
/// conditionally rather than unconditionally masking into `granted_caps` like every other bit.
/// Granting it when this Host is not itself running the new arbiter-driven negotiator logic
/// (`AETHER_PATH_ARBITER` off) would tell the Viewer to stop its own independent fast-path
/// teardown for no reason, with nothing on the Host side actually taking over that
/// responsibility -- see `CAP_MEDIA_PATH_V2`'s doc comment for the full "机制3" rationale.
fn grant_media_path_v2_if_requested(requested_caps: u32) -> u32 {
    if path_policy::path_arbiter_enabled() {
        requested_caps & CAP_MEDIA_PATH_V2
    } else {
        0
    }
}

/// Returns `true` when the user explicitly opted into relay-only privacy mode via `AETHER_FORCE_RELAY=1`.
pub fn is_relay_forced_env() -> bool {
    matches!(
        std::env::var("AETHER_FORCE_RELAY")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "on" | "true" | "yes"
    )
}

/// Phase 3 V-B: `AETHER_DIAL_RACE=1` makes [`AetherNode::connect_resolved`] race same-LAN direct,
/// global-IPv6 direct, and the relay-aware Happy-Eyeballs dial concurrently (see
/// [`AetherNode::race_connect`]) instead of the pre-existing serial chain (LAN, then v6, then
/// Happy Eyeballs) that every session uses by default.
///
/// Default OFF. Unlike most of this project's dial logic, the behavior of the same iroh
/// `Endpoint` having multiple concurrent `connect` calls in flight for the same remote
/// `EndpointId` -- whether address/path state is shared cleanly, whether dropping a losing
/// `Connecting` future cleanly cancels it -- is an acknowledged open question (07 design doc's
/// §6 point 1) that cannot be exercised by this repo's CI: CI builds and runs the unit test
/// suite, it has no real multi-path network to race dial attempts over. Flip this on only after
/// validating it manually against real LAN / IPv6 / relay-only network scenarios.
pub fn dial_race_enabled() -> bool {
    std::env::var("AETHER_DIAL_RACE")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// RFC 8305-style head start before [`race_two_direct_candidates_against_fallback`]'s fallback
/// starts. A LAN handshake normally completes in well under 20ms, so this keeps almost all LAN
/// sessions from ever producing a second ("Happy Eyeballs") connection attempt at all, while
/// capping the worst case -- both direct probes disqualified or simply inapplicable -- at ~60ms,
/// instead of the serial chain's up to 560ms (260ms same-LAN timeout + 300ms global-IPv6 timeout)
/// before the fallback even started.
const HAPPY_EYEBALLS_HEAD_START: Duration = Duration::from_millis(60);

/// Phase 3 V-B winner-selection core, kept generic and free-standing (no `AetherNode`, no real
/// iroh `Connection`) specifically so unit tests can drive it with mock futures under
/// `tokio::time::pause` instead of a real network. [`AetherNode::race_connect`] is the only
/// production caller.
///
/// `lan` and `v6` each resolve to `Some(w)` when they produce a qualifying winner, `None` when
/// they don't (never blocking forever -- both of this function's real callers already have their
/// own internal timeouts). Whichever of `lan`, `v6`, or the fallback resolves to a winner first,
/// in that priority order when more than one happens to be ready in the same poll, wins outright.
///
/// Everything still in flight at that point is simply dropped, never explicitly closed. This is
/// safe by construction, not just by assumption: `tokio::select!` polls exactly one ready branch
/// per loop iteration and returns with its value immediately, so by the time this function
/// returns, every *other* branch's future has -- at most -- been polled and found `Pending`; none
/// of them can be holding an already-resolved, already-established connection that this function
/// simply chose not to look at. There is no "race_loser" case to explicitly close here, only
/// "mid-handshake, never observed as complete" futures, which drop cleanly.
///
/// `spawn_fallback` is called at most once: as soon as both `lan` and `v6` have resolved (with
/// neither winning), or after `head_start`, whichever comes first.
async fn race_two_direct_candidates_against_fallback<W, LFut, VFut, FFut>(
    lan: LFut,
    v6: VFut,
    head_start: Duration,
    spawn_fallback: impl FnOnce() -> FFut,
) -> anyhow::Result<W>
where
    LFut: Future<Output = Option<W>>,
    VFut: Future<Output = Option<W>>,
    FFut: Future<Output = anyhow::Result<W>>,
{
    tokio::pin!(lan);
    tokio::pin!(v6);
    let head_start_timer = tokio::time::sleep(head_start);
    tokio::pin!(head_start_timer);

    let mut lan_done = false;
    let mut v6_done = false;
    let mut fallback: Option<Pin<Box<FFut>>> = None;
    let mut spawn_fallback = Some(spawn_fallback);

    loop {
        tokio::select! {
            biased;
            w = &mut lan, if !lan_done => {
                lan_done = true;
                if let Some(w) = w {
                    return Ok(w);
                }
                if v6_done && fallback.is_none() {
                    let spawn = spawn_fallback.take().expect("fallback spawned at most once");
                    fallback = Some(Box::pin(spawn()));
                }
            }
            w = &mut v6, if !v6_done => {
                v6_done = true;
                if let Some(w) = w {
                    return Ok(w);
                }
                if lan_done && fallback.is_none() {
                    let spawn = spawn_fallback.take().expect("fallback spawned at most once");
                    fallback = Some(Box::pin(spawn()));
                }
            }
            _ = &mut head_start_timer, if fallback.is_none() => {
                let spawn = spawn_fallback.take().expect("fallback spawned at most once");
                fallback = Some(Box::pin(spawn()));
            }
            res = async {
                match fallback.as_mut() {
                    // Wrapped in `async {}` so this match only ever runs at poll time, once the
                    // `if fallback.is_some()` guard has already made the `Some` arm correct.
                    // `tokio::select!` evaluates a branch's future-producing expression
                    // unconditionally on every loop iteration, *before* consulting that guard --
                    // guards only decide whether the resulting future gets polled, not whether
                    // it gets constructed. A bare `fallback.as_mut().unwrap()` here (no `async`
                    // wrapper) would therefore run its `.unwrap()` eagerly on the very first
                    // loop iteration, while `fallback` is still `None`, and panic regardless of
                    // the guard -- exactly what happened when this shipped without the wrapper.
                    Some(f) => f.await,
                    None => std::future::pending::<anyhow::Result<W>>().await,
                }
            }, if fallback.is_some() => {
                return res;
            }
        }
    }
}

/// Returns the process-wide [`SignalClient`] for `signal_server_url`, creating it on first use.
///
/// `SignalClient::new` builds a fresh `reqwest::Client` (and therefore a fresh DNS/TCP/TLS
/// connection pool) per call. Sharing one instance per signal server keeps the pool hot across
/// dials and reconnects.
///
/// Instances are keyed by the normalized base URL rather than held in a single `OnceLock`
/// because `SignalClient` captures `default_base_url`. A single global instance would keep
/// resolving against the first configured server after the user switches signal servers via
/// [`AetherNode::set_signal_server_url`]. The key is normalized (surrounding whitespace and
/// trailing slashes removed) so it matches `SignalClient::new`'s own trailing-slash trimming and
/// equivalent URL spellings share one entry.
pub fn shared_signal_client(signal_server_url: &str) -> anyhow::Result<SignalClient> {
    static CLIENTS: OnceLock<parking_lot::Mutex<HashMap<String, SignalClient>>> = OnceLock::new();

    let key = signal_server_url.trim().trim_end_matches('/').to_string();
    let clients = CLIENTS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    let mut clients = clients.lock();
    if let Some(client) = clients.get(&key) {
        return Ok(client.clone());
    }
    let client = SignalClient::new(key.clone())?;
    clients.insert(key, client.clone());
    Ok(client)
}

/// Pre-authentication brute-force rate limiter & automatic temporary passcode rotation trigger.
///
/// Tracks failed PAKE / signature attempts per remote peer key (IP address or remote EndpointId)
/// with bounded state (`MAX_TRACKED_KEYS`), exponential backoff after 3 failures, 10-minute lockout
/// after 8 failures, and automatic 6-digit temporary passcode rotation after 5 consecutive failures.
#[derive(Debug, Default)]
struct AuthRateLimiter {
    entries: HashMap<String, AuthRateEntry>,
    consecutive_global_fails: u32,
}

#[derive(Debug, Clone)]
struct AuthRateEntry {
    failures: u32,
    blocked_until: Option<Instant>,
    last_seen: Instant,
}

impl AuthRateLimiter {
    const MAX_TRACKED_KEYS: usize = 1024;
    const BACKOFF_THRESHOLD: u32 = 3;
    const LOCKOUT_THRESHOLD: u32 = 8;
    const ROTATE_TEMP_CODE_THRESHOLD: u32 = 5;
    const LOCKOUT_DURATION: Duration = Duration::from_secs(600);
    const ENTRY_TTL: Duration = Duration::from_secs(1800);

    fn prune_stale(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.last_seen) < Self::ENTRY_TTL);
        if self.entries.len() > Self::MAX_TRACKED_KEYS {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_seen)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
    }

    fn check_allowed(&mut self, key: &str, now: Instant) -> Result<(), Duration> {
        self.prune_stale(now);
        if let Some(entry) = self.entries.get(key) {
            if let Some(until) = entry.blocked_until {
                if now < until {
                    return Err(until.saturating_duration_since(now));
                }
            }
        }
        Ok(())
    }

    /// Records an authentication failure. Returns `(peer_failures, should_rotate_temp_passcode)`.
    fn record_failure(&mut self, key: &str, now: Instant) -> (u32, bool) {
        self.prune_stale(now);
        let entry = self
            .entries
            .entry(key.to_string())
            .or_insert_with(|| AuthRateEntry {
                failures: 0,
                blocked_until: None,
                last_seen: now,
            });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen = now;
        if entry.failures >= Self::LOCKOUT_THRESHOLD {
            entry.blocked_until = Some(now + Self::LOCKOUT_DURATION);
        } else if entry.failures >= Self::BACKOFF_THRESHOLD {
            let shift = (entry.failures - Self::BACKOFF_THRESHOLD).min(5);
            let secs = (1u64 << shift).min(30);
            entry.blocked_until = Some(now + Duration::from_secs(secs));
        }
        self.consecutive_global_fails = self.consecutive_global_fails.saturating_add(1);
        let should_rotate = self.consecutive_global_fails >= Self::ROTATE_TEMP_CODE_THRESHOLD;
        if should_rotate {
            self.consecutive_global_fails = 0;
        }
        (entry.failures, should_rotate)
    }

    fn record_success(&mut self, key: &str) {
        self.entries.remove(key);
        self.consecutive_global_fails = 0;
    }
}

fn generate_random_6digit_passcode() -> String {
    use rand::Rng;
    let code: u32 = rand::rngs::OsRng.gen_range(0..1_000_000);
    format!("{code:06}")
}

fn rotate_temp_passcode_if_6digit(active_passcode: &Arc<RwLock<String>>) {
    let mut guard = active_passcode.write();
    if guard.len() == 6 && guard.bytes().all(|b| b.is_ascii_digit()) {
        let mut next = generate_random_6digit_passcode();
        if next == *guard {
            next = generate_random_6digit_passcode();
        }
        *guard = next;
        tracing::warn!(
            "auto-rotated 6-digit temporary passcode after 5 consecutive authentication failures"
        );
    }
}

fn conn_rate_limit_key(conn: &Connection) -> String {
    if let Some(stats) = active_path_stats(conn) {
        if stats.is_direct {
            if let Ok(sock) = stats.peer_addr.parse::<SocketAddr>() {
                return format!("ip:{}", sock.ip().to_canonical());
            }
        }
    }
    format!("ep:{}", hex::encode(conn.remote_id().as_bytes()))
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
    pinned_qad_certs: PinnedQadCerts,
    /// Optional external WAN `IP:Port` mapped for `iroh`'s UDP socket via NAT-PMP / PCP / UPnP IGD.
    mapped_quic_wan: Arc<RwLock<Option<SocketAddr>>>,
    /// True for Viewer nodes using a fresh ephemeral QUIC transport key (eliminating relay
    /// `EndpointId` slot collisions with the local Host service or stale Viewer windows).
    use_ephemeral_transport_key: bool,
    /// Host-side pre-auth brute-force rate limiter & automatic temporary passcode rotation state.
    auth_rate_limiter: Arc<parking_lot::Mutex<AuthRateLimiter>>,
}

/// QUIC datagram send buffer (`1 MiB`). Sized to absorb 4K VBR window-drag and IDR+FEC bursts
/// cleanly when falling back from `L4-XDP` to `L5-Relay` QUIC (above the 128 KiB input reserve)
/// without hitting a 384 KiB IDR hard-drop cliff or multi-second TCP bufferbloat.
pub const DATAGRAM_SEND_BUFFER_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Real-Time Congestion Controller: Cubic + RFC 7661 Idle Decay + Delay-Gradient Cap
// ---------------------------------------------------------------------------
//
// Standard `noq-proto` Cubic freezes `cwnd` indefinitely when `app_limited` and only reduces
// `cwnd` on packet loss. Inside a lossless `QUIC-over-WebSocket-over-TCP` relay tunnel:
//   1. `cwnd` inflates to megabytes over a long session with zero QUIC packet loss.
//   2. During 10s+ of 0-FPS desktop idle, the underlying OS TCP socket resets its `cwnd` to
//      `10 MSS (~14 KB)` via `tcp_slow_start_after_idle`, while Cubic's `cwnd` stays at megabytes.
//   3. When the user moves the mouse again, `noq` drains hundreds of KB out of
//      `datagram_send_buffer` in <1 ms straight into `iroh`'s `RelaySender` + OS `SO_SNDBUF`,
//      causing `500 ms–1500 ms+` standing TCP bufferbloat while reporting `queued_bytes == 0`!
//
// `AetherRealtimeCc` eliminates this without BBRv3's periodic 5-second `ProbeRtt` 50% rate drops:
//   - RFC 7661 Congestion Window Validation: after `>= 4 s` without media bursts (`>= 380 B`
//     packets or `>= 12 KiB` in-flight), decays `cwnd` to `128 KiB` on WAN/Relay (`min_rtt >= 20 ms`)
//     or `256 KiB` on `< 20 ms` LAN/Metro Direct, preventing multi-megabyte post-idle TCP
//     bufferbloat while still sending a complete post-idle 2K/4K P-frame + cursor in 0 extra RTTs.
//   - Lossless TCP-Tunnel Delay-Gradient Guard: on WAN/Relay (`min_rtt >= 6 ms`), caps `cwnd` at
//     `768 KiB` (`> 100 Mbps` @ `60 ms`), freezes upward growth when `srtt - min_rtt > 65 ms`, and
//     trims `cwnd` by `0.80x` once per RTT when `srtt - min_rtt > 110 ms`.

const CC_BETA_CUBIC: f64 = 0.7;
const CC_CUBIC_C: f64 = 0.4;
const CC_INITIAL_WINDOW_BYTES: u64 = 64 * 1024;
const CC_IDLE_DECAY_TIMEOUT: Duration = Duration::from_secs(4);
const CC_LAN_IDLE_FLOOR_BYTES: u64 = 256 * 1024;
const CC_RELAY_IDLE_FLOOR_BYTES: u64 = 128 * 1024;
const CC_WAN_MAX_WINDOW_BYTES: u64 = 320 * 1024;
const CC_SUBSTANTIAL_PACKET_BYTES: u64 = 380;
const CC_SUBSTANTIAL_INFLIGHT_BYTES: u64 = 12 * 1024;
const CC_DELAY_FREEZE_INFLATION: Duration = Duration::from_millis(25);
const CC_DELAY_BACKOFF_INFLATION: Duration = Duration::from_millis(50);
const CC_DELAY_GUARD_MIN_WINDOW_BYTES: u64 = 96 * 1024;
const CC_DELAY_BACKOFF_FLOOR_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Default)]
struct AetherRealtimeCcConfig;

impl ControllerFactory for AetherRealtimeCcConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(AetherRealtimeCc::new(now, current_mtu))
    }
}

#[derive(Debug, Clone)]
struct CubicWindowState {
    k: f64,
    w_max: f64,
    cwnd_inc: u64,
    window: u64,
    ssthresh: u64,
    recovery_start_time: Option<Instant>,
}

impl CubicWindowState {
    fn cubic_k(&self, max_datagram_size: u64) -> f64 {
        let mds = max_datagram_size.max(512) as f64;
        let w_max = self.w_max / mds;
        (w_max * (1.0 - CC_BETA_CUBIC) / CC_CUBIC_C).cbrt()
    }

    fn w_cubic(&self, t: Duration, max_datagram_size: u64) -> f64 {
        let mds = max_datagram_size.max(512) as f64;
        let w_max = self.w_max / mds;
        (CC_CUBIC_C * (t.as_secs_f64() - self.k).powi(3) + w_max) * mds
    }

    fn w_est(&self, t: Duration, rtt: Duration, max_datagram_size: u64) -> f64 {
        let mds = max_datagram_size.max(512) as f64;
        let rtt_s = rtt.as_secs_f64().max(0.000_5);
        let w_max = self.w_max / mds;
        (w_max * CC_BETA_CUBIC
            + 3.0 * (1.0 - CC_BETA_CUBIC) / (1.0 + CC_BETA_CUBIC) * t.as_secs_f64() / rtt_s)
            * mds
    }
}

#[derive(Debug, Clone)]
struct AetherRealtimeCc {
    current_mtu: u64,
    state: CubicWindowState,
    pre_congestion_state: Option<CubicWindowState>,
    last_active_send_at: Instant,
    last_delay_backoff_at: Option<Instant>,
    observed_min_rtt: Duration,
    observed_srtt: Duration,
}

impl AetherRealtimeCc {
    fn new(now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu.max(1200));
        let init_win = CC_INITIAL_WINDOW_BYTES.max(10 * mtu);
        Self {
            current_mtu: mtu,
            state: CubicWindowState {
                k: 0.0,
                w_max: init_win as f64,
                cwnd_inc: 0,
                window: init_win,
                ssthresh: u64::MAX,
                recovery_start_time: None,
            },
            pre_congestion_state: None,
            last_active_send_at: now,
            last_delay_backoff_at: None,
            observed_min_rtt: Duration::ZERO,
            observed_srtt: Duration::ZERO,
        }
    }

    #[inline]
    fn minimum_window(&self) -> u64 {
        4 * self.current_mtu
    }

    #[inline]
    fn is_low_rtt_lan(&self) -> bool {
        !self.observed_min_rtt.is_zero()
            && self.observed_min_rtt < Duration::from_millis(20)
            && self.observed_srtt < Duration::from_millis(35)
    }

    fn maybe_decay_after_idle(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_active_send_at) < CC_IDLE_DECAY_TIMEOUT {
            return;
        }
        let idle_floor = if self.is_low_rtt_lan() {
            CC_LAN_IDLE_FLOOR_BYTES
        } else {
            CC_RELAY_IDLE_FLOOR_BYTES
        }
        .max(self.minimum_window());
        if self.state.window > idle_floor {
            let prev = self.state.window;
            self.state.window = idle_floor;
            if !self.is_low_rtt_lan() {
                let ssthresh_lo = idle_floor.saturating_mul(2);
                let ssthresh_hi = (384 * 1024).max(ssthresh_lo);
                self.state.ssthresh = (prev / 2).clamp(ssthresh_lo, ssthresh_hi);
            }
            self.state.w_max = self.state.window as f64;
            self.state.cwnd_inc = 0;
            self.state.recovery_start_time = None;
        }
        // Advance marker so repeated idle Ping/Pong ACKs do not re-run decay every 500 ms.
        self.last_active_send_at = now;
    }

    fn on_ack_with_rtt(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        srtt: Duration,
        min_rtt: Duration,
    ) {
        if !srtt.is_zero() {
            self.observed_srtt = srtt;
        }
        if !min_rtt.is_zero() {
            self.observed_min_rtt = if self.observed_min_rtt.is_zero() {
                min_rtt
            } else {
                self.observed_min_rtt.min(min_rtt)
            };
        }
        self.maybe_decay_after_idle(now);

        let is_wan_or_relay = self.observed_min_rtt >= Duration::from_millis(6)
            || self.observed_srtt >= Duration::from_millis(12);
        if is_wan_or_relay
            && self.state.window > CC_DELAY_GUARD_MIN_WINDOW_BYTES
            && !srtt.is_zero()
            && !min_rtt.is_zero()
        {
            let queue_inflation = srtt.saturating_sub(min_rtt);
            if queue_inflation > CC_DELAY_BACKOFF_INFLATION {
                let cooldown = srtt.max(Duration::from_millis(40));
                let can_backoff = self
                    .last_delay_backoff_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= cooldown);
                if can_backoff {
                    let trimmed = ((self.state.window.saturating_mul(80)) / 100)
                        .max(CC_DELAY_BACKOFF_FLOOR_BYTES)
                        .max(self.minimum_window());
                    self.state.window = trimmed;
                    self.state.ssthresh = trimmed.max(128 * 1024);
                    self.state.w_max = trimmed as f64;
                    self.state.cwnd_inc = 0;
                    self.state.recovery_start_time = Some(now);
                    self.state.k = self.state.cubic_k(self.current_mtu);
                    self.last_delay_backoff_at = Some(now);
                }
                return;
            }
            if queue_inflation > CC_DELAY_FREEZE_INFLATION {
                return;
            }
        }

        if app_limited
            || self
                .state
                .recovery_start_time
                .is_some_and(|recovery_start| sent <= recovery_start)
        {
            return;
        }

        if self.state.window < self.state.ssthresh {
            self.state.window = self.state.window.saturating_add(bytes);
        } else {
            let ca_start_time = match self.state.recovery_start_time {
                Some(t) => t,
                None => {
                    self.state.recovery_start_time = Some(now);
                    self.state.w_max = self.state.window as f64;
                    self.state.k = 0.0;
                    now
                }
            };
            let t = now.saturating_duration_since(ca_start_time);
            let eff_rtt = srtt.max(Duration::from_millis(1));
            let w_cubic = self.state.w_cubic(t + eff_rtt, self.current_mtu);
            let w_est = self.state.w_est(t, eff_rtt, self.current_mtu);
            let mut cubic_cwnd = self.state.window;
            if w_cubic < w_est {
                cubic_cwnd = cubic_cwnd.max(w_est as u64);
            } else if (cubic_cwnd as f64) < w_cubic {
                let cubic_inc =
                    (w_cubic - cubic_cwnd as f64) / (cubic_cwnd.max(1) as f64) * (self.current_mtu as f64);
                cubic_cwnd = cubic_cwnd.saturating_add(cubic_inc as u64);
            }
            self.state.cwnd_inc = self
                .state
                .cwnd_inc
                .saturating_add(cubic_cwnd.saturating_sub(self.state.window));
            if self.state.cwnd_inc >= self.current_mtu {
                self.state.window = self.state.window.saturating_add(self.current_mtu);
                self.state.cwnd_inc -= self.current_mtu;
            }
        }

        if is_wan_or_relay && self.state.window > CC_WAN_MAX_WINDOW_BYTES {
            self.state.window = CC_WAN_MAX_WINDOW_BYTES;
        }
    }
}

impl Controller for AetherRealtimeCc {
    fn on_sent(&mut self, now: Instant, bytes: u64, _largest_pn: u64) {
        self.maybe_decay_after_idle(now);
        if bytes >= CC_SUBSTANTIAL_PACKET_BYTES {
            self.last_active_send_at = now;
        }
    }

    fn on_packet_sent(&mut self, now: Instant, bytes: u16, _pn: u64) {
        if u64::from(bytes) >= CC_SUBSTANTIAL_PACKET_BYTES {
            self.last_active_send_at = now;
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _pn: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.on_ack_with_rtt(now, sent, bytes, app_limited, rtt.get(), rtt.min());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        if in_flight >= CC_SUBSTANTIAL_INFLIGHT_BYTES {
            self.last_active_send_at = now;
        } else {
            self.maybe_decay_after_idle(now);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        _lost_bytes: u64,
        _largest_lost_pn: u64,
    ) {
        if self
            .state
            .recovery_start_time
            .is_some_and(|recovery_start| sent <= recovery_start)
        {
            return;
        }
        if !is_ecn {
            self.pre_congestion_state = Some(self.state.clone());
        }
        self.state.recovery_start_time = Some(now);
        let window = self.state.window as f64;
        if window < self.state.w_max {
            self.state.w_max = window * (1.0 + CC_BETA_CUBIC) / 2.0;
        } else {
            self.state.w_max = window;
        }
        self.state.ssthresh = ((window * CC_BETA_CUBIC) as u64).max(self.minimum_window());
        self.state.window = self.state.ssthresh;
        self.state.k = self.state.cubic_k(self.current_mtu);
        self.state.cwnd_inc = (self.state.cwnd_inc as f64 * CC_BETA_CUBIC) as u64;

        if is_persistent_congestion {
            self.state.recovery_start_time = None;
            self.state.w_max = self.state.window as f64;
            self.state.ssthresh =
                ((self.state.window as f64 * CC_BETA_CUBIC) as u64).max(self.minimum_window());
            self.state.cwnd_inc = 0;
            self.state.window = self.minimum_window();
        }
    }

    fn on_spurious_congestion_event(&mut self) {
        if let Some(prior) = self.pre_congestion_state.take() {
            if self.state.window < prior.window {
                self.state = prior;
            }
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu.max(1200));
        self.state.window = self.state.window.max(self.minimum_window());
    }

    fn window(&self) -> u64 {
        self.state.window
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.state.window;
        m.ssthresh = (self.state.ssthresh < u64::MAX).then_some(self.state.ssthresh);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        CC_INITIAL_WINDOW_BYTES.max(10 * self.current_mtu)
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

fn build_quic_transport_config() -> QuicTransportConfig {
    // Low-latency bounded QUIC ACK frequency (`ack_eliciting_threshold = 6`, `max_ack_delay = 1 ms`):
    // - Single control packets (`Ping`, `Pong`, `MouseDown`, `KeyDown`, `ReceiverFeedback`) are
    //   still ACKed within `<= 1 ms` (never held for the RFC 9000 default `25 ms` that inflates
    //   Gigabit LAN RTT to 23 ms).
    // - Multi-shard video bursts coalesce ~7x fewer reverse QUIC ACK packets compared to threshold 0.
    let mut ack_freq = AckFrequencyConfig::default();
    ack_freq
        .ack_eliciting_threshold(VarInt::from_u32(6))
        .max_ack_delay(Some(Duration::from_millis(1)))
        .reordering_threshold(VarInt::from_u32(2));

    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(64))
        .stream_receive_window(VarInt::from_u32(1024 * 1024))
        .receive_window(VarInt::from_u32(4 * 1024 * 1024))
        .datagram_receive_buffer_size(Some(512 * 1024))
        .datagram_send_buffer_size(DATAGRAM_SEND_BUFFER_BYTES)
        .send_window(1_536 * 1024)
        .congestion_controller_factory(Arc::new(AetherRealtimeCcConfig))
        .initial_rtt(Duration::from_millis(2))
        .ack_frequency_config(Some(ack_freq))
        .keep_alive_interval(Duration::from_secs(2))
        .max_idle_timeout(Some(VarInt::from_u32(18_000).into()))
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

#[derive(Clone, Default, Debug)]
struct PinnedQadCerts {
    by_server_name: Arc<RwLock<HashMap<String, [u8; 32]>>>,
}

impl PinnedQadCerts {
    fn insert(&self, server_name: String, blake3_hash: [u8; 32]) {
        self.by_server_name.write().insert(server_name, blake3_hash);
    }

    fn get(&self, server_name: &str) -> Option<[u8; 32]> {
        self.by_server_name.read().get(server_name).copied()
    }
}

fn relay_url_pin_key(url: &RelayUrl) -> Option<String> {
    match url.host()? {
        url::Host::Domain(name) => Some(name.trim_end_matches('.').to_ascii_lowercase()),
        url::Host::Ipv4(ip) => Some(ip.to_string()),
        url::Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

fn server_name_pin_key(server_name: &ServerName<'_>) -> String {
    server_name
        .to_str()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[derive(Debug)]
struct PinnedOrWebPkiVerifier {
    pinned: PinnedQadCerts,
    webpki: Arc<WebPkiServerVerifier>,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedOrWebPkiVerifier {
    fn new(
        pinned: PinnedQadCerts,
        crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> std::io::Result<Self> {
        let root_store = Arc::new(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        });
        let webpki = WebPkiServerVerifier::builder_with_provider(root_store, crypto_provider.clone())
            .build()
            .map_err(std::io::Error::other)?;
        Ok(Self {
            pinned,
            webpki,
            crypto_provider,
        })
    }
}

impl ServerCertVerifier for PinnedOrWebPkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let key = server_name_pin_key(server_name);
        if let Some(expected) = self.pinned.get(&key) {
            let actual = *blake3::hash(end_entity.as_ref()).as_bytes();
            if aether_crypto::constant_time_eq(&actual, &expected) {
                return Ok(ServerCertVerified::assertion());
            }
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_ca_tls_config(pinned: &PinnedQadCerts) -> CaTlsConfig {
    let pinned = pinned.clone();
    CaTlsConfig::custom_server_cert_verifier(Arc::new(move |crypto_provider| {
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(PinnedOrWebPkiVerifier::new(
            pinned.clone(),
            crypto_provider,
        )?);
        Ok(verifier)
    }))
}

#[derive(Deserialize)]
struct RelayHealthzQad {
    qad_port: Option<u16>,
    qad_cert_blake3: Option<String>,
}

fn is_ssrf_sensitive_relay_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Ipv4(ip) => {
            ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast()
        }
        url::Host::Ipv6(ip) => {
            let seg0 = ip.segments()[0];
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (seg0 & 0xffc0) == 0xfe80
        }
        url::Host::Domain(d) => {
            let low = d.trim_end_matches('.').to_ascii_lowercase();
            low == "localhost" || low.ends_with(".localhost") || low == "metadata.google.internal"
        }
    }
}

async fn resolve_relay_config(
    url: &RelayUrl,
    pinned: &PinnedQadCerts,
    allow_http_qad_pin: bool,
) -> RelayConfig {
    if let Some(prod) = default_prod_relays().into_iter().find(|cfg| cfg.url == *url) {
        return prod;
    }
    let Ok(parsed) = Url::parse(url.as_str()) else {
        return RelayConfig::from(url.clone());
    };
    if parsed.scheme() != "http" {
        return RelayConfig::from(url.clone());
    }
    // Security invariant: NEVER probe plaintext HTTP `/healthz` or insert a WebPKI-overriding TLS
    // cert pin for an untrusted peer-advertised `home_relay_url` from a signal lease or ticket!
    // Only the user's own explicitly configured self-hosted relay may pin a QAD self-signed cert.
    if !allow_http_qad_pin {
        return RelayConfig::new(url.clone(), None);
    }
    let Some(host) = parsed.host() else {
        return RelayConfig::from(url.clone());
    };
    let connect_host = match &host {
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
        url::Host::Domain(d) => d.trim_end_matches('.').to_string(),
    };
    let host_header = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.'))
        .unwrap_or(connect_host.as_str());
    let port = parsed.port_or_known_default().unwrap_or(80);
    let probe = async {
        let mut stream = TcpStream::connect((connect_host.as_str(), port)).await?;
        let req = format!(
            "GET /healthz HTTP/1.1\r\nHost: {host_header}:{port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        let mut buf = Vec::with_capacity(1024);
        let mut limited = stream.take(16 * 1024);
        limited.read_to_end(&mut buf).await?;
        anyhow::Ok(buf)
    };
    let Ok(Ok(raw)) = tokio::time::timeout(Duration::from_millis(800), probe).await else {
        tracing::debug!("QAD metadata probe to {url}healthz timed out or failed; using default relay config");
        return RelayConfig::from(url.clone());
    };
    let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return RelayConfig::from(url.clone());
    };
    let first_line = raw[..sep].split(|&b| b == b'\n').next().unwrap_or_default();
    if !first_line.windows(4).any(|w| w == b" 200") {
        return RelayConfig::from(url.clone());
    }
    let body = &raw[sep + 4..];
    let Ok(healthz) = serde_json::from_slice::<RelayHealthzQad>(body) else {
        return RelayConfig::from(url.clone());
    };
    if let (Some(qad_port), Some(cert_hex)) = (healthz.qad_port, healthz.qad_cert_blake3) {
        if qad_port > 0 {
            if let Ok(digest) = hex::decode(cert_hex.trim()) {
                if let Ok(arr) = <[u8; 32]>::try_from(digest.as_slice()) {
                    if let Some(pin_key) = relay_url_pin_key(url) {
                        pinned.insert(pin_key, arr);
                        tracing::info!(
                            "resolved QAD for relay {url}: udp_port={qad_port} cert_blake3={:.16}..",
                            cert_hex.trim()
                        );
                        return RelayConfig::new(url.clone(), Some(RelayQuicConfig::new(qad_port)));
                    }
                }
            }
        }
    }
    tracing::debug!("relay {url} has no QAD endpoint enabled in /healthz");
    RelayConfig::new(url.clone(), None)
}

/// Fast TCP reachability probe for a configured self-hosted (Tier 4) relay URL.
/// Returns the measured TCP connect RTT if reachable within `timeout`, or `None` if down/blocked.
pub async fn probe_relay_reachable(relay_url: &RelayUrl, timeout: Duration) -> Option<Duration> {
    let parsed = Url::parse(relay_url.as_str()).ok()?;
    let host = parsed.host_str()?.trim_end_matches('.').to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs_iter = tokio::time::timeout(timeout, tokio::net::lookup_host((host.as_str(), port)))
        .await
        .ok()?
        .ok()?;
    let mut addrs: Vec<SocketAddr> = addrs_iter.collect();
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    for sock in addrs.into_iter().take(2) {
        let start = Instant::now();
        if let Ok(Ok(_)) = tokio::time::timeout(timeout, TcpStream::connect(sock)).await {
            return Some(start.elapsed());
        }
    }
    None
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

/// A fully-resolved Viewer dial target produced by
/// [`AetherNode::resolve_viewer_target`] before any endpoint connection work begins.
#[derive(Clone)]
pub struct ResolvedViewerTarget {
    /// Host QUIC endpoint identity plus any home relay URL / direct socket addresses to dial.
    pub endpoint_addr: EndpointAddr,
    /// Short code used during the authenticated handshake.
    pub short_code: String,
    /// Freshly discovered peer record worth persisting after a successful handshake.
    pub cache_candidate: Option<KnownPeerRecord>,
    /// True for bare `IP[:port]` targets, which dial directly without relay/LAN probing.
    pub is_direct_ip: bool,
}

impl AetherNode {
    pub async fn bind(
        identity: Arc<DeviceIdentity>,
        signal_server_url: Option<String>,
        custom_relay_url: Option<String>,
    ) -> anyhow::Result<Self> {
        Self::bind_internal(identity, signal_server_url, custom_relay_url, false, false).await
    }

    /// Binds a Viewer-side endpoint with an ephemeral QUIC transport key (preventing relay
    /// `EndpointId` eviction collisions with the local Host or a previous viewer session) while
    /// keeping `identity` as the Viewer's canonical Ed25519 identity for `TrustedPeerStore` & PAKE.
    pub async fn bind_viewer(
        identity: Arc<DeviceIdentity>,
        signal_server_url: Option<String>,
        custom_relay_url: Option<String>,
    ) -> anyhow::Result<Self> {
        Self::bind_internal(identity, signal_server_url, custom_relay_url, true, true).await
    }

    /// Backward-compatible Viewer bind using `identity` directly as the QUIC transport key
    /// (used automatically as a one-shot fallback when dialing legacy `<= v0.2.119` Hosts).
    pub async fn bind_viewer_legacy_identity(
        identity: Arc<DeviceIdentity>,
        signal_server_url: Option<String>,
        custom_relay_url: Option<String>,
    ) -> anyhow::Result<Self> {
        Self::bind_internal(identity, signal_server_url, custom_relay_url, true, false).await
    }

    /// Returns the primary configured custom (or auto-selected) relay base URL on this node.
    pub fn configured_relay_url(&self) -> Option<String> {
        self.custom_relays
            .read()
            .first()
            .map(ToString::to_string)
            .or_else(|| self.auto_relay.read().as_ref().map(ToString::to_string))
    }

    /// Triggers an immediate `iroh` post-session health check on the persistent Home-Relay
    /// WebSocket/TCP transport and local UDP sockets so a stale/bloated relay TCP socket is
    /// detected and reconnected immediately rather than forcing the user to wait ~60s before reconnecting.
    pub async fn refresh_transport_after_session(&self) {
        self.endpoint.network_change().await;
        let _ = self.publish_lease_once().await;
    }

    /// Cleanly closes the underlying `iroh` QUIC endpoint, releases active UPnP/PCP/NAT-PMP
    /// gateway leases, and stops background lease heartbeats (used when shutting down or handing
    /// host ownership over to the SYSTEM `AetherDeskSvc`).
    pub async fn shutdown(&self) {
        nat_traversal::release_all_gateway_leases(Duration::from_millis(400)).await;
        self.endpoint.close().await;
    }

    async fn bind_internal(
        identity: Arc<DeviceIdentity>,
        signal_server_url: Option<String>,
        custom_relay_url: Option<String>,
        is_viewer: bool,
        use_ephemeral_transport_key: bool,
    ) -> anyhow::Result<Self> {
        let secret_key = if use_ephemeral_transport_key {
            let transport_id = DeviceIdentity::generate_ephemeral();
            SecretKey::from_bytes(&transport_id.secret_bytes())
        } else {
            SecretKey::from_bytes(&identity.secret_bytes())
        };
        let transport_cfg = build_quic_transport_config();
        let pinned_qad_certs = PinnedQadCerts::default();
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .transport_config(transport_cfg)
            .alpns(vec![AETHER_ALPN.to_vec()])
            .ca_tls_config(build_ca_tls_config(&pinned_qad_certs))
            .path_selector(Arc::new(AetherLatencyPathSelector));

        let mut initial_relays = Vec::new();
        let mut initial_auto_relay = None;

        if let Some(relay_str) = custom_relay_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let relay_url = RelayUrl::from_str(relay_str)
                .with_context(|| format!("invalid custom relay URL: {relay_str}"))?;
            if let Some(rtt) = probe_relay_reachable(&relay_url, Duration::from_millis(2_000)).await
            {
                tracing::info!(
                    "Tier-4 custom relay {} reachable ({:.1}ms TCP RTT)",
                    relay_url,
                    rtt.as_secs_f64() * 1000.0
                );
                let cfg = resolve_relay_config(&relay_url, &pinned_qad_certs, true).await;
                initial_relays.push(relay_url);
                builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter([cfg])));
            } else {
                tracing::warn!(
                    "Tier-4 custom relay {} TCP probe timed out (2s); preserving custom relay in RelayMap",
                    relay_url
                );
                let cfg = resolve_relay_config(&relay_url, &pinned_qad_certs, true).await;
                initial_relays.push(relay_url);
                if is_viewer {
                    // Never discard an explicitly configured custom relay on a transient spike:
                    // keep it first in RelayMap alongside fallback n0 relays so Viewer can still
                    // reach a Host homed on the custom relay as soon as the blip clears.
                    let mut relays = Vec::with_capacity(5);
                    relays.push(cfg);
                    relays.extend(default_prod_relays());
                    builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter(relays)));
                } else {
                    builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter([cfg])));
                }
            }
        } else if is_viewer {
            // Relays act only as a rendezvous: they carry the QUIC handshake and the NAT-traversal
            // candidate exchange, after which iroh migrates the connection onto a direct UDP path
            // (LAN, global IPv6, or hole-punched IPv4). A relay-less viewer cannot learn its own
            // reflexive address or coordinate hole punching, so internet P2P would always fail
            // over to a relayed path. iroh picks the lowest-latency of these as the home relay.
            builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter(
                default_prod_relays(),
            )));
        } else if let Some((best_cfg, _rtt)) = probe_fastest_regional_relay().await {
            initial_auto_relay = Some(best_cfg.url.clone());
            builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter([best_cfg])));
        } else {
            builder = builder.relay_mode(RelayMode::Disabled);
        }

        let endpoint = builder.bind().await.context("failed to bind iroh QUIC endpoint")?;

        let initial_signal = match signal_server_url {
            Some(url) if !url.trim().is_empty() => Some(shared_signal_client(&url)?),
            _ => None,
        };

        let node = Self {
            identity,
            endpoint,
            signal_client: Arc::new(RwLock::new(initial_signal)),
            peer_store: KnownPeerStore::default(),
            custom_relays: Arc::new(RwLock::new(initial_relays)),
            auto_relay: Arc::new(RwLock::new(initial_auto_relay)),
            pinned_qad_certs,
            mapped_quic_wan: Arc::new(RwLock::new(None)),
            use_ephemeral_transport_key,
            auth_rate_limiter: Arc::new(parking_lot::Mutex::new(AuthRateLimiter::default())),
        };

        if !is_viewer {
            node.spawn_lease_heartbeat_loop();
            let ep_lan = node.endpoint.clone();
            lan_discovery::spawn_host_responder(
                node.endpoint.clone(),
                node.identity.short_code().to_string(),
                hex::encode(node.identity.public_bytes()),
                move || filter_advertisable_addrs(ep_lan.addr().ip_addrs().copied()),
            );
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
            pinned_qad_certs: PinnedQadCerts::default(),
            mapped_quic_wan: Arc::new(RwLock::new(None)),
            use_ephemeral_transport_key: false,
            auth_rate_limiter: Arc::new(parking_lot::Mutex::new(AuthRateLimiter::default())),
        })
    }

    #[cfg(test)]
    async fn bind_direct_only_ephemeral_viewer_for_test(
        identity: Arc<DeviceIdentity>,
    ) -> anyhow::Result<Self> {
        let transport_id = DeviceIdentity::generate_ephemeral();
        let secret_key = SecretKey::from_bytes(&transport_id.secret_bytes());
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .transport_config(build_quic_transport_config())
            .alpns(vec![AETHER_ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .context("failed to bind direct-only ephemeral viewer test endpoint")?;

        Ok(Self {
            identity,
            endpoint,
            signal_client: Arc::new(RwLock::new(None)),
            peer_store: KnownPeerStore::default(),
            custom_relays: Arc::new(RwLock::new(Vec::new())),
            auto_relay: Arc::new(RwLock::new(None)),
            pinned_qad_certs: PinnedQadCerts::default(),
            mapped_quic_wan: Arc::new(RwLock::new(None)),
            use_ephemeral_transport_key: true,
            auth_rate_limiter: Arc::new(parking_lot::Mutex::new(AuthRateLimiter::default())),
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
            Some(url) if !url.trim().is_empty() => Some(shared_signal_client(&url)?),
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
            let cfg = resolve_relay_config(&relay_url, &self.pinned_qad_certs, true).await;
            self.endpoint
                .insert_relay(relay_url.clone(), Arc::new(cfg))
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

    pub fn peer_store(&self) -> &KnownPeerStore {
        &self.peer_store
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    pub fn short_code(&self) -> &str {
        self.identity.short_code()
    }

    /// Collects advertisable direct candidate addresses for this node, merging any NAT-PMP / PCP /
    /// UPnP IGD mapped external WAN address for `iroh`'s QUIC UDP port.
    fn collect_advertisable_addrs(&self) -> Vec<SocketAddr> {
        let mut all: Vec<SocketAddr> = self.endpoint.addr().ip_addrs().copied().collect();
        if let Some(mapped) = *self.mapped_quic_wan.read() {
            if !all.contains(&mapped) {
                all.push(mapped);
            }
        }
        filter_advertisable_addrs(all)
    }

    /// Exports a compact, BLAKE3-encrypted & tamper-evident `aether://` direct-connect URI
    /// (~75–95 chars, ~75% shorter than legacy plaintext hex URIs) containing public key, relay, and
    /// highest-priority LAN/WAN endpoints.
    pub fn export_direct_ticket(&self) -> String {
        let addr = self.endpoint.addr();
        let clean_addrs = self.collect_advertisable_addrs();
        let ticket = aether_proto::CompactTicket {
            pubkey: *addr.id.as_bytes(),
            short_code: self.identity.short_code().to_string(),
            relay_url: addr.relay_urls().next().map(|u| u.as_str().to_string()),
            direct_addrs: clean_addrs,
        };
        aether_proto::encode_compact_ticket(&ticket)
    }

    /// Parses either a compact encrypted `aether://` ticket OR a legacy plaintext hex `aether://`
    /// URI into `(EndpointAddr, short_code)`.
    pub fn parse_direct_ticket(ticket: &str) -> anyhow::Result<(EndpointAddr, String)> {
        let decoded = aether_proto::decode_compact_ticket(ticket)
            .map_err(|_| anyhow::anyhow!("invalid or corrupted aether:// ticket URI"))?;
        let endpoint_id = EndpointId::from_bytes(&decoded.pubkey)?;
        let mut addr = EndpointAddr::new(endpoint_id);
        if let Some(ref rurl) = decoded.relay_url {
            if let Ok(relay_url) = RelayUrl::from_str(rurl) {
                addr = addr.with_relay_url(relay_url);
            }
        }
        for sock in decoded.direct_addrs {
            addr = addr.with_ip_addr(sock);
        }
        Ok((addr, decoded.short_code))
    }

    fn spawn_lease_heartbeat_loop(&self) {
        let node = self.clone();
        tokio::spawn(async move {
            // Brief initial wait so iroh discovers its home relay and local sockets
            tokio::time::sleep(Duration::from_millis(500)).await;
            // Check every 2s and republish as soon as the relay URL, UPnP/PCP WAN mapping, or
            // direct candidate set changes. Refresh the lease every 25s (< 30s domestic router
            // `nf_conntrack_udp_timeout`) and renew gateway port mapping every 15 minutes.
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            let mut last_published: Option<(Option<String>, Vec<SocketAddr>)> = None;
            let mut last_local_ips: Vec<IpAddr> = Vec::new();
            let mut relay_missing_ticks: u32 = 0;
            let mut last_publish_at = Instant::now();
            let mut last_gateway_map_at: Option<Instant> = None;
            let mut retry_not_before = Instant::now();
            loop {
                tick.tick().await;
                if node.endpoint.is_closed() {
                    break;
                }
                let mut current_local_ips: Vec<IpAddr> = node
                    .endpoint
                    .addr()
                    .ip_addrs()
                    .map(|s| s.ip())
                    .collect();
                current_local_ips.sort();
                current_local_ips.dedup();
                if !last_local_ips.is_empty() && current_local_ips != last_local_ips {
                    tracing::info!(
                        "local interface IP set changed ({} -> {}); refreshing iroh transport sockets",
                        last_local_ips.len(),
                        current_local_ips.len()
                    );
                    last_local_ips = current_local_ips;
                    relay_missing_ticks = 0;
                    node.endpoint.network_change().await;
                } else if last_local_ips.is_empty() && !current_local_ips.is_empty() {
                    last_local_ips = current_local_ips;
                }

                let live_relay = node.endpoint.addr().relay_urls().next().cloned();
                if live_relay.is_none() && node.configured_relay_url().is_some() {
                    relay_missing_ticks = relay_missing_ticks.saturating_add(1);
                    if relay_missing_ticks >= 2 {
                        relay_missing_ticks = 0;
                        tracing::warn!(
                            "home relay disconnected while relay URL is configured; triggering iroh network_change() recovery"
                        );
                        node.endpoint.network_change().await;
                    }
                } else {
                    relay_missing_ticks = 0;
                }

                if !is_relay_forced_env()
                    && last_gateway_map_at
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(10 * 60))
                {
                    let mut quic_port: Option<u16> = None;
                    let mut lan_ips: Vec<IpAddr> = Vec::new();
                    for s in node.endpoint.addr().ip_addrs().copied() {
                        if let SocketAddr::V4(v4) = s {
                            if is_private_v4(v4.ip()) {
                                if quic_port.is_none() {
                                    quic_port = Some(v4.port());
                                }
                                lan_ips.push(IpAddr::V4(*v4.ip()));
                            }
                        }
                    }
                    if let Some(port) = quic_port {
                        last_gateway_map_at = Some(Instant::now());
                        if let Some(lease) = nat_traversal::try_map_gateway_port_best_lan(
                            nat_traversal::PortProtocol::Udp,
                            &lan_ips,
                            port,
                            1800,
                            Duration::from_millis(500),
                        )
                        .await
                        {
                            *node.mapped_quic_wan.write() = Some(lease.external_addr);
                        }
                    }
                }
                if Instant::now() < retry_not_before {
                    continue;
                }
                let addr = node.endpoint.addr();
                let effective_relay = addr
                    .relay_urls()
                    .next()
                    .map(|u| u.to_string())
                    .or_else(|| node.configured_relay_url());
                let snapshot = (effective_relay, node.collect_advertisable_addrs());
                let changed = last_published.as_ref() != Some(&snapshot);
                if !changed && last_publish_at.elapsed() < Duration::from_secs(25) {
                    continue;
                }
                match node.publish_lease_once().await {
                    Ok(()) => {
                        if changed {
                            tracing::info!(
                                "published lease: relay={:?} addrs={:?}",
                                snapshot.0,
                                snapshot.1
                            );
                        }
                        last_published = Some(snapshot);
                        last_publish_at = Instant::now();
                    }
                    Err(err) => {
                        // Back off so an unreachable signal server is not hit every 2s.
                        retry_not_before = Instant::now() + Duration::from_secs(15);
                        tracing::debug!("short-code signal lease heartbeat skipped: {err:#}");
                    }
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
        // Fall back to the configured custom/auto relay URL if `iroh`'s home-relay actor is
        // transiently reconnecting after `network_change()` or a virtual NIC event so the Signal
        // Server lease is NEVER clobbered with `relay = None`.
        let relay_str = addr
            .relay_urls()
            .next()
            .map(|u| u.to_string())
            .or_else(|| self.configured_relay_url());
        let direct_addrs = self.collect_advertisable_addrs();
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

    /// This endpoint's local interface addresses, waiting up to 500ms right after bind.
    async fn local_ip_addrs(&self) -> Vec<SocketAddr> {
        let mut local: Vec<SocketAddr> = Vec::new();
        for _ in 0..10 {
            local = self.endpoint.addr().ip_addrs().copied().collect();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        local
    }

    /// Dials direct local / virtual-LAN candidates before touching a relay:
    /// - Tier 1 races same-subnet physical LAN candidates (`260ms`). When a relay URL is available
    ///   and the connected path shows elevated RTT (`>= 25 ms`, e.g. ZeroTier/WireGuard sharing an
    ///   RFC1918 subnet over WAN), we close it and fall through to Happy Eyeballs so our latency
    ///   `PathSelector` can compare it head-to-head against the relay.
    /// - Tier 2 (overlay VPNs such as Tailscale / ZeroTier / WireGuard / EasyTier / Radmin) ONLY
    ///   bypasses the relay when NO relay URL exists (pure offline VPN); when a relay is present,
    ///   Happy Eyeballs dials both overlay VPN and Relay concurrently and selects the lower RTT!
    async fn try_same_lan_direct(&self, target: &EndpointAddr) -> Option<Connection> {
        let has_relay = target.relay_urls().next().is_some();
        let local = self.local_ip_addrs().await;
        let lan: Vec<SocketAddr> = target
            .ip_addrs()
            .copied()
            .filter(|remote| local.iter().any(|l| same_lan(l, remote)))
            .collect();
        if !lan.is_empty() {
            let mut lan_addr = EndpointAddr::new(target.id);
            for sock in &lan {
                lan_addr = lan_addr.with_ip_addr(*sock);
            }
            match tokio::time::timeout(
                Duration::from_millis(260),
                self.endpoint.connect(lan_addr, AETHER_ALPN),
            )
            .await
            {
                Ok(Ok(conn)) => {
                    if has_relay {
                        if let Some(st) = active_path_stats(&conn) {
                            if st.rtt >= Duration::from_millis(25) {
                                tracing::info!(
                                    "same-subnet direct dial {} {} has elevated RTT ({:.1}ms, likely overlay VPN); falling through to Happy Eyeballs to compare with relay",
                                    st.mode_label,
                                    st.peer_addr,
                                    st.rtt.as_secs_f64() * 1000.0
                                );
                                conn.close(0u32.into(), b"high_rtt_compare_relay");
                            } else {
                                return Some(conn);
                            }
                        } else {
                            return Some(conn);
                        }
                    } else {
                        return Some(conn);
                    }
                }
                Ok(Err(err)) => {
                    tracing::info!("same-LAN direct dial to {lan:?} failed ({err:#})");
                }
                Err(_) => {
                    tracing::info!("same-LAN direct dial to {lan:?} timed out");
                }
            }
        }

        // When a relay rendezvous URL is available, NEVER bypass it with an overlay-VPN-only
        // connection: Happy Eyeballs dials both overlay VPN IPs and the Relay together so
        // `AetherLatencyPathSelector` compares measured RTTs and picks whichever is faster.
        if has_relay {
            return None;
        }

        // Offline / relayless fallback: also try cross-subnet private RFC1918 & overlay VPN meshes.
        let local_has_private_v4 = local
            .iter()
            .any(|l| matches!(l.ip(), IpAddr::V4(v4) if is_private_v4(&v4)));
        let overlay: Vec<SocketAddr> = target
            .ip_addrs()
            .copied()
            .filter(|remote| {
                !lan.contains(remote)
                    && (local.iter().any(|l| same_overlay_vpn(l, remote))
                        || (local_has_private_v4
                            && matches!(remote.ip(), IpAddr::V4(rv4) if is_private_v4(&rv4))))
            })
            .collect();
        if overlay.is_empty() {
            return None;
        }
        let mut overlay_addr = EndpointAddr::new(target.id);
        for sock in &overlay {
            overlay_addr = overlay_addr.with_ip_addr(*sock);
        }
        match tokio::time::timeout(
            Duration::from_millis(300),
            self.endpoint.connect(overlay_addr, AETHER_ALPN),
        )
        .await
        {
            Ok(Ok(conn)) => {
                tracing::info!("offline virtual-LAN/VPN direct dial to {overlay:?} succeeded");
                Some(conn)
            }
            Ok(Err(err)) => {
                tracing::info!(
                    "offline virtual-LAN/VPN direct dial to {overlay:?} failed ({err:#}); using P2P"
                );
                None
            }
            Err(_) => {
                tracing::info!(
                    "offline virtual-LAN/VPN direct dial to {overlay:?} timed out; using P2P"
                );
                None
            }
        }
    }

    /// Tier 2 Happy Eyeballs fast-track: dials global unicast IPv6 (`2000::/3`) candidates
    /// directly with a 300 ms head-start window, bypassing carrier NAT444 without touching relays.
    /// If a relay URL is available and the IPv6 path exhibits elevated RTT (`>= 35 ms`), falls
    /// through to Happy Eyeballs so IPv6 is compared head-to-head against the relay.
    async fn try_global_ipv6_direct(&self, target: &EndpointAddr) -> Option<Connection> {
        let has_relay = target.relay_urls().next().is_some();
        let local_has_v6 = self.local_ip_addrs().await.iter().any(is_global_v6);
        if !local_has_v6 {
            return None;
        }
        let v6_targets: Vec<SocketAddr> = target
            .ip_addrs()
            .copied()
            .filter(is_global_v6)
            .collect();
        if v6_targets.is_empty() {
            return None;
        }
        let mut v6_ep = EndpointAddr::new(target.id);
        for sock in &v6_targets {
            v6_ep = v6_ep.with_ip_addr(*sock);
        }
        match tokio::time::timeout(
            Duration::from_millis(300),
            self.endpoint.connect(v6_ep, AETHER_ALPN),
        )
        .await
        {
            Ok(Ok(conn)) => {
                if has_relay {
                    if let Some(st) = active_path_stats(&conn) {
                        if st.rtt >= Duration::from_millis(35) {
                            tracing::info!(
                                "Tier-2 global IPv6 direct dial {} has elevated RTT ({:.1}ms); falling through to Happy Eyeballs to compare with relay",
                                st.peer_addr,
                                st.rtt.as_secs_f64() * 1000.0
                            );
                            conn.close(0u32.into(), b"high_rtt_compare_relay");
                            return None;
                        }
                    }
                }
                tracing::info!("Tier-2 global IPv6 direct dial to {v6_targets:?} succeeded");
                Some(conn)
            }
            Ok(Err(err)) => {
                tracing::debug!("Tier-2 global IPv6 direct dial failed ({err:#}); falling through");
                None
            }
            Err(_) => {
                tracing::debug!("Tier-2 global IPv6 direct dial timed out (300ms); falling through");
                None
            }
        }
    }

    /// Phase 3 V-B: the same relay-aware "Happy Eyeballs" dial the pre-existing serial chain in
    /// [`Self::connect_resolved`] falls back to, extracted so [`Self::race_connect`] can use it
    /// too without touching that pre-existing, default-active branch at all.
    async fn happy_eyeballs_connect(&self, target: EndpointAddr) -> anyhow::Result<Connection> {
        if tokio::time::timeout(Duration::from_millis(1200), self.endpoint.online())
            .await
            .is_err()
        {
            tracing::warn!("relay rendezvous not ready after 1.2s; dialing anyway");
        }
        tokio::time::timeout(
            Duration::from_secs(15),
            self.endpoint.connect(target, AETHER_ALPN),
        )
        .await
        .context("connection timed out after 15s")?
        .context("QUIC connection failed")
    }

    /// Phase 3 V-B, behind `AETHER_DIAL_RACE=1` (see [`dial_race_enabled`]): races
    /// [`Self::try_same_lan_direct`], [`Self::try_global_ipv6_direct`], and
    /// [`Self::happy_eyeballs_connect`] concurrently instead of the default serial chain
    /// (LAN, then v6, then Happy Eyeballs) in [`Self::connect_resolved`].
    async fn race_connect(&self, target: &EndpointAddr) -> anyhow::Result<Connection> {
        let fallback_target = target.clone();
        race_two_direct_candidates_against_fallback(
            self.try_same_lan_direct(target),
            self.try_global_ipv6_direct(target),
            HAPPY_EYEBALLS_HEAD_START,
            move || self.happy_eyeballs_connect(fallback_target),
        )
        .await
    }

    /// Resolves either an `aether://` direct ticket or a 9-digit short code (`382-910-447` / `382-910-447@server`),
    /// dials the remote peer over QUIC, and executes the MITM-bound SPAKE2+ handshake with
    /// default interactive capabilities.
    pub async fn connect_viewer(
        &self,
        target_query: &str,
        passcode: &str,
    ) -> anyhow::Result<ViewerSession> {
        self.connect_viewer_with_caps(target_query, passcode, CAP_DEFAULT_INTERACTIVE)
            .await
    }

    /// Connects to a remote Host while requesting an explicit session capability bitmask (e.g.
    /// omitting `CAP_AUDIO_STREAM` when audio streaming is disabled).
    ///
    /// This is the sequential convenience wrapper around [`Self::resolve_viewer_target`] and
    /// [`Self::connect_resolved`]. Callers that also create the endpoint should run those two
    /// phases concurrently instead.
    pub async fn connect_viewer_with_caps(
        &self,
        target_query: &str,
        passcode: &str,
        requested_caps: u32,
    ) -> anyhow::Result<ViewerSession> {
        let signal = { self.signal_client.read().clone() };
        let target = Self::resolve_viewer_target(signal, &self.peer_store, target_query).await?;
        self.connect_resolved(target, passcode, requested_caps).await
    }

    /// Resolves a Viewer dial query into a [`ResolvedViewerTarget`] without touching an iroh
    /// endpoint.
    ///
    /// Covers `aether://` direct tickets, bare `IP[:port]` targets, and short codes (signal
    /// server, then LAN broadcast/cache fallback). It has no dependency on an [`AetherNode`], so
    /// callers can run it concurrently with [`Self::bind_viewer`].
    ///
    /// `signal` should come from [`shared_signal_client`]. `peer_store` should use the same
    /// backing file as the node's store; `KnownPeerStore::default()` matches the store created by
    /// [`Self::bind_viewer`].
    pub async fn resolve_viewer_target(
        signal: Option<SignalClient>,
        peer_store: &KnownPeerStore,
        target_query: &str,
    ) -> anyhow::Result<ResolvedViewerTarget> {
        let trimmed = target_query.trim();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let (endpoint_addr, short_code, cache_candidate, is_direct_ip) = if trimmed.starts_with("aether://") {
            let (mut ep_addr, code) = Self::parse_direct_ticket(trimmed)?;
            // If a Signal Server is configured, merge the Host's latest lease (fresh ephemeral UDP
            // ports + home relay URL) while strictly pinning `ep_addr.id` so reconnecting after a
            // Host self-update/restart succeeds even when dialed via a saved `aether://` ticket.
            let maybe_sig = signal;
            if let (Some(sig_client), Ok(norm)) = (maybe_sig, normalize_short_code(&code)) {
                if let Ok(Ok(lease)) =
                    tokio::time::timeout(Duration::from_millis(1200), sig_client.resolve(&norm))
                        .await
                {
                    let expected_hex = hex::encode(ep_addr.id.as_bytes());
                    if lease.node_id_hex.eq_ignore_ascii_case(&expected_hex) {
                        let mut refreshed = EndpointAddr::new(ep_addr.id);
                        if let Some(u) = lease
                            .home_relay_url
                            .as_deref()
                            .and_then(|s| RelayUrl::from_str(s).ok())
                            .or_else(|| ep_addr.relay_urls().next().cloned())
                        {
                            refreshed = refreshed.with_relay_url(u);
                        }
                        for sock in filter_advertisable_addrs(lease.direct_addrs) {
                            refreshed = refreshed.with_ip_addr(sock);
                        }
                        for sock in ep_addr.ip_addrs().copied() {
                            refreshed = refreshed.with_ip_addr(sock);
                        }
                        ep_addr = refreshed;
                    }
                }
            }
            let candidate = normalize_short_code(&code).ok().map(|norm| KnownPeerRecord {
                short_code: norm,
                node_id_hex: hex::encode(ep_addr.id.as_bytes()),
                home_relay_url: ep_addr.relay_urls().next().map(|u| u.to_string()),
                direct_addrs: filter_advertisable_addrs(ep_addr.ip_addrs().copied()),
                updated_at_unix: now_unix,
                alias: String::new(),
                favorite: false,
                last_status: String::new(),
            });
            (ep_addr, code, candidate, false)
        } else if let Some((target_ip, explicit_port)) = aether_proto::parse_direct_ip_target(trimmed) {
            let probe_port = explicit_port.unwrap_or(lan_discovery::LAN_DISCOVERY_PORT);
            let lan_rec = if let Some(rec) =
                lan_discovery::probe_lan_ip(target_ip, probe_port, Duration::from_millis(1200))
                    .await
            {
                tracing::info!(
                    "resolved pure LAN IP {target_ip} via UDP {probe_port} -> peer {} ({:?})",
                    rec.short_code,
                    rec.direct_addrs
                );
                rec
            } else if let Some(mut cached) = peer_store
                .list()
                .into_iter()
                .find(|r| r.direct_addrs.iter().any(|s| s.ip() == target_ip))
            {
                tracing::info!(
                    "UDP {probe_port} probe at {target_ip} had no reply; using cached LAN peer {}",
                    cached.short_code
                );
                if let Some(p) = explicit_port.filter(|&p| p != lan_discovery::LAN_DISCOVERY_PORT) {
                    let direct = SocketAddr::new(target_ip, p);
                    if !cached.direct_addrs.contains(&direct) {
                        cached.direct_addrs.insert(0, direct);
                    }
                }
                cached
            } else {
                anyhow::bail!(
                    "lan_ip_unreachable: no AetherDesk host responded at {target_ip}:{probe_port}"
                );
            };
            let pk_bytes: [u8; 32] = hex::decode(&lan_rec.node_id_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid 32-byte node_id in LAN Announce"))?;
            let ep_id = EndpointId::from_bytes(&pk_bytes)?;
            let mut ep_addr = EndpointAddr::new(ep_id);
            for sock in &lan_rec.direct_addrs {
                ep_addr = ep_addr.with_ip_addr(*sock);
            }
            let code = lan_rec.short_code.clone();
            (ep_addr, code, Some(lan_rec), true)
        } else {
            let maybe_sig = signal;
            let (resolved_record, from_live_discovery) = match maybe_sig {
                Some(sig_client) => match tokio::time::timeout(
                    Duration::from_millis(1200),
                    sig_client.resolve(trimmed),
                )
                .await
                .map_err(|_| anyhow::anyhow!("signal resolve timed out after 1200ms"))
                .and_then(|res| res)
                {
                    Ok(lease) => {
                        let rec = KnownPeerRecord {
                            short_code: lease.short_code,
                            node_id_hex: lease.node_id_hex,
                            home_relay_url: lease.home_relay_url,
                            direct_addrs: filter_advertisable_addrs(lease.direct_addrs),
                            updated_at_unix: now_unix,
                            alias: String::new(),
                            favorite: false,
                            last_status: String::new(),
                        };
                        (rec, true)
                    }
                    Err(sig_err) => {
                        if let Some(lan_rec) =
                            lan_discovery::probe_lan_peer(trimmed, Duration::from_millis(120)).await
                        {
                            tracing::info!(
                                "signal server unreachable ({sig_err:#}); discovered peer {} directly on LAN",
                                lan_rec.short_code
                            );
                            (lan_rec, true)
                        } else if let Some(cached) = peer_store.lookup(trimmed) {
                            tracing::warn!(
                                "signal server unreachable ({sig_err:#}); falling back to cached peer {}",
                                cached.short_code
                            );
                            (cached, false)
                        } else {
                            return Err(sig_err).context(
                                "signal resolution failed and peer not found via LAN discovery or local cache",
                            );
                        }
                    }
                },
                None => {
                    if let Some(lan_rec) =
                        lan_discovery::probe_lan_peer(trimmed, Duration::from_millis(120)).await
                    {
                        tracing::info!(
                            "discovered peer {} directly via Tier-1 LAN broadcast",
                            lan_rec.short_code
                        );
                        (lan_rec, true)
                    } else {
                        let cached = peer_store.lookup(trimmed).context(
                            "no signal server configured and short code not found via LAN discovery or local cache",
                        )?;
                        (cached, false)
                    }
                }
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
            let cache_cand = if from_live_discovery {
                Some(resolved_record)
            } else {
                None
            };
            (ep_addr, code, cache_cand, false)
        };

        Ok(ResolvedViewerTarget {
            endpoint_addr,
            short_code,
            cache_candidate,
            is_direct_ip,
        })
    }

    /// Continues a Viewer dial from a [`ResolvedViewerTarget`]: inserts the Host's home relay,
    /// probes direct LAN/IPv6 paths, establishes QUIC, and runs the authenticated handshake.
    pub async fn connect_resolved(
        &self,
        target: ResolvedViewerTarget,
        passcode: &str,
        requested_caps: u32,
    ) -> anyhow::Result<ViewerSession> {
        let ResolvedViewerTarget {
            endpoint_addr,
            short_code,
            cache_candidate,
            is_direct_ip,
        } = target;
        let host_pubkey: [u8; 32] = *endpoint_addr.id.as_bytes();
        let host_relay_url: Option<RelayUrl> = endpoint_addr.relay_urls().next().cloned();
        let host_candidates = public_candidate_summary(endpoint_addr.ip_addrs().copied());

        // Opt-in: route everything through the relay and never hole-punch (for networks where
        // tearing is unacceptable or a direct path leaks an address). Default is Happy Eyeballs.
        let force_relay_only = is_relay_forced_env();

        // Make sure the host's home relay is in our relay map, otherwise we cannot use it as the
        // rendezvous for a host that only sits on a self-hosted relay.
        if let Some(h_url) = &host_relay_url {
            let known = self
                .endpoint
                .addr()
                .relay_urls()
                .any(|u| u == h_url)
                || self.custom_relays.read().iter().any(|u| u == h_url)
                || default_prod_relays().iter().any(|c| &c.url == h_url);
            if !known {
                let is_unsafe_peer_relay = Url::parse(h_url.as_str())
                    .ok()
                    .and_then(|u| u.host().map(|h| is_ssrf_sensitive_relay_host(&h)))
                    .unwrap_or(true);
                if !is_unsafe_peer_relay {
                    let cfg = resolve_relay_config(h_url, &self.pinned_qad_certs, false).await;
                    self.endpoint.insert_relay(h_url.clone(), Arc::new(cfg)).await;
                } else {
                    tracing::warn!("ignored SSRF-sensitive peer home_relay_url {h_url}");
                }
            }
        }

        // Tier 1 (Same-LAN / VPN direct, 150ms) -> Tier 2 (Global IPv6 direct, 300ms).
        // Pure LAN IP targets dial directly with zero cloud relay wait!
        //
        // Phase 3 V-B (`AETHER_DIAL_RACE=1`, default off -- see `dial_race_enabled`): races LAN,
        // v6, and Happy Eyeballs concurrently via `race_connect` instead of this serial chain.
        // `dial_race` short-circuits this block's own LAN/v6 attempts in that case so
        // `race_connect` (called below) is the only thing that ever dials them.
        let dial_race = !is_direct_ip && !force_relay_only && dial_race_enabled();
        let direct_fast_conn = if is_direct_ip {
            let conn = tokio::time::timeout(
                Duration::from_secs(6),
                self.endpoint.connect(endpoint_addr.clone(), AETHER_ALPN),
            )
            .await
            .context("direct LAN IP QUIC connect timed out after 6s")?
            .context("direct LAN IP QUIC connection failed")?;
            Some(conn)
        } else if force_relay_only || dial_race {
            None
        } else if let Some(conn) = self.try_same_lan_direct(&endpoint_addr).await {
            Some(conn)
        } else {
            self.try_global_ipv6_direct(&endpoint_addr).await
        };

        let (conn, keepalive_endpoint) = if let Some(conn) = direct_fast_conn {
            (conn, self.endpoint.clone())
        } else if force_relay_only {
            // Relay-only endpoint (no UDP sockets): QUIC NAT traversal has no local IP path to
            // promote, so all traffic stays on the relay.
            let relay_url = host_relay_url
                .clone()
                .or_else(|| self.custom_relays.read().first().cloned())
                .context("AETHER_FORCE_RELAY set but neither peer has a relay URL")?;
            let is_configured = self.custom_relays.read().iter().any(|u| u == &relay_url);
            let relay_cfg =
                resolve_relay_config(&relay_url, &self.pinned_qad_certs, is_configured).await;
            let relay_ep = if self.use_ephemeral_transport_key {
                let ephem = DeviceIdentity::generate_ephemeral();
                bind_relay_only_endpoint(&ephem, relay_cfg, &self.pinned_qad_certs).await?
            } else {
                bind_relay_only_endpoint(&self.identity, relay_cfg, &self.pinned_qad_certs).await?
            };
            for _ in 0..60 {
                if relay_ep.addr().relay_urls().next().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let relay_addr = EndpointAddr::new(endpoint_addr.id).with_relay_url(relay_url.clone());
            let conn = tokio::time::timeout(
                Duration::from_secs(15),
                relay_ep.connect(relay_addr, AETHER_ALPN),
            )
            .await
            .with_context(|| format!("relay connection via {relay_url} timed out after 15s"))?
            .with_context(|| format!("QUIC relay connection via {relay_url} failed"))?;
            (conn, relay_ep)
        } else if dial_race {
            let conn = self.race_connect(&endpoint_addr).await?;
            (conn, self.endpoint.clone())
        } else {
            // Happy Eyeballs: cap pre-dial `online()` wait to 1.2s so reconnect attempts leave
            // ample budget for QUIC connect + SPAKE2+/Ed25519 authentication.
            if tokio::time::timeout(Duration::from_millis(1200), self.endpoint.online())
                .await
                .is_err()
            {
                tracing::warn!("relay rendezvous not ready after 1.2s; dialing anyway");
            }
            let conn = tokio::time::timeout(
                Duration::from_secs(15),
                self.endpoint.connect(endpoint_addr, AETHER_ALPN),
            )
            .await
            .context("connection timed out after 15s")?
            .context("QUIC connection failed")?;
            (conn, self.endpoint.clone())
        };
        // Public candidates on each side: if neither has a public IPv4/IPv6 address, hole punching
        // has nothing to punch towards and the session stays on the relay.
        let nat_summary = format!(
            "this PC public: {} | host public: {host_candidates}",
            public_candidate_summary(self.endpoint.addr().ip_addrs().copied())
        );
        if let Some(path) = active_path_stats(&conn) {
            tracing::info!(
                "connected via {} {} ({:.1}ms, force_relay_only={force_relay_only}, {nat_summary})",
                path.mode_label,
                path.peer_addr,
                path.rtt.as_secs_f64() * 1000.0
            );
        }

        // Verify TLS peer identity matches resolved EndpointId
        let tls_peer_id = conn.remote_id();
        if *tls_peer_id.as_bytes() != host_pubkey {
            conn.close(1u32.into(), b"peer pubkey mismatch");
            anyhow::bail!("TLS peer public key mismatch");
        }

        let (mut ctrl_tx, mut ctrl_rx) = conn.open_bi().await?;
        let _ = ctrl_tx.set_priority(100);
        let normalized_code = normalize_short_code(&short_code)?;
        let peer_previously_pinned = self
            .peer_store
            .lookup(&normalized_code)
            .is_some_and(|rec| rec.node_id_hex.eq_ignore_ascii_case(&hex::encode(host_pubkey)));

        // 1. Send Hello (advertise CAP_TRUSTED_AUTH so M2+ hosts can offer TrustedAuthChallenge or DualPakeChallenge)
        write_control_msg(
            &mut ctrl_tx,
            &ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                viewer_endpoint_id: self.identity.public_bytes(),
                short_code: normalized_code.clone(),
                requested_caps: requested_caps
                    | CAP_TRUSTED_AUTH
                    | CAP_VIRTUAL_DISPLAY
                    | CAP_CODEC_NEGOTIATION
                    | CAP_CLIPBOARD_MEDIA
                    | CAP_CURSOR_SHAPE_RESYNC
                    | CAP_YUV444_NEGOTIATION
                    | CAP_P2P_UDP_PUNCH
                    | CAP_AUDIO_CONTROL
                    | CAP_DRAG_DROP_FILES
                    | CAP_MANUAL_APPROVAL_NOTICE
                    | CAP_REMOTE_TERMINAL
                    | CAP_PRIVACY_SCREEN
                    | CAP_VIEW_ONLY_CONTROL
                    | CAP_FILE_RESUME
                    | CAP_INTRA_REFRESH
                    | CAP_AV1_CODEC
                    | CAP_VIDEO_PAUSE
                    | CAP_CLIPBOARD_LAZY
                    | CAP_MEDIA_PATH_V2,
            },
        )
        .await?;

        // 2. Read Challenge (TrustedAuthChallenge, DualPakeChallenge, or legacy Spake2Challenge)
        let challenge = tokio::time::timeout(
            VIEWER_HANDSHAKE_STEP_TIMEOUT,
            read_control_msg_bounded(&mut ctrl_rx, MAX_PREAUTH_FRAME_LEN),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for host auth challenge"))??;
        let mut trusted_verifier: Option<()> = None;
        let mut legacy_verifier = None;
        let mut dual_verifiers = None;

        match challenge {
            ControlMessage::TrustedAuthChallenge {
                host_endpoint_id,
                nonce,
            } => {
                if host_endpoint_id != host_pubkey {
                    anyhow::bail!("host endpoint_id mismatch in TrustedAuthChallenge");
                }
                // Security invariant: if the user explicitly supplied a passcode for an unpinned
                // host, refuse a passwordless `TrustedAuthChallenge` downgrade (which would let a
                // LAN/signal MITM accept the connection without proving knowledge of the passcode!).
                if !passcode.trim().is_empty() && !peer_previously_pinned {
                    conn.close(2u32.into(), b"unexpected trusted auth downgrade");
                    anyhow::bail!(
                        "refused passwordless TrustedAuthChallenge from unpinned host while passcode was supplied"
                    );
                }
                let signature = sign_trusted_auth_challenge(
                    self.identity.signing_key(),
                    &host_pubkey,
                    &normalized_code,
                    &nonce,
                )?;
                write_control_msg(
                    &mut ctrl_tx,
                    &ControlMessage::TrustedAuthResponse { signature },
                )
                .await?;
                trusted_verifier = Some(());
            }
            ControlMessage::DualPakeChallenge {
                host_endpoint_id,
                temp_msg_b,
                unattended_msg_b,
            } => {
                if host_endpoint_id != host_pubkey {
                    anyhow::bail!("host endpoint_id mismatch in DualPakeChallenge");
                }
                let temp_pake = ViewerPakeHandshake::initiate(
                    passcode,
                    &self.identity.public_bytes(),
                    &host_pubkey,
                    &normalized_code,
                )?;
                let (temp_msg_a, temp_confirm_mac, temp_verifier) =
                    temp_pake.complete_challenge(&temp_msg_b)?;
                let (unattended_msg_a, unattended_confirm_mac, unatt_verifier) =
                    if let Some(ref msg_b) = unattended_msg_b {
                        let u_pake = ViewerPakeHandshake::initiate(
                            passcode,
                            &self.identity.public_bytes(),
                            &host_pubkey,
                            &normalized_code,
                        )?;
                        let (ma, mac, v) = u_pake.complete_challenge(msg_b)?;
                        (Some(ma), Some(mac), Some(v))
                    } else {
                        (None, None, None)
                    };
                write_control_msg(
                    &mut ctrl_tx,
                    &ControlMessage::DualPakeResponse {
                        temp_msg_a,
                        temp_confirm_mac,
                        unattended_msg_a,
                        unattended_confirm_mac,
                    },
                )
                .await?;
                dual_verifiers = Some((temp_verifier, unatt_verifier));
            }
            ControlMessage::Spake2Challenge {
                host_endpoint_id,
                pake_msg_b,
            } => {
                if host_endpoint_id != host_pubkey {
                    anyhow::bail!("host endpoint_id mismatch in SPAKE2 challenge");
                }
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
                legacy_verifier = Some(verifier);
            }
            ControlMessage::AuthResult {
                accepted: false,
                reason,
                ..
            } => {
                anyhow::bail!("host rejected handshake: {}", reason.unwrap_or_default());
            }
            other => anyhow::bail!("unexpected handshake message: {other:?}"),
        }

        // 4. Read AuthResult (absorbing optional pre-AuthResult HostNotice frames such as
        //    "waiting_host_manual_approval") & verify host confirmation MAC
        let mut auth_res = tokio::time::timeout(
            VIEWER_HANDSHAKE_STEP_TIMEOUT,
            read_control_msg_bounded(&mut ctrl_rx, MAX_PREAUTH_FRAME_LEN),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for host AuthResult"))??;
        for _ in 0..4 {
            if let ControlMessage::HostNotice { text } = &auth_res {
                tracing::info!("host auth status: {text}");
                let next_timeout = if text == "waiting_host_manual_approval" {
                    Duration::from_secs(35)
                } else {
                    VIEWER_HANDSHAKE_STEP_TIMEOUT
                };
                auth_res = tokio::time::timeout(
                    next_timeout,
                    read_control_msg_bounded(&mut ctrl_rx, MAX_PREAUTH_FRAME_LEN),
                )
                    .await
                    .map_err(|_| anyhow::anyhow!("timed out waiting for host AuthResult"))??;
            } else {
                break;
            }
        }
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
                if trusted_verifier.is_some() {
                    // Trusted Ed25519 challenge-response already verified TLS peer + signature.
                } else if let Some((temp_v, unatt_v)) = dual_verifiers {
                    let temp_ok = temp_v.verify_host_mac(&server_confirm_mac).is_ok();
                    let unatt_ok = unatt_v
                        .map(|v| v.verify_host_mac(&server_confirm_mac).is_ok())
                        .unwrap_or(false);
                    if !temp_ok && !unatt_ok {
                        anyhow::bail!("host confirmation MAC verification failed");
                    }
                } else if let Some(verifier) = legacy_verifier {
                    let _audit_key = verifier
                        .verify_host_mac(&server_confirm_mac)
                        .context("host confirmation MAC verification failed")?;
                }

                if let Some(rec) = cache_candidate {
                    self.peer_store.remember(rec);
                }

                // Open dedicated highest-priority unidirectional stream (`i32::MAX` > control `100`
                // > bulk file/clipboard/video `0`) so QUIC always schedules keyboard/mouse first.
                let input_tx = conn.open_uni().await?;
                let _ = input_tx.set_priority(i32::MAX);

                Ok(ViewerSession {
                    conn,
                    ctrl_tx,
                    ctrl_rx,
                    input_tx,
                    granted_caps,
                    desktop_width,
                    desktop_height,
                    monitor_count,
                    relay_forced: force_relay_only,
                    nat_summary,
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
        self.accept_host_session_with_auth(
            active_passcode,
            None,
            None,
            desktop_width,
            desktop_height,
            monitor_count,
        )
        .await
    }

    /// Accepts and authenticates an incoming Viewer using trusted Ed25519 whitelist, dual SPAKE2+,
    /// or legacy single-SPAKE2+.
    pub async fn accept_host_session_with_auth(
        &self,
        active_passcode: Arc<RwLock<String>>,
        unattended_passcode: Option<Arc<RwLock<Option<String>>>>,
        trusted_peers: Option<Arc<TrustedPeerStore>>,
        desktop_width: u32,
        desktop_height: u32,
        monitor_count: u8,
    ) -> anyhow::Result<Option<HostSession>> {
        self.accept_host_session_with_policy(
            active_passcode,
            unattended_passcode,
            trusted_peers,
            None,
            desktop_width,
            desktop_height,
            monitor_count,
        )
        .await
    }

    /// Accepts the next raw incoming QUIC connection without waiting for its handshake/PAKE
    /// completion so callers can spawn concurrent [`Self::authenticate_incoming_host_session`]
    /// tasks and eliminate head-of-line blocking on reconnects.
    pub async fn accept_incoming_conn(&self) -> Option<IncomingHostConn> {
        self.endpoint.accept().await.map(IncomingHostConn)
    }

    /// Completes QUIC handshake, protocol `Hello`, Ed25519 / SPAKE2+ authentication, and optional
    /// Host manual approval for an [`IncomingHostConn`] with strict per-step timeouts.
    #[allow(clippy::too_many_arguments)]
    pub async fn authenticate_incoming_host_session(
        &self,
        incoming: IncomingHostConn,
        active_passcode: Arc<RwLock<String>>,
        unattended_passcode: Option<Arc<RwLock<Option<String>>>>,
        trusted_peers: Option<Arc<TrustedPeerStore>>,
        manual_approval: Option<ManualApprovalHandler>,
        desktop_width: u32,
        desktop_height: u32,
        monitor_count: u8,
    ) -> anyhow::Result<HostSession> {
        let conn = tokio::time::timeout(HOST_HANDSHAKE_STEP_TIMEOUT, incoming.0)
            .await
            .map_err(|_| anyhow::anyhow!("incoming QUIC handshake timed out"))?
            .context("incoming QUIC handshake failed")?;
        let _remote_transport_pubkey: [u8; 32] = *conn.remote_id().as_bytes();

        let (mut ctrl_tx, mut ctrl_rx) =
            match tokio::time::timeout(HOST_HANDSHAKE_STEP_TIMEOUT, conn.accept_bi()).await {
                Ok(Ok(streams)) => streams,
                Ok(Err(err)) => {
                    conn.close(2u32.into(), b"accept_bi error");
                    return Err(err.into());
                }
                Err(_) => {
                    conn.close(2u32.into(), b"accept_bi timeout");
                    anyhow::bail!("incoming BiStream #0 timed out");
                }
            };
        let _ = ctrl_tx.set_priority(100);
        let rl_key = conn_rate_limit_key(&conn);
        let rate_check = self
            .auth_rate_limiter
            .lock()
            .check_allowed(&rl_key, Instant::now());
        if let Err(wait_rem) = rate_check {
            send_auth_rejection_and_flush(
                &conn,
                &mut ctrl_tx,
                &format!(
                    "too many failed authentication attempts; retry in {}s",
                    wait_rem.as_secs().max(1)
                ),
            )
            .await;
            anyhow::bail!("rate-limited incoming auth from {rl_key} ({wait_rem:?} remaining)");
        }
        let hello = match tokio::time::timeout(
            HOST_HANDSHAKE_STEP_TIMEOUT,
            read_control_msg_bounded(&mut ctrl_rx, MAX_PREAUTH_FRAME_LEN),
        )
        .await
        {
            Ok(Ok(msg)) => msg,
            Ok(Err(err)) => {
                conn.close(2u32.into(), b"hello read error");
                return Err(err);
            }
            Err(_) => {
                conn.close(2u32.into(), b"hello timeout");
                anyhow::bail!("timed out waiting for viewer Hello on BiStream #0");
            }
        };

        let (viewer_endpoint_id, short_code, requested_caps) = match hello {
            ControlMessage::Hello {
                protocol_version,
                viewer_endpoint_id,
                short_code,
                requested_caps,
            } => {
                // Allow Viewers to bind an ephemeral QUIC transport key (eliminating relay slot
                // collisions with local Host / stale Viewers) while authenticating `viewer_endpoint_id`
                // cryptographically via `TrustedAuthChallenge` Ed25519 signature or `SPAKE2+` MAC.
                if protocol_version != PROTOCOL_VERSION {
                    send_auth_rejection_and_flush(
                        &conn,
                        &mut ctrl_tx,
                        "protocol version or TLS identity mismatch",
                    )
                    .await;
                    anyhow::bail!("viewer protocol version mismatch");
                }
                if !short_code.trim().is_empty()
                    && normalize_short_code(&short_code).ok().as_deref()
                        != Some(self.identity.short_code())
                {
                    send_auth_rejection_and_flush(&conn, &mut ctrl_tx, "target short code mismatch")
                        .await;
                    anyhow::bail!("viewer Hello short_code does not match host identity");
                }
                (viewer_endpoint_id, short_code, requested_caps)
            }
            _ => {
                conn.close(2u32.into(), b"unexpected hello");
                anyhow::bail!("expected Hello message on BiStream #0");
            }
        };

        let supports_m2_auth = (requested_caps & CAP_TRUSTED_AUTH) != 0;
        let is_trusted = supports_m2_auth
            && trusted_peers
                .as_ref()
                .is_some_and(|store| store.is_trusted_bytes(&viewer_endpoint_id));

        if is_trusted {
            return self
                .complete_trusted_host_auth(
                    conn,
                    ctrl_tx,
                    ctrl_rx,
                    viewer_endpoint_id,
                    short_code,
                    requested_caps,
                    manual_approval,
                    desktop_width,
                    desktop_height,
                    monitor_count,
                    &rl_key,
                )
                .await;
        }

        let pass_snapshot = active_passcode.read().clone();
        let unatt_snapshot = unattended_passcode
            .as_ref()
            .and_then(|u| u.read().clone())
            .filter(|s| !s.trim().is_empty());

        if supports_m2_auth && unatt_snapshot.is_some() {
            return self
                .complete_dual_pake_host_auth(
                    conn,
                    ctrl_tx,
                    ctrl_rx,
                    viewer_endpoint_id,
                    short_code,
                    requested_caps,
                    &pass_snapshot,
                    unatt_snapshot.as_deref().unwrap_or_default(),
                    manual_approval,
                    desktop_width,
                    desktop_height,
                    monitor_count,
                    &rl_key,
                    &active_passcode,
                )
                .await;
        }

        let host_pake = HostPakeHandshake::start_challenge(
            &pass_snapshot,
            &viewer_endpoint_id,
            &self.identity.public_bytes(),
            &short_code,
        )?;

        if let Err(err) = tokio::time::timeout(
            HOST_HANDSHAKE_STEP_TIMEOUT,
            write_control_msg(
                &mut ctrl_tx,
                &ControlMessage::Spake2Challenge {
                    host_endpoint_id: self.identity.public_bytes(),
                    pake_msg_b: host_pake.outbound_msg_b.clone(),
                },
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timed out sending Spake2Challenge"))
        .and_then(|r| r)
        {
            conn.close(2u32.into(), b"challenge timeout");
            return Err(err);
        }

        let resp = match tokio::time::timeout(
            HOST_HANDSHAKE_STEP_TIMEOUT,
            read_control_msg_bounded(&mut ctrl_rx, MAX_PREAUTH_FRAME_LEN),
        )
        .await
        {
            Ok(Ok(msg)) => msg,
            Ok(Err(err)) => {
                conn.close(2u32.into(), b"pake read error");
                return Err(err);
            }
            Err(_) => {
                conn.close(2u32.into(), b"pake timeout");
                anyhow::bail!("timed out waiting for Spake2Response from viewer");
            }
        };
        let (pake_msg_a, client_confirm_mac) = match resp {
            ControlMessage::Spake2Response {
                pake_msg_a,
                client_confirm_mac,
            } => (pake_msg_a, client_confirm_mac),
            _ => {
                conn.close(2u32.into(), b"unexpected pake");
                anyhow::bail!("expected Spake2Response from viewer");
            }
        };

        match host_pake.verify_viewer_response(&pake_msg_a, &client_confirm_mac) {
            Ok((server_confirm_mac, _audit_key)) => {
                self.auth_rate_limiter.lock().record_success(&rl_key);
                await_manual_host_approval(
                    &conn,
                    &mut ctrl_tx,
                    &manual_approval,
                    viewer_endpoint_id,
                    requested_caps,
                    false,
                )
                .await?;
                let granted_caps = requested_caps
                    & (CAP_DEFAULT_INTERACTIVE
                        | CAP_TRUSTED_AUTH
                        | CAP_VIRTUAL_DISPLAY
                        | CAP_CODEC_NEGOTIATION
                        | CAP_CLIPBOARD_MEDIA
                        | CAP_CURSOR_SHAPE_RESYNC
                        | CAP_YUV444_NEGOTIATION
                        | CAP_VIEWER_HW_YUV444_DEC
                        | CAP_P2P_UDP_PUNCH
                        | CAP_AUDIO_CONTROL
                        | CAP_DRAG_DROP_FILES
                        | CAP_MANUAL_APPROVAL_NOTICE
                        | CAP_REMOTE_TERMINAL
                        | CAP_PRIVACY_SCREEN
                        | CAP_VIEW_ONLY_CONTROL
                        | CAP_FILE_RESUME
                        | CAP_INTRA_REFRESH
                        | CAP_AV1_CODEC
                        | CAP_VIDEO_PAUSE
                        | CAP_CLIPBOARD_LAZY
                        | CAP_VIDEO_PIPELINE_WATCHDOG
                        | CAP_VIDEO_PIPELINE_WATCHDOG_V2)
                    | grant_media_path_v2_if_requested(requested_caps);
                if let Err(err) = tokio::time::timeout(
                    HOST_HANDSHAKE_STEP_TIMEOUT,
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
                    ),
                )
                .await
                .map_err(|_| anyhow::anyhow!("timed out sending AuthResult"))
                .and_then(|r| r)
                {
                    conn.close(2u32.into(), b"auth result timeout");
                    return Err(err);
                }

                let viewer_id =
                    EndpointId::from_bytes(&viewer_endpoint_id).unwrap_or_else(|_| conn.remote_id());
                Ok(HostSession {
                    conn,
                    ctrl_tx,
                    ctrl_rx,
                    viewer_id,
                    granted_caps,
                    configured_relay_url: self.configured_relay_url(),
                    local_endpoint: self.endpoint.clone(),
                })
            }
            Err(err) => {
                let (_fails, should_rotate) = self
                    .auth_rate_limiter
                    .lock()
                    .record_failure(&rl_key, Instant::now());
                if should_rotate {
                    rotate_temp_passcode_if_6digit(&active_passcode);
                }
                send_auth_rejection_and_flush(
                    &conn,
                    &mut ctrl_tx,
                    AUTH_REJECT_INVALID_PASSCODE,
                )
                .await;
                Err(err.into())
            }
        }
    }

    /// Accepts and authenticates an incoming Viewer using trusted Ed25519 whitelist, dual SPAKE2+,
    /// or legacy single-SPAKE2+, optionally gating session acceptance on an explicit Host-side
    /// secondary manual confirmation prompt (`manual_approval`) after cryptographic verification.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_host_session_with_policy(
        &self,
        active_passcode: Arc<RwLock<String>>,
        unattended_passcode: Option<Arc<RwLock<Option<String>>>>,
        trusted_peers: Option<Arc<TrustedPeerStore>>,
        manual_approval: Option<ManualApprovalHandler>,
        desktop_width: u32,
        desktop_height: u32,
        monitor_count: u8,
    ) -> anyhow::Result<Option<HostSession>> {
        let Some(incoming) = self.accept_incoming_conn().await else {
            return Ok(None);
        };
        self.authenticate_incoming_host_session(
            incoming,
            active_passcode,
            unattended_passcode,
            trusted_peers,
            manual_approval,
            desktop_width,
            desktop_height,
            monitor_count,
        )
        .await
        .map(Some)
    }
    #[allow(clippy::too_many_arguments)]
    async fn complete_trusted_host_auth(
        &self,
        conn: Connection,
        mut ctrl_tx: SendStream,
        mut ctrl_rx: RecvStream,
        viewer_endpoint_id: [u8; 32],
        short_code: String,
        requested_caps: u32,
        manual_approval: Option<ManualApprovalHandler>,
        desktop_width: u32,
        desktop_height: u32,
        monitor_count: u8,
        rl_key: &str,
    ) -> anyhow::Result<HostSession> {
        let nonce = generate_auth_nonce();
        if let Err(err) = tokio::time::timeout(
            HOST_HANDSHAKE_STEP_TIMEOUT,
            write_control_msg(
                &mut ctrl_tx,
                &ControlMessage::TrustedAuthChallenge {
                    host_endpoint_id: self.identity.public_bytes(),
                    nonce,
                },
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timed out sending TrustedAuthChallenge"))
        .and_then(|r| r)
        {
            conn.close(2u32.into(), b"trusted challenge timeout");
            return Err(err);
        }
        let resp = match tokio::time::timeout(
            HOST_HANDSHAKE_STEP_TIMEOUT,
            read_control_msg_bounded(&mut ctrl_rx, MAX_PREAUTH_FRAME_LEN),
        )
        .await
        {
            Ok(Ok(msg)) => msg,
            Ok(Err(err)) => {
                conn.close(2u32.into(), b"trusted read error");
                return Err(err);
            }
            Err(_) => {
                conn.close(2u32.into(), b"trusted auth timeout");
                anyhow::bail!("timed out waiting for TrustedAuthResponse from viewer");
            }
        };
        let signature = match resp {
            ControlMessage::TrustedAuthResponse { signature } => signature,
            _ => {
                conn.close(2u32.into(), b"unexpected trusted auth");
                anyhow::bail!("expected TrustedAuthResponse from trusted viewer");
            }
        };
        match verify_trusted_auth_response(
            &viewer_endpoint_id,
            &self.identity.public_bytes(),
            &short_code,
            &nonce,
            &signature,
        ) {
            Ok(()) => {
                self.auth_rate_limiter.lock().record_success(rl_key);
                await_manual_host_approval(
                    &conn,
                    &mut ctrl_tx,
                    &manual_approval,
                    viewer_endpoint_id,
                    requested_caps,
                    true,
                )
                .await?;
                let granted_caps = requested_caps
                    & (CAP_DEFAULT_INTERACTIVE
                        | CAP_TRUSTED_AUTH
                        | CAP_VIRTUAL_DISPLAY
                        | CAP_CODEC_NEGOTIATION
                        | CAP_CLIPBOARD_MEDIA
                        | CAP_CURSOR_SHAPE_RESYNC
                        | CAP_YUV444_NEGOTIATION
                        | CAP_VIEWER_HW_YUV444_DEC
                        | CAP_P2P_UDP_PUNCH
                        | CAP_AUDIO_CONTROL
                        | CAP_DRAG_DROP_FILES
                        | CAP_MANUAL_APPROVAL_NOTICE
                        | CAP_REMOTE_TERMINAL
                        | CAP_PRIVACY_SCREEN
                        | CAP_VIEW_ONLY_CONTROL
                        | CAP_FILE_RESUME
                        | CAP_INTRA_REFRESH
                        | CAP_AV1_CODEC
                        | CAP_VIDEO_PAUSE
                        | CAP_CLIPBOARD_LAZY
                        | CAP_VIDEO_PIPELINE_WATCHDOG
                        | CAP_VIDEO_PIPELINE_WATCHDOG_V2)
                    | grant_media_path_v2_if_requested(requested_caps);
                write_control_msg(
                    &mut ctrl_tx,
                    &ControlMessage::AuthResult {
                        accepted: true,
                        server_confirm_mac: [0u8; 32],
                        granted_caps,
                        desktop_width,
                        desktop_height,
                        monitor_count,
                        reason: None,
                    },
                )
                .await?;
                let viewer_id =
                    EndpointId::from_bytes(&viewer_endpoint_id).unwrap_or_else(|_| conn.remote_id());
                Ok(HostSession {
                    conn,
                    ctrl_tx,
                    ctrl_rx,
                    viewer_id,
                    granted_caps,
                    configured_relay_url: self.configured_relay_url(),
                    local_endpoint: self.endpoint.clone(),
                })
            }
            Err(err) => {
                let _ = self
                    .auth_rate_limiter
                    .lock()
                    .record_failure(rl_key, Instant::now());
                send_auth_rejection_and_flush(
                    &conn,
                    &mut ctrl_tx,
                    "trusted device signature verification failed",
                )
                .await;
                Err(err.into())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_dual_pake_host_auth(
        &self,
        conn: Connection,
        mut ctrl_tx: SendStream,
        mut ctrl_rx: RecvStream,
        viewer_endpoint_id: [u8; 32],
        short_code: String,
        requested_caps: u32,
        temp_pass: &str,
        unatt_pass: &str,
        manual_approval: Option<ManualApprovalHandler>,
        desktop_width: u32,
        desktop_height: u32,
        monitor_count: u8,
        rl_key: &str,
        active_passcode: &Arc<RwLock<String>>,
    ) -> anyhow::Result<HostSession> {
        let temp_pake = HostPakeHandshake::start_challenge(
            temp_pass,
            &viewer_endpoint_id,
            &self.identity.public_bytes(),
            &short_code,
        )?;
        let unatt_pake = HostPakeHandshake::start_challenge(
            unatt_pass,
            &viewer_endpoint_id,
            &self.identity.public_bytes(),
            &short_code,
        )?;
        if let Err(err) = tokio::time::timeout(
            HOST_HANDSHAKE_STEP_TIMEOUT,
            write_control_msg(
                &mut ctrl_tx,
                &ControlMessage::DualPakeChallenge {
                    host_endpoint_id: self.identity.public_bytes(),
                    temp_msg_b: temp_pake.outbound_msg_b.clone(),
                    unattended_msg_b: Some(unatt_pake.outbound_msg_b.clone()),
                },
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timed out sending DualPakeChallenge"))
        .and_then(|r| r)
        {
            conn.close(2u32.into(), b"dual pake challenge timeout");
            return Err(err);
        }
        let resp = match tokio::time::timeout(
            HOST_HANDSHAKE_STEP_TIMEOUT,
            read_control_msg_bounded(&mut ctrl_rx, MAX_PREAUTH_FRAME_LEN),
        )
        .await
        {
            Ok(Ok(msg)) => msg,
            Ok(Err(err)) => {
                conn.close(2u32.into(), b"dual pake read error");
                return Err(err);
            }
            Err(_) => {
                conn.close(2u32.into(), b"dual pake timeout");
                anyhow::bail!("timed out waiting for DualPakeResponse from viewer");
            }
        };
        let (temp_msg_a, temp_mac, unatt_msg_a, unatt_mac) = match resp {
            ControlMessage::DualPakeResponse {
                temp_msg_a,
                temp_confirm_mac,
                unattended_msg_a,
                unattended_confirm_mac,
            } => (
                temp_msg_a,
                temp_confirm_mac,
                unattended_msg_a,
                unattended_confirm_mac,
            ),
            _ => {
                conn.close(2u32.into(), b"unexpected dual pake");
                anyhow::bail!("expected DualPakeResponse from viewer");
            }
        };
        let temp_res = temp_pake.verify_viewer_response(&temp_msg_a, &temp_mac);
        let unatt_res = match (unatt_msg_a, unatt_mac) {
            (Some(ma), Some(mac)) => Some(unatt_pake.verify_viewer_response(&ma, &mac)),
            _ => None,
        };
        let server_confirm_mac = match (temp_res, unatt_res) {
            (Ok((mac, _)), _) | (_, Some(Ok((mac, _)))) => Some(mac),
            _ => None,
        };
        if let Some(server_confirm_mac) = server_confirm_mac {
            self.auth_rate_limiter.lock().record_success(rl_key);
            await_manual_host_approval(
                &conn,
                &mut ctrl_tx,
                &manual_approval,
                viewer_endpoint_id,
                requested_caps,
                false,
            )
            .await?;
            let granted_caps = requested_caps
                & (CAP_DEFAULT_INTERACTIVE
                    | CAP_TRUSTED_AUTH
                    | CAP_VIRTUAL_DISPLAY
                    | CAP_CODEC_NEGOTIATION
                    | CAP_CLIPBOARD_MEDIA
                    | CAP_CURSOR_SHAPE_RESYNC
                    | CAP_YUV444_NEGOTIATION
                    | CAP_VIEWER_HW_YUV444_DEC
                    | CAP_P2P_UDP_PUNCH
                    | CAP_AUDIO_CONTROL
                    | CAP_DRAG_DROP_FILES
                    | CAP_MANUAL_APPROVAL_NOTICE
                    | CAP_REMOTE_TERMINAL
                    | CAP_PRIVACY_SCREEN
                    | CAP_VIEW_ONLY_CONTROL
                    | CAP_FILE_RESUME
                    | CAP_INTRA_REFRESH
                    | CAP_AV1_CODEC
                    | CAP_VIDEO_PAUSE
                    | CAP_CLIPBOARD_LAZY
                    | CAP_VIDEO_PIPELINE_WATCHDOG
                    | CAP_VIDEO_PIPELINE_WATCHDOG_V2)
                | grant_media_path_v2_if_requested(requested_caps);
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
            let viewer_id =
                EndpointId::from_bytes(&viewer_endpoint_id).unwrap_or_else(|_| conn.remote_id());
            Ok(HostSession {
                conn,
                ctrl_tx,
                ctrl_rx,
                viewer_id,
                granted_caps,
                configured_relay_url: self.configured_relay_url(),
                local_endpoint: self.endpoint.clone(),
            })
        } else {
            let (_fails, should_rotate) = self
                .auth_rate_limiter
                .lock()
                .record_failure(rl_key, Instant::now());
            if should_rotate {
                rotate_temp_passcode_if_6digit(active_passcode);
            }
            send_auth_rejection_and_flush(
                &conn,
                &mut ctrl_tx,
                AUTH_REJECT_INVALID_DUAL_PASSCODE,
            )
            .await;
            anyhow::bail!("dual SPAKE2+ verification failed");
        }
    }
}

/// Metadata passed to a Host-side manual secondary-confirmation prompt after cryptographic
/// authentication (public-key whitelist or SPAKE2+ password) has already succeeded.
#[derive(Debug, Clone)]
pub struct IncomingApprovalRequest {
    pub viewer_endpoint_id: [u8; 32],
    pub viewer_short_code: String,
    pub via_trusted_whitelist: bool,
}

/// Outcome of Host-side manual secondary confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualApprovalDecision {
    Approved,
    Declined,
    TimedOut,
}

pub type ManualApprovalFuture =
    Pin<Box<dyn Future<Output = ManualApprovalDecision> + Send + 'static>>;
pub type ManualApprovalHandler =
    Arc<dyn Fn(IncomingApprovalRequest) -> ManualApprovalFuture + Send + Sync + 'static>;

async fn await_manual_host_approval(
    conn: &Connection,
    ctrl_tx: &mut SendStream,
    handler: &Option<ManualApprovalHandler>,
    viewer_endpoint_id: [u8; 32],
    requested_caps: u32,
    via_trusted_whitelist: bool,
) -> anyhow::Result<()> {
    let Some(ref h) = handler else {
        return Ok(());
    };
    let viewer_short_code = derive_short_code_from_pubkey(&viewer_endpoint_id, 0);
    let mut fut = h(IncomingApprovalRequest {
        viewer_endpoint_id,
        viewer_short_code,
        via_trusted_whitelist,
    });
    // Fast-path: if the handler resolves immediately (e.g. secondary confirmation currently off),
    // skip sending `waiting_host_manual_approval` completely.
    let decision = match tokio::time::timeout(Duration::from_millis(15), &mut fut).await {
        Ok(d) => d,
        Err(_) => {
            if (requested_caps & CAP_MANUAL_APPROVAL_NOTICE) != 0 {
                let _ = write_control_msg(
                    ctrl_tx,
                    &ControlMessage::HostNotice {
                        text: "waiting_host_manual_approval".into(),
                    },
                )
                .await;
            }
            tokio::time::timeout(Duration::from_secs(32), fut)
                .await
                .unwrap_or(ManualApprovalDecision::TimedOut)
        }
    };

    match decision {
        ManualApprovalDecision::Approved => Ok(()),
        ManualApprovalDecision::Declined => {
            send_auth_rejection_and_flush(conn, ctrl_tx, AUTH_REJECT_MANUAL_DECLINED).await;
            anyhow::bail!("manual approval declined by host");
        }
        ManualApprovalDecision::TimedOut => {
            send_auth_rejection_and_flush(conn, ctrl_tx, AUTH_REJECT_MANUAL_TIMEOUT).await;
            anyhow::bail!("manual approval timed out on host");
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
    /// Internet traffic is routed through a custom relay by policy (no hole punching attempted).
    pub relay_forced: bool,
    /// Public IPv4/IPv6 candidates known for each side, for the "still on relay" HUD hint.
    pub nat_summary: String,
    _keepalive_endpoint: Endpoint,
}

impl ViewerSession {
    /// Returns all currently active local IPv4/IPv6 interface IPs observed on this endpoint
    /// (wired LAN, Wi-Fi, Tailscale/WireGuard VPN, and global unicast IPv6).
    pub fn local_interface_ips(&self) -> Vec<IpAddr> {
        self._keepalive_endpoint
            .addr()
            .ip_addrs()
            .map(SocketAddr::ip)
            .collect()
    }

    /// Clones the underlying QUIC [`Endpoint`] handle so callers can close it cleanly on teardown.
    pub fn endpoint_handle(&self) -> Endpoint {
        self._keepalive_endpoint.clone()
    }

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
        parse_incoming_datagram(raw)
    }
}

pub struct HostSession {
    pub conn: Connection,
    pub ctrl_tx: SendStream,
    pub ctrl_rx: RecvStream,
    pub viewer_id: EndpointId,
    pub granted_caps: u32,
    /// Configured Home-Relay URL on `AetherNode` (fallback when `active_relay_url` is momentarily
    /// hidden behind a cached 60s `RemoteStateActor` IP path on fast reconnect).
    pub configured_relay_url: Option<String>,
    local_endpoint: Endpoint,
}

impl HostSession {
    /// Returns all currently active local IPv4/IPv6 interface IPs observed on this endpoint.
    pub fn local_interface_ips(&self) -> Vec<IpAddr> {
        self.local_endpoint
            .addr()
            .ip_addrs()
            .map(SocketAddr::ip)
            .collect()
    }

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

/// Sends peripheral input over two non-blocking paths:
/// 1. **Primary real-time path (QUIC Datagram)**: Every `MouseMove`, `MouseWheel`, `MouseButton`,
///    and `KeyScanCode` is immediately sent as an unreliable QUIC datagram (zero head-of-line
///    blocking), with a 2nd redundant datagram emitted 12ms later for button/key edges.
/// 2. **Reliable backup path (Decoupled QUIC UniStream)**: Frames are queued onto a background
///    writer bounded by a strict `250ms` write timeout. If the stream ever stalls (flow-control
///    credit exhaustion, NAT rebind, or path migration), it immediately calls `reset()` to free
///    send-window bytes and opens a fresh `UniStream` without ever blocking the caller.
pub struct DualPathInputSender {
    conn: Connection,
    udp_fastpath: SharedUdpFastPath,
    loss_permille: Arc<AtomicU32>,
    stream_tx: tokio::sync::mpsc::Sender<Bytes>,
    retry_tx: tokio::sync::mpsc::Sender<Bytes>,
    /// Shared with [`FastMoveSender`] so datagrams from the UI thread and from this task draw from
    /// one monotonic sequence space (the Host de-duplicates and orders by `seq`).
    next_seq: Arc<AtomicU32>,
    last_edge_seq: u32,
    stream_task: tokio::task::JoinHandle<()>,
    retry_task: tokio::task::JoinHandle<()>,
}

/// Allocates the next input sequence number; `0` is reserved for legacy unsequenced frames.
fn alloc_input_seq(counter: &AtomicU32) -> u32 {
    loop {
        let seq = counter.fetch_add(1, Ordering::Relaxed);
        if seq != 0 {
            return seq;
        }
    }
}

/// Packs an absolute mouse position into one atomic word (`x << 16 | y`).
fn pack_pos(norm_x: u16, norm_y: u16) -> u32 {
    (u32::from(norm_x) << 16) | u32::from(norm_y)
}

/// Marker for "no position yet" (a real position fits in 32 bits, so it can never collide).
const NO_POS: u64 = u64::MAX;

fn unpack_pos(packed: u32) -> (u16, u16) {
    ((packed >> 16) as u16, (packed & 0xFFFF) as u16)
}

/// Lock-free, clonable handle that sends absolute mouse moves as latest-wins datagrams directly
/// from the caller's thread (the UI thread), without any channel, task wake-up or timer hop.
///
/// A datagram can be lost and mouse moves are not retransmitted, so the handle also records the
/// newest position; [`DualPathInputSender`]'s owner polls [`FastMoveSender::take_unsettled`] and
/// re-sends the final resting position over the reliable path once the pointer has stopped.
/// Minimum interval (~333 Hz) between outgoing fast-path UDP mouse-move datagrams so 1000 Hz
/// gaming mice never flood Relay sockets while keeping high-DPI 4K cursor motion silky smooth.
const FAST_MOVE_MIN_INTERVAL_US: u64 = 3_000;

#[derive(Clone)]
pub struct FastMoveSender {
    conn: Connection,
    udp_fastpath: SharedUdpFastPath,
    next_seq: Arc<AtomicU32>,
    /// Newest position, or [`NO_POS`] before the first move.
    latest: Arc<AtomicU64>,
    /// Microseconds since `epoch` of the newest move.
    last_move_us: Arc<AtomicU64>,
    /// Microseconds since `epoch` of the most recent transmitted UDP move datagram.
    last_sent_us: Arc<AtomicU64>,
    /// Newest position transmitted as a fast UDP datagram ([`NO_POS`] = none yet).
    sent_fast: Arc<AtomicU64>,
    /// Newest position already confirmed through the reliable path ([`NO_POS`] = none yet).
    settled: Arc<AtomicU64>,
    /// Event-driven wakeup signaled whenever [`Self::send_move`] records a new pointer position,
    /// allowing the settle task to sleep with zero periodic timer wakeups while the cursor is idle.
    move_notify: Arc<tokio::sync::Notify>,
    epoch: Instant,
}

impl FastMoveSender {
    /// Records the latest pointer position and transmits a latest-wins datagram at up to ~154 Hz.
    /// Never blocks and never awaits.
    pub fn send_move(&self, norm_x: u16, norm_y: u16) {
        let packed = u64::from(pack_pos(norm_x, norm_y));
        self.latest.store(packed, Ordering::Relaxed);
        // Any new move invalidates the previous settle, even if the pointer returns to that spot.
        self.settled.store(NO_POS, Ordering::Relaxed);
        let now_us = self.epoch.elapsed().as_micros() as u64;
        self.last_move_us.store(now_us, Ordering::Relaxed);
        self.move_notify.notify_one();
        let prev_sent = self.last_sent_us.load(Ordering::Relaxed);
        if prev_sent != 0 && now_us.saturating_sub(prev_sent) < FAST_MOVE_MIN_INTERVAL_US {
            return;
        }
        self.last_sent_us.store(now_us, Ordering::Relaxed);
        self.sent_fast.store(packed, Ordering::Relaxed);
        let frame = SequencedInputFrame {
            seq: alloc_input_seq(&self.next_seq),
            prev_edge_seq: 0,
            event: InputEvent::MouseMove { norm_x, norm_y },
        };
        if let Ok(dgram) = frame.encode_urgent_datagram() {
            send_datagram_prefer_fastpath(&self.udp_fastpath, &self.conn, dgram);
        }
    }

    /// Immediately flushes any rate-limited trailing move as a fast datagram (called right before
    /// button/key/wheel edges and on the 8 ms settle timer so clicks always land on exact pixels).
    pub fn flush_pending_fast(&self) {
        let latest = self.latest.load(Ordering::Relaxed);
        if latest == NO_POS || self.sent_fast.load(Ordering::Relaxed) == latest {
            return;
        }
        let now_us = self.epoch.elapsed().as_micros() as u64;
        self.last_sent_us.store(now_us, Ordering::Relaxed);
        self.sent_fast.store(latest, Ordering::Relaxed);
        let (norm_x, norm_y) = unpack_pos(latest as u32);
        let frame = SequencedInputFrame {
            seq: alloc_input_seq(&self.next_seq),
            prev_edge_seq: 0,
            event: InputEvent::MouseMove { norm_x, norm_y },
        };
        if let Ok(dgram) = frame.encode_urgent_datagram() {
            send_datagram_prefer_fastpath(&self.udp_fastpath, &self.conn, dgram);
        }
    }

    /// Returns the resting position that still has to be re-sent reliably, once the pointer has
    /// been still for at least `quiet`. Marks it as settled so it is returned only once.
    pub fn take_unsettled(&self, quiet: Duration) -> Option<(u16, u16)> {
        let latest = self.latest.load(Ordering::Relaxed);
        if latest == NO_POS || self.settled.load(Ordering::Relaxed) == latest {
            return None;
        }
        let since_move = self
            .epoch
            .elapsed()
            .as_micros()
            .saturating_sub(u128::from(self.last_move_us.load(Ordering::Relaxed)));
        if since_move < quiet.as_micros() {
            return None;
        }
        self.sent_fast.store(latest, Ordering::Relaxed);
        self.settled.store(latest, Ordering::Relaxed);
        Some(unpack_pos(latest as u32))
    }

    /// Returns `true` when there is a trailing rate-limited fast move or unsettled resting position
    /// still waiting to be flushed. When `false`, the input settle task needs zero periodic ticks.
    pub fn has_pending_work(&self) -> bool {
        let latest = self.latest.load(Ordering::Relaxed);
        latest != NO_POS
            && (self.sent_fast.load(Ordering::Relaxed) != latest
                || self.settled.load(Ordering::Relaxed) != latest)
    }

    /// Completes when [`Self::send_move`] records a new pointer position.
    pub async fn wait_for_move(&self) {
        self.move_notify.notified().await;
    }
}

impl DualPathInputSender {
    pub fn new(conn: Connection, stream: SendStream) -> Self {
        Self::with_udp_fastpath(conn, stream, new_shared_udp_fastpath())
    }

    pub fn with_udp_fastpath(
        conn: Connection,
        stream: SendStream,
        udp_fastpath: SharedUdpFastPath,
    ) -> Self {
        Self::with_udp_fastpath_and_loss(conn, stream, udp_fastpath, Arc::new(AtomicU32::new(0)))
    }

    pub fn with_udp_fastpath_and_loss(
        conn: Connection,
        stream: SendStream,
        udp_fastpath: SharedUdpFastPath,
        loss_permille: Arc<AtomicU32>,
    ) -> Self {
        const STREAM_QUEUE_CAP: usize = 256;
        const STREAM_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
        const STREAM_REOPEN_TIMEOUT: Duration = Duration::from_millis(500);
        const EDGE_RETRY_DELAY_1: Duration = Duration::from_millis(10);
        const EDGE_RETRY_DELAY_2: Duration = Duration::from_millis(16);

        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel::<Bytes>(STREAM_QUEUE_CAP);
        let (retry_tx, mut retry_rx) = tokio::sync::mpsc::channel::<Bytes>(64);

        let conn_stream = conn.clone();
        let stream_task = tokio::spawn(async move {
            let mut current: Option<SendStream> = Some(stream);
            while let Some(framed) = stream_rx.recv().await {
                if conn_stream.close_reason().is_some() {
                    break;
                }
                if current.is_none() {
                    match tokio::time::timeout(STREAM_REOPEN_TIMEOUT, conn_stream.open_uni()).await
                    {
                        Ok(Ok(s)) => {
                            let _ = s.set_priority(i32::MAX);
                            current = Some(s);
                        }
                        _ => continue,
                    }
                }
                let ok = if let Some(ref mut s) = current {
                    matches!(
                        tokio::time::timeout(STREAM_WRITE_TIMEOUT, s.write_all(&framed)).await,
                        Ok(Ok(()))
                    )
                } else {
                    false
                };
                if !ok {
                    if let Some(mut dead) = current.take() {
                        let _ = dead.reset(1u32.into());
                    }
                    if conn_stream.close_reason().is_some() {
                        break;
                    }
                    tracing::warn!("input UniStream stalled or closed; resetting and reopening");
                    if let Ok(Ok(mut replacement)) =
                        tokio::time::timeout(STREAM_REOPEN_TIMEOUT, conn_stream.open_uni()).await
                    {
                        let _ = replacement.set_priority(i32::MAX);
                        if matches!(
                            tokio::time::timeout(
                                STREAM_WRITE_TIMEOUT,
                                replacement.write_all(&framed),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            current = Some(replacement);
                        } else {
                            let _ = replacement.reset(1u32.into());
                        }
                    }
                }
            }
        });

        let conn_retry = conn.clone();
        let fp_retry = udp_fastpath.clone();
        let loss_retry = loss_permille.clone();
        let retry_task = tokio::spawn(async move {
            // Queue holds `(due_time, dgram, extra_retries_remaining)`: under clean/mild loss we
            // emit 1 spaced retry (+10 ms = 2 copies); under >=12% cross-ISP loss we emit 2 spaced
            // retries (+10 ms & +26 ms = 3 copies -> 2.7% miss rate at 30% loss, zero HoL wait).
            let mut pending: VecDeque<(tokio::time::Instant, Bytes, u8)> =
                VecDeque::with_capacity(32);
            loop {
                if conn_retry.close_reason().is_some() {
                    break;
                }
                if let Some(&(deadline, _, _)) = pending.front() {
                    tokio::select! {
                        maybe_dgram = retry_rx.recv() => {
                            match maybe_dgram {
                                Some(dgram) => {
                                    if pending.len() >= 32 {
                                        pending.pop_front();
                                    }
                                    let extra = if loss_retry.load(Ordering::Relaxed) >= 120 { 1 } else { 0 };
                                    pending.push_back((tokio::time::Instant::now() + EDGE_RETRY_DELAY_1, dgram, extra));
                                }
                                None => break,
                            }
                        }
                        _ = tokio::time::sleep_until(deadline) => {
                            let now = tokio::time::Instant::now();
                            while let Some(&(due, _, _)) = pending.front() {
                                if due <= now {
                                    if let Some((_, dgram, extra)) = pending.pop_front() {
                                        send_datagram_prefer_fastpath(&fp_retry, &conn_retry, dgram.clone());
                                        if extra > 0 && pending.len() < 32 {
                                            pending.push_back((now + EDGE_RETRY_DELAY_2, dgram, extra - 1));
                                        }
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    match retry_rx.recv().await {
                        Some(dgram) => {
                            let extra = if loss_retry.load(Ordering::Relaxed) >= 120 { 1 } else { 0 };
                            pending.push_back((
                                tokio::time::Instant::now() + EDGE_RETRY_DELAY_1,
                                dgram,
                                extra,
                            ));
                        }
                        None => break,
                    }
                }
            }
        });

        Self {
            conn,
            udp_fastpath,
            loss_permille,
            stream_tx,
            retry_tx,
            next_seq: Arc::new(AtomicU32::new(1)),
            last_edge_seq: 0,
            stream_task,
            retry_task,
        }
    }

    /// Updates the live packet loss rate (`0..=1000` permille) driving discrete click/key redundancy.
    pub fn set_loss_permille(&self, loss_permille: u16) {
        self.loss_permille
            .store(u32::from(loss_permille), Ordering::Relaxed);
    }

    /// Creates a handle for UI-thread mouse moves that shares this sender's sequence space.
    pub fn fast_move_sender(&self) -> FastMoveSender {
        FastMoveSender {
            conn: self.conn.clone(),
            udp_fastpath: self.udp_fastpath.clone(),
            next_seq: self.next_seq.clone(),
            latest: Arc::new(AtomicU64::new(NO_POS)),
            last_move_us: Arc::new(AtomicU64::new(0)),
            last_sent_us: Arc::new(AtomicU64::new(0)),
            sent_fast: Arc::new(AtomicU64::new(NO_POS)),
            settled: Arc::new(AtomicU64::new(NO_POS)),
            move_notify: Arc::new(tokio::sync::Notify::new()),
            epoch: Instant::now(),
        }
    }

    pub async fn send(&mut self, event: InputEvent) -> anyhow::Result<()> {
        if self.conn.close_reason().is_some() {
            anyhow::bail!("input connection closed");
        }
        let is_edge = event.is_urgent_edge();
        let is_move = matches!(event, InputEvent::MouseMove { .. });
        let frame = SequencedInputFrame {
            seq: alloc_input_seq(&self.next_seq),
            prev_edge_seq: self.last_edge_seq,
            event,
        };
        if is_edge {
            self.last_edge_seq = frame.seq;
        }

        // 1. Primary path: immediate zero-HoL raw UDP fast-path (when ready) or QUIC datagram
        //    for ALL input events (+ 12ms retry on edges).
        if let Ok(dgram) = frame.encode_urgent_datagram() {
            send_datagram_prefer_fastpath(&self.udp_fastpath, &self.conn, dgram.clone());
            if is_edge {
                let _ = self.retry_tx.try_send(dgram);
            }
        }

        // 2. Backup path: non-blocking enqueue onto timeout-guarded UniStream writer (reserving 64 slots
        //    so high-rate MouseMove bursts can never crowd out clicks, keystrokes, or scroll wheels).
        let framed = frame.encode_stream()?;
        if !is_move || self.stream_tx.capacity() > 64 {
            let _ = self.stream_tx.try_send(framed);
        }
        Ok(())
    }
}

impl Drop for DualPathInputSender {
    fn drop(&mut self) {
        self.stream_task.abort();
        self.retry_task.abort();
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
        if path.is_dir() {
            match send_dropped_files(&conn, std::slice::from_ref(&path), None, None, |sent, total| {
                let pct = if total == 0 { 100 } else { sent * 100 / total };
                if pct != last_pct {
                    last_pct = pct;
                    on_status(format!("Uploading folder {label} {pct}%"));
                }
            })
            .await
            {
                Ok(Some((cnt, _))) => on_status(format!("Sent folder {label} ({cnt} items)")),
                Ok(None) => on_status(format!("Folder {label} is empty")),
                Err(err) => {
                    tracing::warn!("folder upload failed: {err:#}");
                    on_status(format!("Upload of folder {label} failed: {err}"));
                }
            }
            continue;
        }
        let result = match file_transfer_v2::send_file_resumable(&conn, &path, |sent, total, resumed| {
            let pct = if total == 0 { 100 } else { sent * 100 / total };
            if pct != last_pct {
                last_pct = pct;
                if resumed {
                    on_status(format!("Resuming {label} {pct}%"));
                } else {
                    on_status(format!("Uploading {label} {pct}%"));
                }
            }
        })
        .await
        {
            Ok(saved) => Ok(saved),
            Err(_) => {
                send_file(&conn, &path, |sent, total| {
                    let pct = if total == 0 { 100 } else { sent * 100 / total };
                    if pct != last_pct {
                        last_pct = pct;
                        on_status(format!("Uploading {label} {pct}%"));
                    }
                })
                .await
            }
        };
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

/// Result of handling an incoming dynamic low-priority QUIC BiStream (regular file transfer,
/// remote directory browse/pull, or synchronized rich clipboard image/file batch).
/// Returns `true` if a dynamic BiStream failed solely because the sender preempted an older
/// clipboard transfer with `tx.reset(2)` upon a newer `Ctrl+C`.
pub fn is_superseded_clipboard_reset(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    msg.contains("reset by peer") && (msg.contains("code 2") || msg.contains("error 2") || msg.ends_with(" 2"))
}

#[derive(Debug, Clone)]
pub enum IncomingTransferOutcome {
    /// Explicit drag-and-drop / file-panel upload saved into `downloads_dir`.
    SavedFile(ReceivedFile),
    /// Directory listing or pull request served to the peer.
    ServedBrowseOrPull,
    /// Lossless PNG clipboard image verified by BLAKE3 and ready for OS clipboard injection.
    ClipboardImage {
        width: u32,
        height: u32,
        png_bytes: Vec<u8>,
    },
    /// Copied file/directory batch materialized under `clipboard_cache_dir/batch_<id>/`, returning
    /// the top-level paths ready for `CF_HDROP` OS clipboard injection.
    ClipboardFiles {
        top_level_paths: Vec<PathBuf>,
        total_bytes: u64,
    },
    /// Drag-and-drop files/folders received from the Viewer. If `saved_to_target_dir` is `Some(dir)`,
    /// files were materialized straight into that remote folder; otherwise they were staged under
    /// `clipboard_cache_dir/drop_<id>/` for direct injection into the remote window at `remote_norm_pos`.
    DroppedFiles {
        top_level_paths: Vec<PathBuf>,
        total_bytes: u64,
        remote_norm_pos: Option<(u16, u16)>,
        saved_to_target_dir: Option<PathBuf>,
    },
}

/// Top-level dispatch result for incoming peer dynamic BiStreams on a Host session.
pub enum PeerBiStreamDispatch {
    Transfer(IncomingTransferOutcome),
    Terminal {
        tx: SendStream,
        rx: RecvStream,
        shell: Option<String>,
        cols: u16,
        rows: u16,
    },
    TerminalListShells {
        tx: SendStream,
    },
    /// Peer requests PNG bytes for a lazily announced clipboard image (`offer_id`).
    ClipboardPullImage {
        tx: SendStream,
        rx: RecvStream,
        offer_id: u64,
    },
    /// Peer requests a lazily announced file batch (`offer_id`) for `CF_HDROP` / `file-url` staging.
    ClipboardPullFiles {
        tx: SendStream,
        rx: RecvStream,
        offer_id: u64,
    },
    /// Peer opens a reusable byte-range stream for Windows OLE `CFSTR_FILECONTENTS` `IStream`.
    ClipboardPullFileRange {
        tx: SendStream,
        rx: RecvStream,
        offer_id: u64,
        entry_index: u32,
        offset: u64,
        len: u32,
    },
}

/// Metadata returned by the Host after opening an interactive remote PTY terminal stream.
#[derive(Debug, Clone)]
pub struct RemoteTerminalOpenedInfo {
    pub active_shell: String,
    pub available_shells: Vec<(String, String)>,
    pub os_name: String,
    pub elevated_tag: Option<String>,
}

/// Writes one framed [`TerminalStreamMsg`] onto a dedicated interactive terminal BiStream.
pub async fn write_terminal_msg(
    tx: &mut SendStream,
    msg: &TerminalStreamMsg,
) -> anyhow::Result<()> {
    let framed = msg.encode_framed()?;
    tx.write_all(&framed).await?;
    Ok(())
}

/// Reads the next framed [`TerminalStreamMsg`] from a dedicated terminal BiStream.
/// Returns `Ok(None)` when the peer closes the stream cleanly.
pub async fn read_terminal_msg(rx: &mut RecvStream) -> anyhow::Result<Option<TerminalStreamMsg>> {
    let mut len_buf = [0u8; 4];
    match rx.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(err) => return Err(anyhow::anyhow!("terminal stream closed: {err}")),
    }
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len > TerminalStreamMsg::MAX_FRAME_LEN {
        anyhow::bail!("terminal frame length {frame_len} exceeds safety limit");
    }
    let mut payload = vec![0u8; frame_len];
    rx.read_exact(&mut payload).await?;
    Ok(Some(TerminalStreamMsg::decode_payload(&payload)?))
}

/// Opens a dedicated interactive remote PTY terminal BiStream (`priority = 0` so keystrokes are
/// never stalled behind `-10` background file/clipboard transfers).
pub async fn open_remote_terminal(
    conn: &Connection,
    shell: Option<String>,
    cols: u16,
    rows: u16,
) -> anyhow::Result<(SendStream, RecvStream, RemoteTerminalOpenedInfo)> {
    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open remote terminal BiStream")?;
    let _ = tx.set_priority(0);
    write_file_frame(
        &mut tx,
        &FileTransferFrame::TerminalOpen {
            shell,
            cols: cols.max(20),
            rows: rows.max(5),
        },
    )
    .await?;
    match read_file_frame(&mut rx).await? {
        FileTransferFrame::TerminalOpened {
            ok: true,
            active_shell,
            available_shells,
            os_name,
            elevated_tag,
            ..
        } => Ok((
            tx,
            rx,
            RemoteTerminalOpenedInfo {
                active_shell,
                available_shells,
                os_name,
                elevated_tag,
            },
        )),
        FileTransferFrame::TerminalOpened {
            ok: false, error, ..
        } => {
            let _ = tx.finish();
            anyhow::bail!(
                "{}",
                error.unwrap_or_else(|| "被控端拒绝开启远程终端".to_string())
            );
        }
        other => {
            let _ = tx.finish();
            anyhow::bail!("unexpected response to TerminalOpen: {other:?}");
        }
    }
}

/// Queries the connected Host's supported native shells (`(shell_id, display_label)`) and OS name
/// without spawning a PTY process.
pub async fn list_remote_terminal_shells(
    conn: &Connection,
) -> anyhow::Result<(Vec<(String, String)>, String)> {
    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open terminal shell-list BiStream")?;
    let _ = tx.set_priority(0);
    write_file_frame(&mut tx, &FileTransferFrame::TerminalListShells).await?;
    let _ = tx.finish();
    match read_file_frame(&mut rx).await? {
        FileTransferFrame::TerminalShellsResponse {
            ok: true,
            available_shells,
            os_name,
            ..
        } => Ok((available_shells, os_name)),
        FileTransferFrame::TerminalShellsResponse {
            ok: false, error, ..
        } => anyhow::bail!(
            "{}",
            error.unwrap_or_else(|| "被控端拒绝查询可用 Shell 列表".to_string())
        ),
        other => anyhow::bail!("unexpected response to TerminalListShells: {other:?}"),
    }
}

pub(crate) static CLIPBOARD_BATCH_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Awaits one async clipboard-transfer step up to `timeout` while polling `active_gen != my_gen`
/// every 120 ms so a superseded transfer cancels cleanly with `tx.reset(2)` even while waiting on
/// `open_bi()`, peer `Accept`/`Complete`, or a congested relay write.
async fn await_clipboard_step<T>(
    fut: impl std::future::Future<Output = anyhow::Result<T>>,
    active_gen: &AtomicU64,
    my_gen: u64,
    timeout: Duration,
) -> anyhow::Result<Option<T>> {
    tokio::pin!(fut);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut poll = tokio::time::interval(Duration::from_millis(120));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.tick().await;
    loop {
        tokio::select! {
            res = &mut fut => return res.map(Some),
            _ = poll.tick() => {
                if active_gen.load(Ordering::Relaxed) != my_gen {
                    return Ok(None);
                }
                if tokio::time::Instant::now() >= deadline {
                    anyhow::bail!("clipboard transfer step timed out after {}s", timeout.as_secs());
                }
            }
        }
    }
}

/// Sends a lossless PNG clipboard image (`width x height`) to the peer over a dedicated
/// low-priority (`-10`) QUIC BiStream so bulk image data never blocks video ACKs or input.
/// Returns `Ok(false)` if superseded mid-flight by a newer local `Ctrl+C` (`active_gen != my_gen`).
pub async fn send_clipboard_image(
    conn: &Connection,
    width: u32,
    height: u32,
    png_bytes: &[u8],
    active_gen: &AtomicU64,
    my_gen: u64,
) -> anyhow::Result<bool> {
    if active_gen.load(Ordering::Relaxed) != my_gen {
        return Ok(false);
    }
    if width == 0
        || height == 0
        || u64::from(width) * u64::from(height) > MAX_CLIPBOARD_IMAGE_PIXELS
    {
        anyhow::bail!("invalid clipboard image dimensions ({width}x{height})");
    }
    if png_bytes.is_empty() || png_bytes.len() > MAX_CLIPBOARD_IMAGE_PNG_BYTES {
        anyhow::bail!("clipboard PNG size ({} bytes) out of bounds", png_bytes.len());
    }
    let blake3_hash = *blake3::hash(png_bytes).as_bytes();

    let Some((mut tx, mut rx)) = await_clipboard_step(
        async {
            conn.open_bi()
                .await
                .context("failed to open clipboard image stream")
        },
        active_gen,
        my_gen,
        Duration::from_secs(12),
    )
    .await?
    else {
        return Ok(false);
    };
    let _ = tx.set_priority(-10);

    if await_clipboard_step(
        write_file_frame(
            &mut tx,
            &FileTransferFrame::ClipboardImageOffer {
                width,
                height,
                png_size: png_bytes.len() as u64,
                blake3_hash,
            },
        ),
        active_gen,
        my_gen,
        Duration::from_secs(12),
    )
    .await?
    .is_none()
    {
        let _ = tx.reset(2u32.into());
        return Ok(false);
    }

    let Some(accept_frame) = await_clipboard_step(
        read_file_frame(&mut rx),
        active_gen,
        my_gen,
        Duration::from_secs(15),
    )
    .await?
    else {
        let _ = tx.reset(2u32.into());
        return Ok(false);
    };
    match accept_frame {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        FileTransferFrame::Accept {
            accepted: false,
            reason,
        } => {
            anyhow::bail!(
                "peer declined clipboard image: {}",
                reason.unwrap_or_else(|| "not permitted".into())
            );
        }
        _ => anyhow::bail!("unexpected reply to ClipboardImageOffer"),
    }

    for chunk in png_bytes.chunks(FILE_CHUNK_BYTES) {
        if active_gen.load(Ordering::Relaxed) != my_gen {
            let _ = tx.reset(2u32.into());
            return Ok(false);
        }
        if await_clipboard_step(
            write_file_frame(
                &mut tx,
                &FileTransferFrame::Chunk {
                    data: chunk.to_vec(),
                },
            ),
            active_gen,
            my_gen,
            Duration::from_secs(20),
        )
        .await?
        .is_none()
        {
            let _ = tx.reset(2u32.into());
            return Ok(false);
        }
    }
    let _ = tx.finish();

    let Some(complete_frame) = await_clipboard_step(
        read_file_frame(&mut rx),
        active_gen,
        my_gen,
        Duration::from_secs(15),
    )
    .await?
    else {
        return Ok(false);
    };
    match complete_frame {
        FileTransferFrame::Complete { ok: true, .. } => Ok(true),
        FileTransferFrame::Complete { error, .. } => anyhow::bail!(
            "peer failed to apply clipboard image: {}",
            error.unwrap_or_else(|| "unknown error".into())
        ),
        _ => anyhow::bail!("unexpected completion frame for clipboard image"),
    }
}

pub(crate) struct PreparedClipboardManifest {
    pub(crate) entries: Vec<(ClipboardFileEntry, Option<PathBuf>)>,
    pub(crate) total_bytes: u64,
    pub(crate) top_level_count: usize,
}

pub(crate) fn build_file_batch_manifest_blocking(
    roots: Vec<PathBuf>,
    max_items: usize,
    max_bytes: u64,
    max_depth: usize,
    active_gen: Option<(Arc<AtomicU64>, u64)>,
) -> anyhow::Result<Option<PreparedClipboardManifest>> {
    use std::collections::HashSet;
    use std::io::Read;

    let is_cancelled = || -> bool {
        active_gen
            .as_ref()
            .is_some_and(|(g, my)| g.load(Ordering::Relaxed) != *my)
    };

    let mut used_top_names: HashSet<String> = HashSet::new();
    let mut entries: Vec<(ClipboardFileEntry, Option<PathBuf>)> = Vec::new();
    let mut total_bytes = 0u64;
    let mut top_level_count = 0usize;
    let mut hash_buf = vec![0u8; FILE_CHUNK_BYTES];

    let unique_top_name = |raw_name: &str, used: &mut HashSet<String>| -> Option<String> {
        let base = sanitize_filename(raw_name)?;
        if used.insert(base.clone()) {
            return Some(base);
        }
        let (stem, ext) = match base.rfind('.') {
            Some(idx) if idx > 0 => (&base[..idx], &base[idx + 1..]),
            _ => (base.as_str(), ""),
        };
        for n in 1..1000u32 {
            let cand = if ext.is_empty() {
                format!("{stem} ({n})")
            } else {
                format!("{stem} ({n}).{ext}")
            };
            if used.insert(cand.clone()) {
                return Some(cand);
            }
        }
        None
    };

    for root in roots {
        if is_cancelled() {
            return Ok(None);
        }
        let Ok(meta) = std::fs::symlink_metadata(&root) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(raw_leaf) = root.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(top_name) = unique_top_name(raw_leaf, &mut used_top_names) else {
            continue;
        };
        top_level_count += 1;

        let mut stack: Vec<(PathBuf, String, usize)> = vec![(root, top_name, 0)];
        while let Some((cur_path, rel_path, depth)) = stack.pop() {
            if is_cancelled() {
                return Ok(None);
            }
            if depth > max_depth {
                anyhow::bail!("directory hierarchy exceeds {max_depth} levels");
            }
            let Ok(cur_meta) = std::fs::symlink_metadata(&cur_path) else {
                continue;
            };
            let ft = cur_meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if entries.len() >= max_items {
                anyhow::bail!("file batch exceeds {max_items} items limit");
            }

            if ft.is_file() {
                let fsize = cur_meta.len();
                total_bytes = total_bytes
                    .checked_add(fsize)
                    .context("file batch byte size overflow")?;
                if total_bytes > max_bytes {
                    anyhow::bail!(
                        "file batch exceeds {} MiB limit",
                        max_bytes >> 20
                    );
                }
                let mut hasher = blake3::Hasher::new();
                let mut f = std::fs::File::open(&cur_path)
                    .with_context(|| format!("cannot open {}", cur_path.display()))?;
                let mut hashed = 0u64;
                while hashed < fsize {
                    if is_cancelled() {
                        return Ok(None);
                    }
                    let n = f.read(&mut hash_buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&hash_buf[..n]);
                    hashed += n as u64;
                }
                if hashed != fsize {
                    anyhow::bail!("file {} changed size while reading", cur_path.display());
                }
                entries.push((
                    ClipboardFileEntry {
                        rel_path,
                        is_dir: false,
                        file_size: fsize,
                        blake3_hash: *hasher.finalize().as_bytes(),
                    },
                    Some(cur_path),
                ));
            } else if ft.is_dir() {
                entries.push((
                    ClipboardFileEntry {
                        rel_path: rel_path.clone(),
                        is_dir: true,
                        file_size: 0,
                        blake3_hash: [0u8; 32],
                    },
                    None,
                ));
                let mut children: Vec<PathBuf> = std::fs::read_dir(&cur_path)?
                    .flatten()
                    .map(|e| e.path())
                    .collect();
                children.sort();
                for child in children.into_iter().rev() {
                    let Some(c_leaf) = child.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let Some(clean_child) = sanitize_filename(c_leaf) else {
                        continue;
                    };
                    let child_rel = format!("{rel_path}/{clean_child}");
                    if sanitize_relative_clipboard_path(&child_rel).is_some() {
                        stack.push((child, child_rel, depth + 1));
                    }
                }
            }
        }
    }

    if entries.is_empty() || top_level_count == 0 {
        return Ok(None);
    }
    Ok(Some(PreparedClipboardManifest {
        entries,
        total_bytes,
        top_level_count,
    }))
}

#[cfg(target_os = "windows")]
mod win_impersonate {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const WIN_LOCAL_SYSTEM_SID: i32 = 22;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn WTSGetActiveConsoleSessionId() -> u32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSQueryUserToken(session_id: u32, ph_token: *mut *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_info_class: u32,
            token_info: *mut c_void,
            token_info_len: u32,
            return_len: *mut u32,
        ) -> i32;
        fn IsWellKnownSid(p_sid: *mut c_void, well_known_sid_type: i32) -> i32;
        fn ImpersonateLoggedOnUser(h_token: *mut c_void) -> i32;
        fn RevertToSelf() -> i32;
    }

    pub(crate) fn is_running_as_local_system() -> bool {
        static IS_SYSTEM: OnceLock<bool> = OnceLock::new();
        *IS_SYSTEM.get_or_init(|| unsafe {
            let mut token: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
                || token.is_null()
            {
                return false;
            }
            let mut is_sys = false;
            let mut need = 0u32;
            let _ = GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                std::ptr::null_mut(),
                0,
                &mut need,
            );
            if need > 0 && need < 4096 {
                let mut buf = vec![0u8; need as usize];
                if GetTokenInformation(
                    token,
                    TOKEN_USER_CLASS,
                    buf.as_mut_ptr().cast(),
                    need,
                    &mut need,
                ) != 0
                {
                    let tu = &*(buf.as_ptr().cast::<TokenUser>());
                    if !tu.user.sid.is_null()
                        && IsWellKnownSid(tu.user.sid, WIN_LOCAL_SYSTEM_SID) != 0
                    {
                        is_sys = true;
                    }
                }
            }
            let _ = CloseHandle(token);
            is_sys
        })
    }

    /// Temporarily impersonates the active console user on the current synchronous OS thread
    /// when running under `NT AUTHORITY\SYSTEM` (`AetherDeskSvc --headless-host`). Must NEVER be
    /// held across an `.await` point.
    pub(crate) struct ConsoleUserImpersonationGuard {
        token: *mut c_void,
    }

    impl ConsoleUserImpersonationGuard {
        pub fn try_enter() -> Option<Self> {
            unsafe {
                let sid = WTSGetActiveConsoleSessionId();
                if sid == 0xFFFF_FFFF {
                    return None;
                }
                let mut raw_token: *mut c_void = std::ptr::null_mut();
                if WTSQueryUserToken(sid, &mut raw_token) == 0 || raw_token.is_null() {
                    return None;
                }
                if ImpersonateLoggedOnUser(raw_token) == 0 {
                    let _ = CloseHandle(raw_token);
                    return None;
                }
                Some(Self { token: raw_token })
            }
        }
    }

    impl Drop for ConsoleUserImpersonationGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RevertToSelf();
                if !self.token.is_null() {
                    let _ = CloseHandle(self.token);
                }
            }
        }
    }
}

/// Rejects Windows UNC network paths (`\\server\share`, `//server/share`), Win32 device namespaces
/// (`\\.\...`, `\\?\...`), and embedded NUL bytes so a remote peer can never coerce outbound SMB
/// NTLM authentication or open raw kernel devices.
pub(crate) fn is_unsafe_unc_or_device_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return true;
    }
    let trimmed = raw.trim();
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        if trimmed.starts_with("\\??\\") {
            return true;
        }
    }
    false
}

/// Returns `true` if `path` or any existing ancestor component is a symlink / reparse point.
pub(crate) fn is_symlink_or_reparse_point(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Enters active console-user impersonation on Windows when running as `NT AUTHORITY\SYSTEM`.
/// Fails CLOSED if running as `SYSTEM` with no logged-in interactive console user so remote file
/// browsing/transfer never executes with `SYSTEM` filesystem privileges.
#[cfg(target_os = "windows")]
pub(crate) fn enter_file_access_context(
) -> anyhow::Result<Option<win_impersonate::ConsoleUserImpersonationGuard>> {
    if win_impersonate::is_running_as_local_system() {
        let guard = win_impersonate::ConsoleUserImpersonationGuard::try_enter().ok_or_else(
            || {
                anyhow::anyhow!(
                    "remote file access is disabled while no interactive user is logged in"
                )
            },
        )?;
        Ok(Some(guard))
    } else {
        Ok(None)
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn enter_file_access_context() -> anyhow::Result<Option<()>> {
    Ok(None)
}

/// Opens a Host file for reading inside the active console-user security context (never as SYSTEM).
pub(crate) async fn open_host_file_for_read(path: &Path) -> anyhow::Result<tokio::fs::File> {
    if is_unsafe_unc_or_device_path(path) {
        anyhow::bail!("UNC or device paths are not permitted");
    }
    let owned = path.to_path_buf();
    let std_file = tokio::task::spawn_blocking(move || -> anyhow::Result<std::fs::File> {
        let _imp = enter_file_access_context()?;
        Ok(std::fs::File::open(&owned)?)
    })
    .await
    .map_err(|e| anyhow::anyhow!("file open task failed: {e}"))??;
    Ok(tokio::fs::File::from_std(std_file))
}

pub(crate) async fn open_clipboard_source_file(path: &Path) -> std::io::Result<tokio::fs::File> {
    #[cfg(target_os = "windows")]
    {
        let owned = path.to_path_buf();
        let std_file = tokio::task::spawn_blocking(move || {
            let _imp = win_impersonate::ConsoleUserImpersonationGuard::try_enter();
            std::fs::File::open(&owned)
        })
        .await
        .map_err(std::io::Error::other)??;
        Ok(tokio::fs::File::from_std(std_file))
    }
    #[cfg(not(target_os = "windows"))]
    {
        tokio::fs::File::open(path).await
    }
}

fn build_clipboard_files_manifest_blocking(
    roots: Vec<PathBuf>,
    active_gen: Arc<AtomicU64>,
    my_gen: u64,
) -> anyhow::Result<Option<PreparedClipboardManifest>> {
    #[cfg(target_os = "windows")]
    let _imp = win_impersonate::ConsoleUserImpersonationGuard::try_enter();
    build_file_batch_manifest_blocking(
        roots,
        MAX_CLIPBOARD_FILE_BATCH_ITEMS,
        MAX_CLIPBOARD_FILE_BATCH_BYTES,
        16,
        Some((active_gen, my_gen)),
    )
}

/// Streams a batch of copied files and/or directories (`CF_HDROP`) over a dedicated low-priority
/// (`-10`) QUIC BiStream with per-file BLAKE3 verification and preemptive cancellation on newer `Ctrl+C`.
/// Returns `Ok(Some(top_level_count))` on completion, or `Ok(None)` if empty/cancelled.
pub async fn send_clipboard_files(
    conn: &Connection,
    roots: &[PathBuf],
    active_gen: &Arc<AtomicU64>,
    my_gen: u64,
    mut on_progress: impl FnMut(u64, u64) + Send,
) -> anyhow::Result<Option<usize>> {
    if roots.is_empty() || active_gen.load(Ordering::Relaxed) != my_gen {
        return Ok(None);
    }
    let roots_vec = roots.to_vec();
    let gen_for_hash = active_gen.clone();
    let Some(manifest) = tokio::task::spawn_blocking(move || {
        build_clipboard_files_manifest_blocking(roots_vec, gen_for_hash, my_gen)
    })
    .await??
    else {
        return Ok(None);
    };

    if active_gen.load(Ordering::Relaxed) != my_gen {
        return Ok(None);
    }

    let wire_entries: Vec<ClipboardFileEntry> =
        manifest.entries.iter().map(|(e, _)| e.clone()).collect();
    let total_bytes = manifest.total_bytes;
    let top_level_count = manifest.top_level_count;

    let Some((mut tx, mut rx)) = await_clipboard_step(
        async {
            conn.open_bi()
                .await
                .context("failed to open clipboard files stream")
        },
        active_gen,
        my_gen,
        Duration::from_secs(12),
    )
    .await?
    else {
        return Ok(None);
    };
    let _ = tx.set_priority(-10);

    if await_clipboard_step(
        write_file_frame(
            &mut tx,
            &FileTransferFrame::ClipboardFilesOffer {
                entries: wire_entries,
                total_bytes,
            },
        ),
        active_gen,
        my_gen,
        Duration::from_secs(12),
    )
    .await?
    .is_none()
    {
        let _ = tx.reset(2u32.into());
        return Ok(None);
    }

    let Some(accept_frame) = await_clipboard_step(
        read_file_frame(&mut rx),
        active_gen,
        my_gen,
        Duration::from_secs(15),
    )
    .await?
    else {
        let _ = tx.reset(2u32.into());
        return Ok(None);
    };
    match accept_frame {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        FileTransferFrame::Accept {
            accepted: false,
            reason,
        } => {
            anyhow::bail!(
                "peer declined clipboard files: {}",
                reason.unwrap_or_else(|| "not permitted".into())
            );
        }
        _ => anyhow::bail!("unexpected reply to ClipboardFilesOffer"),
    }

    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    let mut sent_total = 0u64;
    on_progress(0, total_bytes);

    for (entry, maybe_src) in manifest.entries {
        if entry.is_dir || entry.file_size == 0 {
            continue;
        }
        let Some(src_path) = maybe_src else {
            continue;
        };
        let mut file = open_clipboard_source_file(&src_path).await?;
        let mut sent_file = 0u64;
        while sent_file < entry.file_size {
            if active_gen.load(Ordering::Relaxed) != my_gen {
                let _ = tx.reset(2u32.into());
                return Ok(None);
            }
            let want = (entry.file_size - sent_file).min(FILE_CHUNK_BYTES as u64) as usize;
            let n = file.read(&mut buf[..want]).await?;
            if n == 0 {
                let _ = tx.reset(3u32.into());
                anyhow::bail!("clipboard file {} shrank during transfer", entry.rel_path);
            }
            if await_clipboard_step(
                write_file_frame(
                    &mut tx,
                    &FileTransferFrame::Chunk {
                        data: buf[..n].to_vec(),
                    },
                ),
                active_gen,
                my_gen,
                Duration::from_secs(20),
            )
            .await?
            .is_none()
            {
                let _ = tx.reset(2u32.into());
                return Ok(None);
            }
            sent_file += n as u64;
            sent_total += n as u64;
            on_progress(sent_total, total_bytes);
        }
    }
    let _ = tx.finish();

    let Some(complete_frame) = await_clipboard_step(
        read_file_frame(&mut rx),
        active_gen,
        my_gen,
        Duration::from_secs(20),
    )
    .await?
    else {
        return Ok(None);
    };
    match complete_frame {
        FileTransferFrame::Complete { ok: true, .. } => Ok(Some(top_level_count)),
        FileTransferFrame::Complete { error, .. } => anyhow::bail!(
            "peer failed to stage clipboard files: {}",
            error.unwrap_or_else(|| "unknown error".into())
        ),
        _ => anyhow::bail!("unexpected completion frame for clipboard files"),
    }
}

/// Streams a drag-and-drop batch of local files and/or folders over a dedicated low-priority (`-8`)
/// QUIC BiStream with per-file BLAKE3 verification so the Host either materializes them into
/// `target_dir` (File Transfer Drawer drop) or pastes them directly into the remote window under
/// `remote_norm_pos`.
pub async fn send_dropped_files(
    conn: &Connection,
    roots: &[PathBuf],
    remote_norm_pos: Option<(u16, u16)>,
    target_dir: Option<String>,
    mut on_progress: impl FnMut(u64, u64) + Send,
) -> anyhow::Result<Option<(usize, String)>> {
    if roots.is_empty() {
        return Ok(None);
    }
    let roots_vec = roots.to_vec();
    let Some(manifest) = tokio::task::spawn_blocking(move || {
        build_file_batch_manifest_blocking(
            roots_vec,
            MAX_DROP_FILE_BATCH_ITEMS,
            MAX_FILE_TRANSFER_BYTES,
            24,
            None,
        )
    })
    .await??
    else {
        return Ok(None);
    };

    let wire_entries: Vec<ClipboardFileEntry> =
        manifest.entries.iter().map(|(e, _)| e.clone()).collect();
    let total_bytes = manifest.total_bytes;
    let top_level_count = manifest.top_level_count;

    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open drag-drop files stream")?;
    let _ = tx.set_priority(-8);

    write_file_frame(
        &mut tx,
        &FileTransferFrame::DropFilesOffer {
            entries: wire_entries,
            total_bytes,
            remote_norm_pos,
            target_dir,
        },
    )
    .await?;

    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        FileTransferFrame::Accept {
            accepted: false,
            reason,
        } => {
            anyhow::bail!(
                "peer declined dropped files: {}",
                reason.unwrap_or_else(|| "not permitted".into())
            );
        }
        _ => anyhow::bail!("unexpected reply to DropFilesOffer"),
    }

    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    let mut sent_total = 0u64;
    on_progress(0, total_bytes);

    for (entry, maybe_src) in manifest.entries {
        if entry.is_dir || entry.file_size == 0 {
            continue;
        }
        let Some(src_path) = maybe_src else {
            continue;
        };
        let mut file = open_clipboard_source_file(&src_path).await?;
        let mut sent_file = 0u64;
        while sent_file < entry.file_size {
            let want = (entry.file_size - sent_file).min(FILE_CHUNK_BYTES as u64) as usize;
            let n = file.read(&mut buf[..want]).await?;
            if n == 0 {
                let _ = tx.reset(3u32.into());
                anyhow::bail!("dropped file {} shrank during transfer", entry.rel_path);
            }
            write_file_frame(
                &mut tx,
                &FileTransferFrame::Chunk {
                    data: buf[..n].to_vec(),
                },
            )
            .await?;
            sent_file += n as u64;
            sent_total += n as u64;
            on_progress(sent_total, total_bytes);
        }
    }
    let _ = tx.finish();

    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Complete {
            ok: true,
            saved_name,
            ..
        } => Ok(Some((top_level_count, saved_name))),
        FileTransferFrame::Complete { error, .. } => anyhow::bail!(
            "peer failed to receive dropped files: {}",
            error.unwrap_or_else(|| "unknown error".into())
        ),
        _ => anyhow::bail!("unexpected completion frame for dropped files"),
    }
}

fn prune_stale_drop_batches(clipboard_cache_dir: &Path, max_age: Duration, keep_recent: usize) {
    let Ok(rd) = std::fs::read_dir(clipboard_cache_dir) else {
        return;
    };
    let now = SystemTime::now();
    let mut batches: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_str()?;
            if !s.starts_with("drop_") {
                return None;
            }
            let mtime = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(UNIX_EPOCH);
            Some((mtime, e.path()))
        })
        .collect();
    batches.sort_by_key(|(mtime, _)| *mtime);
    let total = batches.len();
    for (idx, (mtime, old_dir)) in batches.into_iter().enumerate() {
        let too_many = total.saturating_sub(idx) > keep_recent;
        let expired = now.duration_since(mtime).unwrap_or_default() >= max_age;
        if too_many || expired {
            let _ = std::fs::remove_dir_all(old_dir);
        }
    }
}

pub(crate) fn prune_old_clipboard_batches(clipboard_cache_dir: &Path, keep_recent: usize) {
    let Ok(rd) = std::fs::read_dir(clipboard_cache_dir) else {
        return;
    };
    let mut batches: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_str()?;
            if !s.starts_with("batch_") {
                return None;
            }
            let mtime = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(UNIX_EPOCH);
            Some((mtime, e.path()))
        })
        .collect();
    if batches.len() <= keep_recent {
        return;
    }
    batches.sort_by_key(|(mtime, _)| *mtime);
    let remove_count = batches.len().saturating_sub(keep_recent);
    for (_, old_dir) in batches.into_iter().take(remove_count) {
        let _ = std::fs::remove_dir_all(old_dir);
    }
}

async fn receive_clipboard_image_offer(
    mut tx: SendStream,
    mut rx: RecvStream,
    clipboard_allowed: bool,
    width: u32,
    height: u32,
    png_size: u64,
    blake3_hash: [u8; 32],
) -> anyhow::Result<IncomingTransferOutcome> {
    if !clipboard_allowed {
        decline_file(&mut tx, "clipboard sync is not permitted for this session").await;
        anyhow::bail!("declined clipboard image: capability not granted");
    }
    if width == 0
        || height == 0
        || u64::from(width) * u64::from(height) > MAX_CLIPBOARD_IMAGE_PIXELS
        || png_size == 0
        || png_size > MAX_CLIPBOARD_IMAGE_PNG_BYTES as u64
    {
        decline_file(&mut tx, "clipboard image dimensions or size out of bounds").await;
        anyhow::bail!("declined clipboard image ({width}x{height}, {png_size} bytes)");
    }

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;

    let mut png_bytes = Vec::with_capacity(png_size as usize);
    let mut hasher = blake3::Hasher::new();
    while (png_bytes.len() as u64) < png_size {
        match read_file_frame(&mut rx).await? {
            FileTransferFrame::Chunk { data } => {
                if data.is_empty() || (png_bytes.len() as u64) + (data.len() as u64) > png_size {
                    anyhow::bail!("clipboard image chunk exceeds announced size");
                }
                hasher.update(&data);
                png_bytes.extend_from_slice(&data);
            }
            _ => anyhow::bail!("unexpected frame during clipboard image transfer"),
        }
    }

    if *hasher.finalize().as_bytes() != blake3_hash {
        let _ = write_file_frame(
            &mut tx,
            &FileTransferFrame::Complete {
                ok: false,
                saved_name: String::new(),
                error: Some("BLAKE3 hash mismatch".into()),
            },
        )
        .await;
        let _ = tx.finish();
        anyhow::bail!("BLAKE3 hash mismatch on clipboard image");
    }

    let _ = write_file_frame(
        &mut tx,
        &FileTransferFrame::Complete {
            ok: true,
            saved_name: "clipboard.png".into(),
            error: None,
        },
    )
    .await;
    let _ = tx.finish();
    Ok(IncomingTransferOutcome::ClipboardImage {
        width,
        height,
        png_bytes,
    })
}

async fn receive_clipboard_files_offer(
    mut tx: SendStream,
    mut rx: RecvStream,
    clipboard_cache_dir: &Path,
    clipboard_allowed: bool,
    files_allowed: bool,
    entries: Vec<ClipboardFileEntry>,
    total_bytes: u64,
) -> anyhow::Result<IncomingTransferOutcome> {
    use tokio::io::AsyncWriteExt;

    if !clipboard_allowed || !files_allowed {
        decline_file(
            &mut tx,
            "clipboard file sync requires both clipboard and file transfer permissions",
        )
        .await;
        anyhow::bail!("declined clipboard files: capability not granted");
    }
    if entries.is_empty()
        || entries.len() > MAX_CLIPBOARD_FILE_BATCH_ITEMS
        || total_bytes > MAX_CLIPBOARD_FILE_BATCH_BYTES
    {
        decline_file(&mut tx, "clipboard file batch exceeds size or item limits").await;
        anyhow::bail!("declined clipboard file batch ({} entries, {total_bytes} bytes)", entries.len());
    }

    let mut sanitized_entries: Vec<(String, ClipboardFileEntry)> = Vec::with_capacity(entries.len());
    let mut sum_bytes = 0u64;
    for entry in entries {
        let Some(clean_rel) = sanitize_relative_clipboard_path(&entry.rel_path) else {
            decline_file(&mut tx, "invalid relative path in clipboard file batch").await;
            anyhow::bail!("rejected unsafe clipboard relative path {:?}", entry.rel_path);
        };
        if !entry.is_dir {
            let Some(next_sum) = sum_bytes.checked_add(entry.file_size) else {
                decline_file(&mut tx, "clipboard batch byte sum overflow").await;
                anyhow::bail!("clipboard batch byte sum overflow");
            };
            sum_bytes = next_sum;
        }
        sanitized_entries.push((clean_rel, entry));
    }
    if sum_bytes != total_bytes {
        decline_file(&mut tx, "clipboard batch total_bytes mismatch").await;
        anyhow::bail!("clipboard batch total_bytes ({total_bytes}) != sum ({sum_bytes})");
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = CLIPBOARD_BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let batch_dir = clipboard_cache_dir.join(format!("batch_{now_ms}_{seq}"));
    if let Err(err) = tokio::fs::create_dir_all(&batch_dir).await {
        decline_file(&mut tx, "receiver cannot create clipboard staging folder").await;
        return Err(err).context("failed to create clipboard staging directory");
    }

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;

    let stage_res: anyhow::Result<Vec<PathBuf>> = async {
        let mut top_level_names: Vec<String> = Vec::new();
        for (clean_rel, entry) in &sanitized_entries {
            if let Some(top_seg) = clean_rel.split('/').next() {
                if !top_level_names.iter().any(|existing| existing == top_seg) {
                    top_level_names.push(top_seg.to_string());
                }
            }
            let mut dest_path = batch_dir.clone();
            for seg in clean_rel.split('/') {
                dest_path.push(seg);
            }
            if entry.is_dir {
                tokio::fs::create_dir_all(&dest_path).await?;
                continue;
            }
            if let Some(parent) = dest_path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let mut out_file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest_path)
                .await?;
            let mut hasher = blake3::Hasher::new();
            let mut received = 0u64;
            while received < entry.file_size {
                match read_file_frame(&mut rx).await? {
                    FileTransferFrame::Chunk { data } => {
                        let len = data.len() as u64;
                        if len == 0 || received + len > entry.file_size {
                            anyhow::bail!(
                                "chunk exceeds announced file size for {}",
                                clean_rel
                            );
                        }
                        hasher.update(&data);
                        out_file.write_all(&data).await?;
                        received += len;
                    }
                    _ => anyhow::bail!("unexpected frame during clipboard file batch"),
                }
            }
            out_file.flush().await?;
            drop(out_file);
            if *hasher.finalize().as_bytes() != entry.blake3_hash {
                anyhow::bail!("BLAKE3 hash mismatch on clipboard file {}", clean_rel);
            }
        }
        Ok(top_level_names
            .into_iter()
            .map(|name| batch_dir.join(name))
            .collect())
    }
    .await;

    match stage_res {
        Ok(top_level_paths) => {
            let cache_root_owned = clipboard_cache_dir.to_path_buf();
            let _ = tokio::task::spawn_blocking(move || {
                prune_old_clipboard_batches(&cache_root_owned, 4);
            })
            .await;
            let _ = write_file_frame(
                &mut tx,
                &FileTransferFrame::Complete {
                    ok: true,
                    saved_name: format!("{} items", top_level_paths.len()),
                    error: None,
                },
            )
            .await;
            let _ = tx.finish();
            Ok(IncomingTransferOutcome::ClipboardFiles {
                top_level_paths,
                total_bytes,
            })
        }
        Err(err) => {
            let _ = tokio::fs::remove_dir_all(&batch_dir).await;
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
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn receive_drop_files_offer(
    mut tx: SendStream,
    mut rx: RecvStream,
    clipboard_cache_dir: &Path,
    files_allowed: bool,
    drag_drop_allowed: bool,
    allow_browse_pull: bool,
    input_enabled: bool,
    entries: Vec<ClipboardFileEntry>,
    total_bytes: u64,
    remote_norm_pos: Option<(u16, u16)>,
    target_dir: Option<String>,
) -> anyhow::Result<IncomingTransferOutcome> {
    use std::collections::{HashMap, HashSet};
    use tokio::io::AsyncWriteExt;

    if !allow_browse_pull || !files_allowed || !drag_drop_allowed {
        decline_file(&mut tx, "drag-and-drop file transfer is not permitted").await;
        anyhow::bail!("declined dropped files: capability not granted");
    }
    if entries.is_empty()
        || entries.len() > MAX_DROP_FILE_BATCH_ITEMS
        || total_bytes > MAX_FILE_TRANSFER_BYTES
    {
        decline_file(&mut tx, "dropped file batch exceeds size or item limits").await;
        anyhow::bail!(
            "declined dropped file batch ({} entries, {total_bytes} bytes)",
            entries.len()
        );
    }

    let mut sanitized_entries: Vec<(String, ClipboardFileEntry)> = Vec::with_capacity(entries.len());
    let mut sum_bytes = 0u64;
    for entry in entries {
        let Some(clean_rel) = sanitize_relative_clipboard_path(&entry.rel_path) else {
            decline_file(&mut tx, "invalid relative path in dropped file batch").await;
            anyhow::bail!("rejected unsafe dropped relative path {:?}", entry.rel_path);
        };
        if !entry.is_dir {
            let Some(next_sum) = sum_bytes.checked_add(entry.file_size) else {
                decline_file(&mut tx, "dropped batch byte sum overflow").await;
                anyhow::bail!("dropped batch byte sum overflow");
            };
            sum_bytes = next_sum;
        }
        sanitized_entries.push((clean_rel, entry));
    }
    if sum_bytes != total_bytes {
        decline_file(&mut tx, "dropped batch total_bytes mismatch").await;
        anyhow::bail!("dropped batch total_bytes ({total_bytes}) != sum ({sum_bytes})");
    }

    let raw_target_dir = target_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(ref td) = raw_target_dir {
        if is_unsafe_unc_or_device_path(td) {
            decline_file(&mut tx, "UNC or device target directory is not permitted").await;
            anyhow::bail!("rejected UNC/device target_dir {:?}", td);
        }
        if !input_enabled {
            decline_file(
                &mut tx,
                "explicit target directory write requires interactive input permission",
            )
            .await;
            anyhow::bail!("rejected explicit target_dir write in view-only/non-interactive mode");
        }
    }
    let explicit_dir = if let Some(td) = raw_target_dir {
        let check_res = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<PathBuf>> {
            let _imp = enter_file_access_context()?;
            if is_symlink_or_reparse_point(&td) {
                anyhow::bail!("target directory cannot be a symlink or reparse point");
            }
            if td.is_dir() {
                Ok(Some(td))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| anyhow::anyhow!("target_dir validation failed: {e}"))?;
        match check_res {
            Ok(opt) => opt,
            Err(err) => {
                decline_file(&mut tx, &err.to_string()).await;
                return Err(err);
            }
        }
    } else {
        None
    };

    let (base_dir, is_staged) = if let Some(ref dir) = explicit_dir {
        (dir.clone(), false)
    } else {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let seq = CLIPBOARD_BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let stage_dir = clipboard_cache_dir.join(format!("drop_{now_ms}_{seq}"));
        if let Err(err) = tokio::fs::create_dir_all(&stage_dir).await {
            decline_file(&mut tx, "receiver cannot create drag-drop staging folder").await;
            return Err(err).context("failed to create drag-drop staging directory");
        }
        (stage_dir, true)
    };

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;

    let mut top_rename: HashMap<String, String> = HashMap::new();
    let mut used_top: HashSet<String> = HashSet::new();
    let mut created_top_paths: Vec<PathBuf> = Vec::new();

    let stage_res: anyhow::Result<Vec<PathBuf>> = async {
        for (clean_rel, entry) in &sanitized_entries {
            let mut segs = clean_rel.split('/');
            let Some(orig_top) = segs.next() else {
                continue;
            };
            let mapped_top = if let Some(existing) = top_rename.get(orig_top) {
                existing.clone()
            } else {
                let resolved = if is_staged {
                    orig_top.to_string()
                } else {
                    let mut chosen = orig_top.to_string();
                    if base_dir.join(&chosen).exists() || !used_top.insert(chosen.clone()) {
                        let (stem, ext) = match orig_top.rfind('.') {
                            Some(idx) if idx > 0 => (&orig_top[..idx], &orig_top[idx + 1..]),
                            _ => (orig_top, ""),
                        };
                        let mut found = None;
                        for n in 1..10_000u32 {
                            let cand = if ext.is_empty() {
                                format!("{stem} ({n})")
                            } else {
                                format!("{stem} ({n}).{ext}")
                            };
                            if !base_dir.join(&cand).exists() && used_top.insert(cand.clone()) {
                                found = Some(cand);
                                break;
                            }
                        }
                        chosen = found.context("unable to allocate unique destination name")?;
                    }
                    chosen
                };
                if is_staged {
                    used_top.insert(resolved.clone());
                }
                created_top_paths.push(base_dir.join(&resolved));
                top_rename.insert(orig_top.to_string(), resolved.clone());
                resolved
            };

            let mut dest_path = base_dir.join(&mapped_top);
            for seg in segs {
                dest_path.push(seg);
            }
            if entry.is_dir {
                let dp = dest_path.clone();
                let enforce_user = !is_staged;
                tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                    let _imp = if enforce_user {
                        enter_file_access_context()?
                    } else {
                        None
                    };
                    std::fs::create_dir_all(&dp)?;
                    Ok(())
                })
                .await
                .map_err(|e| anyhow::anyhow!("dir create task failed: {e}"))??;
                continue;
            }
            let dp = dest_path.clone();
            let enforce_user = !is_staged;
            let std_file = tokio::task::spawn_blocking(move || -> anyhow::Result<std::fs::File> {
                let _imp = if enforce_user {
                    enter_file_access_context()?
                } else {
                    None
                };
                if let Some(parent) = dp.parent() {
                    std::fs::create_dir_all(parent)?;
                    if is_symlink_or_reparse_point(parent) {
                        anyhow::bail!("refused write through symlinked parent directory");
                    }
                }
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_NOFOLLOW);
                }
                Ok(opts.open(&dp)?)
            })
            .await
            .map_err(|e| anyhow::anyhow!("drop file open task failed: {e}"))??;
            let mut out_file = tokio::fs::File::from_std(std_file);
            let mut hasher = blake3::Hasher::new();
            let mut received = 0u64;
            while received < entry.file_size {
                match read_file_frame(&mut rx).await? {
                    FileTransferFrame::Chunk { data } => {
                        let len = data.len() as u64;
                        if len == 0 || received + len > entry.file_size {
                            anyhow::bail!(
                                "chunk exceeds announced file size for {}",
                                clean_rel
                            );
                        }
                        hasher.update(&data);
                        out_file.write_all(&data).await?;
                        received += len;
                    }
                    _ => anyhow::bail!("unexpected frame during dropped file batch"),
                }
            }
            out_file.flush().await?;
            drop(out_file);
            if *hasher.finalize().as_bytes() != entry.blake3_hash {
                anyhow::bail!("BLAKE3 hash mismatch on dropped file {}", clean_rel);
            }
        }
        Ok(created_top_paths.clone())
    }
    .await;

    match stage_res {
        Ok(top_level_paths) => {
            if is_staged {
                let cache_root_owned = clipboard_cache_dir.to_path_buf();
                let _ = tokio::task::spawn_blocking(move || {
                    prune_stale_drop_batches(
                        &cache_root_owned,
                        Duration::from_secs(6 * 3600),
                        12,
                    );
                })
                .await;
            }
            let summary = if let Some(ref dir) = explicit_dir {
                dir.display().to_string()
            } else {
                format!("{} 项", top_level_paths.len())
            };
            let _ = write_file_frame(
                &mut tx,
                &FileTransferFrame::Complete {
                    ok: true,
                    saved_name: summary,
                    error: None,
                },
            )
            .await;
            let _ = tx.finish();
            Ok(IncomingTransferOutcome::DroppedFiles {
                top_level_paths,
                total_bytes,
                remote_norm_pos,
                saved_to_target_dir: explicit_dir,
            })
        }
        Err(err) => {
            if is_staged {
                let _ = tokio::fs::remove_dir_all(&base_dir).await;
            } else {
                for p in created_top_paths {
                    if p.is_dir() {
                        let _ = tokio::fs::remove_dir_all(&p).await;
                    } else {
                        let _ = tokio::fs::remove_file(&p).await;
                    }
                }
            }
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
            Err(err)
        }
    }
}

/// Unified incoming BiStream handler used by both Host (`allow_browse_pull = true`) and Viewer
/// (`allow_browse_pull = false`, ensuring a remote Host can never browse or pull arbitrary files
/// from the Viewer's filesystem while still supporting full two-way clipboard image & file sync!).
pub async fn handle_peer_bistream(
    tx: SendStream,
    rx: RecvStream,
    downloads_dir: &Path,
    clipboard_cache_dir: &Path,
    files_allowed: bool,
    clipboard_allowed: bool,
    allow_browse_pull: bool,
) -> anyhow::Result<IncomingTransferOutcome> {
    match handle_peer_bistream_or_terminal(
        tx,
        rx,
        downloads_dir,
        clipboard_cache_dir,
        files_allowed,
        clipboard_allowed,
        allow_browse_pull,
        false,
    )
    .await?
    {
        PeerBiStreamDispatch::Transfer(outcome) => Ok(outcome),
        PeerBiStreamDispatch::Terminal { mut tx, .. }
        | PeerBiStreamDispatch::TerminalListShells { mut tx }
        | PeerBiStreamDispatch::ClipboardPullImage { mut tx, .. }
        | PeerBiStreamDispatch::ClipboardPullFiles { mut tx, .. }
        | PeerBiStreamDispatch::ClipboardPullFileRange { mut tx, .. } => {
            let _ = tx.finish();
            anyhow::bail!("unexpected terminal/lazy-clipboard stream on legacy endpoint")
        }
    }
}

/// Server-side capability policy enforced on every dynamic peer BiStream (files, drag-drop,
/// resumable transfers, clipboard media, and remote PTY terminal).
#[derive(Debug, Clone, Copy)]
pub struct PeerStreamPolicy {
    pub files_allowed: bool,
    pub clipboard_allowed: bool,
    pub allow_browse_pull: bool,
    pub allow_terminal: bool,
    pub drag_drop_allowed: bool,
    pub file_resume_allowed: bool,
    pub input_enabled: bool,
}

/// Host-capable incoming BiStream router supporting file/clipboard transfers AND interactive
/// remote PTY terminal sessions (`allow_terminal = true` only when `CAP_REMOTE_TERMINAL` and
/// `CAP_INPUT_CONTROL` are both granted and view-only mode is off).
#[allow(clippy::too_many_arguments)]
pub async fn handle_peer_bistream_or_terminal(
    tx: SendStream,
    rx: RecvStream,
    downloads_dir: &Path,
    clipboard_cache_dir: &Path,
    files_allowed: bool,
    clipboard_allowed: bool,
    allow_browse_pull: bool,
    allow_terminal: bool,
) -> anyhow::Result<PeerBiStreamDispatch> {
    handle_peer_bistream_with_policy(
        tx,
        rx,
        downloads_dir,
        clipboard_cache_dir,
        PeerStreamPolicy {
            files_allowed,
            clipboard_allowed,
            allow_browse_pull,
            allow_terminal,
            drag_drop_allowed: files_allowed && allow_browse_pull,
            file_resume_allowed: files_allowed,
            input_enabled: allow_terminal || allow_browse_pull,
        },
    )
    .await
}

/// Policy-enforced dynamic BiStream router checking every fine-grained capability bit server-side.
pub async fn handle_peer_bistream_with_policy(
    mut tx: SendStream,
    mut rx: RecvStream,
    downloads_dir: &Path,
    clipboard_cache_dir: &Path,
    policy: PeerStreamPolicy,
) -> anyhow::Result<PeerBiStreamDispatch> {
    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Offer {
            file_name,
            file_size,
            blake3_hash,
        } => {
            if !policy.allow_browse_pull {
                decline_file(&mut tx, "unsolicited file upload to viewer is not supported").await;
                anyhow::bail!("rejected unsolicited Offer on viewer BiStream");
            }
            let received = receive_offered_file(
                tx,
                rx,
                downloads_dir,
                policy.files_allowed,
                file_name,
                file_size,
                blake3_hash,
            )
            .await?;
            Ok(PeerBiStreamDispatch::Transfer(
                IncomingTransferOutcome::SavedFile(received),
            ))
        }
        FileTransferFrame::ListDirRequest { path } => {
            if !policy.allow_browse_pull || !policy.files_allowed {
                let _ = write_file_frame(
                    &mut tx,
                    &FileTransferFrame::ListDirResponse {
                        ok: false,
                        resolved_path: String::new(),
                        parent_path: None,
                        entries: Vec::new(),
                        error: Some("file browse is not permitted on this endpoint".into()),
                    },
                )
                .await;
                let _ = tx.finish();
                return Ok(PeerBiStreamDispatch::Transfer(
                    IncomingTransferOutcome::ServedBrowseOrPull,
                ));
            }
            let resp = dir_browse::build_dir_listing_response(path.as_deref()).await;
            let _ = write_file_frame(&mut tx, &resp).await;
            let _ = tx.finish();
            Ok(PeerBiStreamDispatch::Transfer(
                IncomingTransferOutcome::ServedBrowseOrPull,
            ))
        }
        FileTransferFrame::PullRequest { remote_path } => {
            if !policy.allow_browse_pull || !policy.files_allowed {
                decline_file(&mut tx, "file pull is not permitted on this endpoint").await;
                return Ok(PeerBiStreamDispatch::Transfer(
                    IncomingTransferOutcome::ServedBrowseOrPull,
                ));
            }
            stream_requested_file(tx, rx, Path::new(&remote_path)).await?;
            Ok(PeerBiStreamDispatch::Transfer(
                IncomingTransferOutcome::ServedBrowseOrPull,
            ))
        }
        FileTransferFrame::PullRequestResumable {
            remote_path,
            resume_offset,
            prefix_blake3,
        } => {
            if !policy.allow_browse_pull || !policy.files_allowed || !policy.file_resume_allowed {
                decline_file(
                    &mut tx,
                    "resumable file pull is not permitted on this endpoint",
                )
                .await;
                return Ok(PeerBiStreamDispatch::Transfer(
                    IncomingTransferOutcome::ServedBrowseOrPull,
                ));
            }
            file_transfer_v2::serve_resumable_pull(
                tx,
                rx,
                Path::new(&remote_path),
                resume_offset,
                prefix_blake3,
            )
            .await?;
            Ok(PeerBiStreamDispatch::Transfer(
                IncomingTransferOutcome::ServedBrowseOrPull,
            ))
        }
        FileTransferFrame::UploadResumeQuery {
            file_name,
            file_size,
            blake3_hash,
        } => {
            if !policy.allow_browse_pull {
                decline_file(&mut tx, "unsolicited file upload to viewer is not supported").await;
                anyhow::bail!("rejected unsolicited UploadResumeQuery on viewer BiStream");
            }
            Ok(PeerBiStreamDispatch::Transfer(
                IncomingTransferOutcome::SavedFile(
                    file_transfer_v2::serve_resumable_upload(
                        tx,
                        rx,
                        downloads_dir,
                        policy.files_allowed && policy.file_resume_allowed,
                        file_name,
                        file_size,
                        blake3_hash,
                    )
                    .await?,
                ),
            ))
        }
        FileTransferFrame::DirPullRequest { remote_path } => {
            if !policy.allow_browse_pull || !policy.files_allowed || !policy.file_resume_allowed {
                decline_file(&mut tx, "directory pull is not permitted on this endpoint").await;
                return Ok(PeerBiStreamDispatch::Transfer(
                    IncomingTransferOutcome::ServedBrowseOrPull,
                ));
            }
            file_transfer_v2::serve_dir_pull(tx, rx, Path::new(&remote_path)).await?;
            Ok(PeerBiStreamDispatch::Transfer(
                IncomingTransferOutcome::ServedBrowseOrPull,
            ))
        }
        FileTransferFrame::ClipboardImageOffer {
            width,
            height,
            png_size,
            blake3_hash,
        } => Ok(PeerBiStreamDispatch::Transfer(
            receive_clipboard_image_offer(
                tx,
                rx,
                policy.clipboard_allowed,
                width,
                height,
                png_size,
                blake3_hash,
            )
            .await?,
        )),
        FileTransferFrame::ClipboardFilesOffer {
            entries,
            total_bytes,
        } => Ok(PeerBiStreamDispatch::Transfer(
            receive_clipboard_files_offer(
                tx,
                rx,
                clipboard_cache_dir,
                policy.clipboard_allowed,
                policy.files_allowed,
                entries,
                total_bytes,
            )
            .await?,
        )),
        FileTransferFrame::DropFilesOffer {
            entries,
            total_bytes,
            remote_norm_pos,
            target_dir,
        } => Ok(PeerBiStreamDispatch::Transfer(
            receive_drop_files_offer(
                tx,
                rx,
                clipboard_cache_dir,
                policy.files_allowed,
                policy.drag_drop_allowed,
                policy.allow_browse_pull,
                policy.input_enabled,
                entries,
                total_bytes,
                remote_norm_pos,
                target_dir,
            )
            .await?,
        )),
        FileTransferFrame::TerminalOpen { shell, cols, rows } => {
            if !policy.allow_terminal {
                let _ = write_file_frame(
                    &mut tx,
                    &FileTransferFrame::TerminalOpened {
                        ok: false,
                        active_shell: String::new(),
                        available_shells: Vec::new(),
                        os_name: String::new(),
                        elevated_tag: None,
                        error: Some("当前会话未授权远程终端权限".into()),
                    },
                )
                .await;
                let _ = tx.finish();
                return Ok(PeerBiStreamDispatch::Transfer(
                    IncomingTransferOutcome::ServedBrowseOrPull,
                ));
            }
            let _ = tx.set_priority(0);
            Ok(PeerBiStreamDispatch::Terminal {
                tx,
                rx,
                shell,
                cols: cols.clamp(20, 400),
                rows: rows.clamp(5, 200),
            })
        }
        FileTransferFrame::TerminalListShells => {
            if !policy.allow_terminal {
                let _ = write_file_frame(
                    &mut tx,
                    &FileTransferFrame::TerminalShellsResponse {
                        ok: false,
                        available_shells: Vec::new(),
                        os_name: String::new(),
                        error: Some("当前会话未授权远程终端权限".into()),
                    },
                )
                .await;
                let _ = tx.finish();
                return Ok(PeerBiStreamDispatch::Transfer(
                    IncomingTransferOutcome::ServedBrowseOrPull,
                ));
            }
            let _ = tx.set_priority(0);
            Ok(PeerBiStreamDispatch::TerminalListShells { tx })
        }
        FileTransferFrame::ClipboardPullImage { offer_id } => {
            Ok(PeerBiStreamDispatch::ClipboardPullImage { tx, rx, offer_id })
        }
        FileTransferFrame::ClipboardPullFiles { offer_id } => {
            Ok(PeerBiStreamDispatch::ClipboardPullFiles { tx, rx, offer_id })
        }
        FileTransferFrame::ClipboardPullFileRange {
            offer_id,
            entry_index,
            offset,
            len,
        } => Ok(PeerBiStreamDispatch::ClipboardPullFileRange {
            tx,
            rx,
            offer_id,
            entry_index,
            offset,
            len,
        }),
        _ => anyhow::bail!("unexpected initial frame on dynamic BiStream"),
    }
}

/// Legacy Host file-stream wrapper preserved for compatibility.
pub async fn handle_host_file_stream(
    tx: SendStream,
    rx: RecvStream,
    dest_dir: &Path,
    allowed: bool,
) -> anyhow::Result<Option<ReceivedFile>> {
    let cache_dir = dest_dir.join(".clipboard_cache");
    match handle_peer_bistream(tx, rx, dest_dir, &cache_dir, allowed, allowed, true).await? {
        IncomingTransferOutcome::SavedFile(rf) => Ok(Some(rf)),
        _ => Ok(None),
    }
}

/// Lists remote directory entries via a dedicated low-priority BiStream.
pub async fn list_remote_dir(
    conn: &Connection,
    path: Option<String>,
) -> anyhow::Result<FileTransferFrame> {
    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open remote browse stream")?;
    let _ = tx.set_priority(-10);
    write_file_frame(&mut tx, &FileTransferFrame::ListDirRequest { path }).await?;
    let _ = tx.finish();
    let resp = read_file_frame(&mut rx).await?;
    Ok(resp)
}

/// Pulls (downloads) a file from the Host into `local_dest_dir` with BLAKE3 verification.
pub async fn pull_remote_file(
    conn: &Connection,
    remote_path: &str,
    local_dest_dir: &Path,
    mut on_progress: impl FnMut(u64, u64) + Send,
) -> anyhow::Result<ReceivedFile> {
    use tokio::io::AsyncWriteExt;

    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open file pull stream")?;
    let _ = tx.set_priority(-10);
    write_file_frame(
        &mut tx,
        &FileTransferFrame::PullRequest {
            remote_path: remote_path.to_string(),
        },
    )
    .await?;

    let (file_name, file_size, blake3_hash) = match read_file_frame(&mut rx).await? {
        FileTransferFrame::Offer {
            file_name,
            file_size,
            blake3_hash,
        } => (file_name, file_size, blake3_hash),
        FileTransferFrame::Accept {
            accepted: false,
            reason,
        } => {
            anyhow::bail!(
                "remote host declined pull: {}",
                reason.unwrap_or_else(|| "unavailable".into())
            );
        }
        _ => anyhow::bail!("expected Offer in response to PullRequest"),
    };

    let safe_name = sanitize_filename(&file_name).context("invalid remote file name")?;
    if file_size > MAX_FILE_TRANSFER_BYTES {
        decline_file(&mut tx, "file exceeds transfer limit").await;
        anyhow::bail!("{safe_name} exceeds transfer limit");
    }
    tokio::fs::create_dir_all(local_dest_dir).await?;
    let (part_path, mut part_file) =
        create_unique_file(local_dest_dir, &format!("{safe_name}.aetherpart")).await?;

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;
    let _ = tx.finish();

    let mut hasher = blake3::Hasher::new();
    let mut received = 0u64;
    on_progress(0, file_size);
    let transfer: anyhow::Result<()> = async {
        while received < file_size {
            match read_file_frame(&mut rx).await? {
                FileTransferFrame::Chunk { data } => {
                    let len = data.len() as u64;
                    if len == 0 || received + len > file_size {
                        anyhow::bail!("chunk exceeds announced file size");
                    }
                    hasher.update(&data);
                    part_file.write_all(&data).await?;
                    received += len;
                    on_progress(received, file_size);
                }
                _ => anyhow::bail!("unexpected frame during file pull"),
            }
        }
        part_file.flush().await?;
        Ok(())
    }
    .await;
    drop(part_file);

    match transfer {
        Ok(()) if *hasher.finalize().as_bytes() == blake3_hash => {
            let (final_path, placeholder) = create_unique_file(local_dest_dir, &safe_name).await?;
            drop(placeholder);
            tokio::fs::rename(&part_path, &final_path).await?;
            Ok(ReceivedFile {
                saved_path: final_path,
                bytes: received,
            })
        }
        Ok(()) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            anyhow::bail!("BLAKE3 hash mismatch while pulling {safe_name}");
        }
        Err(err) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            Err(err)
        }
    }
}

async fn stream_requested_file(
    mut tx: SendStream,
    mut rx: RecvStream,
    path: &Path,
) -> anyhow::Result<()> {
    use tokio::io::AsyncReadExt;

    if is_unsafe_unc_or_device_path(path) {
        decline_file(&mut tx, "UNC or device paths are not permitted").await;
        return Ok(());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
        .unwrap_or_default();
    if file_name.is_empty() {
        decline_file(&mut tx, "invalid file path").await;
        return Ok(());
    }
    let hash_path = path.to_path_buf();
    let prep = tokio::task::spawn_blocking(move || -> anyhow::Result<(u64, [u8; 32])> {
        let _imp = enter_file_access_context()?;
        let meta = std::fs::metadata(&hash_path)?;
        if !meta.is_file() {
            anyhow::bail!("file not found or not a regular file");
        }
        let file_size = meta.len();
        if file_size > MAX_FILE_TRANSFER_BYTES {
            anyhow::bail!("file exceeds transfer size limit");
        }
        let mut hasher = blake3::Hasher::new();
        let mut f = std::fs::File::open(&hash_path)?;
        std::io::copy(&mut f, &mut hasher)?;
        Ok((file_size, *hasher.finalize().as_bytes()))
    })
    .await
    .map_err(|e| anyhow::anyhow!("file prep task failed: {e}"))?;
    let (file_size, blake3_hash) = match prep {
        Ok(pair) => pair,
        Err(err) => {
            decline_file(&mut tx, &err.to_string()).await;
            return Ok(());
        }
    };

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Offer {
            file_name,
            file_size,
            blake3_hash,
        },
    )
    .await?;

    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        _ => {
            let _ = tx.finish();
            return Ok(());
        }
    }

    let mut file = open_host_file_for_read(path).await?;
    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    let mut sent = 0u64;
    while sent < file_size {
        let want = (file_size - sent).min(FILE_CHUNK_BYTES as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            break;
        }
        write_file_frame(
            &mut tx,
            &FileTransferFrame::Chunk {
                data: buf[..n].to_vec(),
            },
        )
        .await?;
        sent += n as u64;
    }
    let _ = tx.finish();
    Ok(())
}

pub async fn receive_file(
    mut tx: SendStream,
    mut rx: RecvStream,
    dest_dir: &Path,
    allowed: bool,
) -> anyhow::Result<ReceivedFile> {
    let FileTransferFrame::Offer {
        file_name,
        file_size,
        blake3_hash,
    } = read_file_frame(&mut rx).await?
    else {
        decline_file(&mut tx, "expected a file Offer as the first frame").await;
        anyhow::bail!("expected a file Offer as the first frame");
    };
    receive_offered_file(tx, rx, dest_dir, allowed, file_name, file_size, blake3_hash).await
}

async fn receive_offered_file(
    mut tx: SendStream,
    mut rx: RecvStream,
    dest_dir: &Path,
    allowed: bool,
    file_name: String,
    file_size: u64,
    blake3_hash: [u8; 32],
) -> anyhow::Result<ReceivedFile> {
    use tokio::io::AsyncWriteExt;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicCloseClass {
    StillOpen,
    HostUpdatingRestart,
    ExplicitUserDisconnect,
    UnexpectedNetworkDrop,
}

pub fn classify_quic_close_text(dbg: &str, disp: &str) -> QuicCloseClass {
    if dbg.contains(aether_proto::DISCONNECT_REASON_HOST_UPDATING)
        || disp.contains(aether_proto::DISCONNECT_REASON_HOST_UPDATING)
    {
        return QuicCloseClass::HostUpdatingRestart;
    }
    if dbg.contains(aether_proto::DISCONNECT_REASON_TRANSPORT_INTERRUPTED)
        || disp.contains(aether_proto::DISCONNECT_REASON_TRANSPORT_INTERRUPTED)
    {
        return QuicCloseClass::UnexpectedNetworkDrop;
    }
    if dbg.contains("LocallyClosed")
        || dbg.contains("host disconnected")
        || disp.contains("host disconnected")
        || dbg.contains("viewer disconnected")
        || disp.contains("viewer disconnected")
        || dbg.contains("mismatch")
        || disp.contains("mismatch")
    {
        return QuicCloseClass::ExplicitUserDisconnect;
    }
    QuicCloseClass::UnexpectedNetworkDrop
}

/// Inspects `conn.close_reason()` and classifies whether the disconnect was an explicit user
/// disconnect, a Host self-update restart, or an unexpected transient network/relay drop.
pub fn classify_quic_close(conn: &QuicConnection) -> (String, QuicCloseClass) {
    let Some(reason) = conn.close_reason() else {
        return ("open".to_string(), QuicCloseClass::StillOpen);
    };
    let dbg = format!("{reason:?}");
    let disp = format!("{reason}");
    let class = classify_quic_close_text(&dbg, &disp);
    (dbg, class)
}

pub async fn write_control_msg(tx: &mut SendStream, msg: &ControlMessage) -> anyhow::Result<()> {
    let framed = msg.encode_framed()?;
    tx.write_all(&framed).await?;
    Ok(())
}

/// Bounded variant of [`write_control_msg`] that never blocks indefinitely on a wedged BiStream #0
/// send window. On a genuine write timeout (`timeout` elapsed mid-write), resets the QUIC send
/// stream cleanly (`tx.reset(2)`) so subsequent writers can never interleave a corrupted frame.
pub async fn write_control_msg_bounded(
    tx: &mut SendStream,
    msg: &ControlMessage,
    timeout: Duration,
) -> anyhow::Result<()> {
    let framed = msg.encode_framed()?;
    match tokio::time::timeout(timeout, tx.write_all(&framed)).await {
        Ok(res) => Ok(res?),
        Err(_) => {
            let _ = tx.reset(2u32.into());
            anyhow::bail!("control stream write timed out after {}ms", timeout.as_millis());
        }
    }
}

/// Acquires a shared BiStream #0 `ctrl_tx` mutex with bounded lock wait (`lock_timeout`,
/// cancellation-safe) and writes `msg` via [`write_control_msg_bounded`].
pub async fn write_control_msg_locked_bounded(
    ctrl_tx: &tokio::sync::Mutex<SendStream>,
    msg: &ControlMessage,
    lock_timeout: Duration,
    write_timeout: Duration,
) -> anyhow::Result<()> {
    let mut guard = tokio::time::timeout(lock_timeout, ctrl_tx.lock())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "control stream lock wait timed out after {}ms",
                lock_timeout.as_millis()
            )
        })?;
    write_control_msg_bounded(&mut guard, msg, write_timeout).await
}

/// Strict pre-authentication control frame byte ceiling (`4 KiB`): sufficient for `Hello`,
/// `Spake2*`, `DualPake*`, `TrustedAuth*`, and `AuthResult`, while blocking 1 MiB pre-auth
/// heap-amplification probes.
pub const MAX_PREAUTH_FRAME_LEN: usize = 4 * 1024;

pub async fn read_control_msg(rx: &mut RecvStream) -> anyhow::Result<ControlMessage> {
    read_control_msg_bounded(rx, ControlMessage::MAX_FRAME_LEN).await
}

/// Consecutive control frames that may fail payload decoding before the stream is treated as
/// desynchronized (or the peer as protocol-incompatible) and the session is torn down.
const MAX_CONSECUTIVE_CONTROL_DECODE_FAILURES: u32 = 10;

/// Outcome of applying the skip-vs-fatal policy to one already fully-received, length-delimited
/// control frame payload. Kept separate from [`read_control_msg_bounded`]'s async I/O purely so
/// the policy itself is unit-testable without standing up a real `RecvStream`.
#[derive(Debug)]
enum ControlFrameDecodeOutcome {
    Decoded(ControlMessage),
    /// Payload failed to decode but the stream stays byte-aligned (the frame was read in full by
    /// its length prefix); the caller should read and attempt the next frame.
    SkippedUndecodable,
    Fatal(anyhow::Error),
}

/// Decides what to do with one fully-received control frame payload: a decode failure (e.g. an
/// unknown enum variant sent by a newer peer) is logged and skipped, bumping
/// `consecutive_failures`, UNLESS that counter reaches [`MAX_CONSECUTIVE_CONTROL_DECODE_FAILURES`]
/// -- at which point the stream is treated as desynchronized (or the peer genuinely
/// protocol-incompatible) and the error becomes fatal. Any other decode error (currently only
/// [`ProtoError::FrameTooLarge`], unreachable through [`read_control_msg_bounded`] since its
/// caller already enforces the same size limit before this is ever called, but kept fatal as
/// defense in depth) is never treated as skippable.
fn decode_control_frame_payload(
    payload: &[u8],
    frame_len: usize,
    consecutive_failures: &mut u32,
) -> ControlFrameDecodeOutcome {
    match ControlMessage::decode_payload(payload) {
        Ok(msg) => {
            *consecutive_failures = 0;
            ControlFrameDecodeOutcome::Decoded(msg)
        }
        Err(ProtoError::Codec(err)) => {
            *consecutive_failures += 1;
            let failures = *consecutive_failures;
            tracing::warn!(
                frame_len,
                consecutive_decode_failures = failures,
                "skipping undecodable control frame ({frame_len} bytes, peer may run a newer protocol version): {err}"
            );
            if failures >= MAX_CONSECUTIVE_CONTROL_DECODE_FAILURES {
                ControlFrameDecodeOutcome::Fatal(anyhow::anyhow!(
                    "control stream desynchronized: {failures} consecutive frames failed to decode"
                ))
            } else {
                ControlFrameDecodeOutcome::SkippedUndecodable
            }
        }
        Err(err) => ControlFrameDecodeOutcome::Fatal(err.into()),
    }
}

/// Reads a length-prefixed [`ControlMessage`] enforcing `max_len` AND growing the receive buffer
/// incrementally in `<= 16 KiB` chunks so a forged 4-byte length header can never force an
/// immediate 1 MiB upfront allocation before data actually arrives.
///
/// Frame-level failures (length prefix I/O, oversized frame, payload I/O) stay fatal. A fully
/// received frame whose payload fails to decode (e.g. an unknown enum variant from a newer peer)
/// is logged and skipped so protocol evolution does not tear down the whole session; see
/// [`decode_control_frame_payload`] (separately unit-tested) for the exact skip-vs-fatal policy.
pub async fn read_control_msg_bounded(
    rx: &mut RecvStream,
    max_len: usize,
) -> anyhow::Result<ControlMessage> {
    let mut consecutive_decode_failures = 0u32;
    loop {
        let mut len_buf = [0u8; 4];
        rx.read_exact(&mut len_buf)
            .await
            .context("control stream closed")?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        let effective_limit = max_len.min(ControlMessage::MAX_FRAME_LEN);
        if frame_len > effective_limit {
            anyhow::bail!(
                "control frame length {frame_len} exceeds safety limit {effective_limit}"
            );
        }
        let mut payload = Vec::with_capacity(frame_len.min(16 * 1024));
        let mut remaining = frame_len;
        let mut chunk = [0u8; 16 * 1024];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            rx.read_exact(&mut chunk[..want]).await?;
            payload.extend_from_slice(&chunk[..want]);
            remaining -= want;
        }
        match decode_control_frame_payload(&payload, frame_len, &mut consecutive_decode_failures) {
            ControlFrameDecodeOutcome::Decoded(msg) => return Ok(msg),
            ControlFrameDecodeOutcome::SkippedUndecodable => continue,
            ControlFrameDecodeOutcome::Fatal(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::derive_short_code_from_pubkey;

    #[test]
    fn direct_path_ip_hint_only_for_no_nat_ambiguity_direct_kinds() {
        let mk = |is_direct: bool, mode_label: &'static str, peer_addr: &str| ActivePathStats {
            is_direct,
            rtt: Duration::from_millis(5),
            mode_label,
            peer_addr: peer_addr.to_string(),
        };
        assert_eq!(
            direct_path_ip_hint(&mk(true, "LAN", "192.168.1.5:3478")),
            Some("192.168.1.5".parse().unwrap())
        );
        assert_eq!(
            direct_path_ip_hint(&mk(true, "VPN-Direct", "100.64.0.3:51820")),
            Some("100.64.0.3".parse().unwrap())
        );
        assert_eq!(
            direct_path_ip_hint(&mk(true, "P2P-v6", "[2408::1]:443")),
            Some("2408::1".parse().unwrap())
        );
        assert_eq!(
            direct_path_ip_hint(&mk(true, "P2P", "203.0.113.5:443")),
            None,
            "public IPv4 direct can be NAT-remapped per interface, so no hint"
        );
        assert_eq!(
            direct_path_ip_hint(&mk(false, "Relay", "203.0.113.5:443")),
            None,
            "a relayed path's remote address is the relay, not the peer"
        );
        assert_eq!(
            direct_path_ip_hint(&mk(true, "LAN", "not-a-valid-addr")),
            None,
            "falls back to the raw iroh debug string when socket_from_debug failed to parse it"
        );
    }

    #[test]
    fn decode_control_frame_payload_skips_unknown_variant_then_resyncs() {
        let mut failures = 0u32;

        // Simulates a frame sent by a newer peer carrying an enum variant this build does not
        // know about: bincode encodes the leading discriminant as a plain integer, so a buffer
        // whose first bytes are far beyond `ControlMessage`'s actual variant count can never
        // successfully decode, regardless of what follows.
        let unknown_variant_payload = [0xFFu8; 16];
        match decode_control_frame_payload(&unknown_variant_payload, 16, &mut failures) {
            ControlFrameDecodeOutcome::SkippedUndecodable => {}
            other => panic!("expected SkippedUndecodable, got {other:?}"),
        }
        assert_eq!(failures, 1);

        // The stream stays byte-aligned: the very next, fully valid frame decodes normally and
        // the consecutive-failure counter resets, proving a single unknown variant never tears
        // down the session.
        let framed = ControlMessage::RequestVideoPipelineRestart
            .encode_framed()
            .unwrap();
        let valid_payload = &framed[4..]; // strip the 4-byte length prefix `encode_framed` adds
        match decode_control_frame_payload(valid_payload, valid_payload.len(), &mut failures) {
            ControlFrameDecodeOutcome::Decoded(ControlMessage::RequestVideoPipelineRestart) => {}
            other => panic!("expected Decoded(RequestVideoPipelineRestart), got {other:?}"),
        }
        assert_eq!(failures, 0);
    }

    #[test]
    fn decode_control_frame_payload_becomes_fatal_after_max_consecutive_failures() {
        let mut failures = 0u32;
        let garbage = [0xFFu8; 16];
        for attempt in 1..MAX_CONSECUTIVE_CONTROL_DECODE_FAILURES {
            match decode_control_frame_payload(&garbage, 16, &mut failures) {
                ControlFrameDecodeOutcome::SkippedUndecodable => {}
                other => panic!("expected SkippedUndecodable on attempt {attempt}, got {other:?}"),
            }
        }
        assert_eq!(failures, MAX_CONSECUTIVE_CONTROL_DECODE_FAILURES - 1);

        match decode_control_frame_payload(&garbage, 16, &mut failures) {
            ControlFrameDecodeOutcome::Fatal(_) => {}
            other => panic!(
                "expected Fatal at the {MAX_CONSECUTIVE_CONTROL_DECODE_FAILURES}th consecutive \
                 failure, got {other:?}"
            ),
        }
        assert_eq!(failures, MAX_CONSECUTIVE_CONTROL_DECODE_FAILURES);
    }

    #[test]
    fn decode_control_frame_payload_oversized_frame_is_fatal_not_skipped() {
        // `ControlMessage::decode_payload`'s own internal `MAX_FRAME_LEN` guard is unreachable
        // through `read_control_msg_bounded` today (its caller already enforces the same limit
        // before ever calling this), but if that ever changed it must stay fatal -- a forged
        // giant length header is exactly the kind of attack the surrounding bounded reader
        // exists to stop, and must never be swallowed as a routine "newer peer" skip.
        let mut failures = 0u32;
        let oversized = vec![0u8; ControlMessage::MAX_FRAME_LEN + 1];
        match decode_control_frame_payload(&oversized, oversized.len(), &mut failures) {
            ControlFrameDecodeOutcome::Fatal(_) => {}
            other => panic!("expected Fatal for an oversized payload, got {other:?}"),
        }
        assert_eq!(
            failures, 0,
            "FrameTooLarge must not increment the decode-failure counter"
        );
    }

    #[test]
    fn test_classify_quic_close_text() {
        assert_eq!(
            classify_quic_close_text(
                "ApplicationClosed(ApplicationClose { error_code: 1, reason: b\"aether_host_self_updating_reconnect\" })",
                "connection closed by peer: aether_host_self_updating_reconnect"
            ),
            QuicCloseClass::HostUpdatingRestart
        );
        assert_eq!(
            classify_quic_close_text(
                "ApplicationClosed(ApplicationClose { error_code: 1, reason: b\"aether_transport_interrupted_reconnect\" })",
                "connection closed by peer: aether_transport_interrupted_reconnect"
            ),
            QuicCloseClass::UnexpectedNetworkDrop
        );
        assert_eq!(
            classify_quic_close_text(
                "ApplicationClosed(ApplicationClose { error_code: 1, reason: b\"host disconnected\" })",
                "connection closed by peer: host disconnected"
            ),
            QuicCloseClass::ExplicitUserDisconnect
        );
        assert_eq!(
            classify_quic_close_text("LocallyClosed", "closed"),
            QuicCloseClass::ExplicitUserDisconnect
        );
        assert_eq!(
            classify_quic_close_text("TimedOut", "timed out"),
            QuicCloseClass::UnexpectedNetworkDrop
        );
        assert_eq!(
            classify_quic_close_text("Reset", "connection reset"),
            QuicCloseClass::UnexpectedNetworkDrop
        );
    }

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

        // Private LAN IPv4 first, then global IPv6 (no NAT), then public IPv4 (needs hole punching)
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
                "[2408:8207:100::1]:5000".parse().unwrap(),
                "203.0.113.10:5000".parse().unwrap(),
            ]
        );

        // Teredo and site-local IPv6 are dropped; ULA sorts ahead of global IPv6
        let v6: Vec<SocketAddr> = vec![
            "[2001:0:4136:e378::1]:5000".parse().unwrap(),
            "[fec0::1]:5000".parse().unwrap(),
            "[2408:8207:100::1]:5000".parse().unwrap(),
            "[fd12:3456::1]:5000".parse().unwrap(),
        ];
        assert_eq!(
            filter_advertisable_addrs(v6),
            vec![
                "[fd12:3456::1]:5000".parse().unwrap(),
                "[2408:8207:100::1]:5000".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn test_public_candidate_summary() {
        let p = |s: &str| -> SocketAddr { s.parse().unwrap() };
        assert_eq!(public_candidate_summary([p("192.168.1.2:1")]), "none");
        assert_eq!(public_candidate_summary([p("100.80.1.2:1")]), "IPv4(CGNAT)");
        assert_eq!(
            public_candidate_summary([p("203.0.113.9:1"), p("[2408:8207::1]:1")]),
            "IPv4+IPv6"
        );
        assert_eq!(
            public_candidate_summary([p("[fd00::1]:1"), p("[2408:8207::1]:1")]),
            "IPv6"
        );
    }

    #[test]
    fn test_same_lan_heuristic() {
        let p = |s: &str| -> SocketAddr { s.parse().unwrap() };
        assert!(same_lan(&p("192.168.1.10:1"), &p("192.168.1.20:2")));
        assert!(!same_lan(&p("192.168.1.10:1"), &p("192.168.2.20:2")));
        assert!(same_lan(&p("10.0.5.1:1"), &p("10.0.9.2:2")));
        assert!(!same_lan(&p("10.0.5.1:1"), &p("10.1.9.2:2")));
        assert!(!same_lan(&p("192.168.1.10:1"), &p("203.0.113.5:2")));
        assert!(same_lan(&p("[2408:8207:1:2::a]:1"), &p("[2408:8207:1:2::b]:2")));
        assert!(!same_lan(&p("[2408:8207:1:2::a]:1"), &p("[2408:8207:1:3::b]:2")));
        assert!(!same_lan(&p("192.168.1.10:1"), &p("[2408:8207:1:2::b]:2")));
    }

    #[test]
    fn test_direct_path_label_classifies_lan_p2p_and_ipv6() {
        assert_eq!(direct_path_label(&"192.168.1.5:1".parse().unwrap()), "LAN");
        assert_eq!(direct_path_label(&"100.80.1.2:1".parse().unwrap()), "VPN-Direct");
        assert_eq!(direct_path_label(&"25.10.20.30:1".parse().unwrap()), "VPN-Direct");
        assert_eq!(direct_path_label(&"26.10.20.30:1".parse().unwrap()), "VPN-Direct");
        assert_eq!(
            direct_path_label(&"[fd7a:115c:a1e0:ab12::1]:1".parse().unwrap()),
            "VPN-Direct"
        );
        assert_eq!(direct_path_label(&"203.0.113.10:1".parse().unwrap()), "P2P");
        assert_eq!(direct_path_label(&"[2408:8207::1]:1".parse().unwrap()), "P2P-v6");
        assert_eq!(direct_path_label(&"[fd00::1]:1".parse().unwrap()), "LAN");
        assert_eq!(
            socket_from_debug("Ip([2408:8207::1]:443)"),
            Some("[2408:8207::1]:443".parse().unwrap())
        );
        assert_eq!(
            socket_from_debug("Ip(10.0.0.2:7)"),
            Some("10.0.0.2:7".parse().unwrap())
        );
    }

    #[test]
    fn test_tailscale_and_overlay_vpn_recognition() {
        let p = |s: &str| -> SocketAddr { s.parse().unwrap() };
        assert!(same_overlay_vpn(&p("100.64.1.10:1"), &p("100.110.25.8:2")));
        assert!(!same_overlay_vpn(&p("100.64.1.10:1"), &p("192.168.1.20:2")));
        assert!(same_overlay_vpn(
            &p("[fd7a:115c:a1e0:1::a]:1"),
            &p("[fd7a:115c:a1e0:2::b]:2")
        ));
        assert!(!same_overlay_vpn(
            &p("[fd7a:115c:a1e0:1::a]:1"),
            &p("[fd12:3456:789a:2::b]:2")
        ));
        assert!(same_overlay_vpn(&p("10.144.0.2:1"), &p("10.147.8.9:2")));
        assert!(same_overlay_vpn(&p("172.16.0.2:1"), &p("172.31.8.9:2")));
        assert!(!same_overlay_vpn(&p("192.168.1.2:1"), &p("192.168.2.9:2")));

        // Priority: Physical LAN (0) < Overlay/ULA (1) < Global IPv6 (2) < Public IPv4 (3)
        let mixed = vec![
            p("203.0.113.10:5000"),
            p("[2408:8207::1]:5000"),
            p("100.80.1.2:5000"),
            p("[fd7a:115c:a1e0:1::1]:5000"),
            p("192.168.1.50:5000"),
        ];
        assert_eq!(
            filter_advertisable_addrs(mixed),
            vec![
                p("192.168.1.50:5000"),
                p("100.80.1.2:5000"),
                p("[fd7a:115c:a1e0:1::1]:5000"),
                p("[2408:8207::1]:5000"),
                p("203.0.113.10:5000"),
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
            alias: "Workstation".into(),
            favorite: true,
            last_status: "Online".into(),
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

    #[tokio::test]
    async fn test_dual_path_input_survives_dead_stream_without_stalling() {
        use aether_proto::{InputOrderer, MouseButtonKind};

        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id)
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let ticket = host.export_direct_ticket();
        let pass = Arc::new(RwLock::new("888999".to_string()));
        let host_accept = {
            let host = host.clone();
            let pass = pass.clone();
            tokio::spawn(async move {
                host.accept_host_session(pass, 1920, 1080, 1)
                    .await
                    .unwrap()
                    .unwrap()
            })
        };

        let vs = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "888999"),
        )
        .await
        .expect("viewer connect timed out")
        .expect("viewer connect should succeed");
        let hs = host_accept.await.unwrap();

        let (frame_tx, mut frame_rx) =
            tokio::sync::mpsc::unbounded_channel::<(SequencedInputFrame, bool)>();
        let conn_dgram = hs.conn.clone();
        let dgram_tx = frame_tx.clone();
        let dgram_reader = tokio::spawn(async move {
            while let Ok(d) = ViewerSession::next_datagram(&conn_dgram).await {
                if let IncomingDatagram::UrgentInput(f) = d {
                    if dgram_tx.send((f, true)).is_err() {
                        break;
                    }
                }
            }
        });

        let conn_uni = hs.conn.clone();
        let uni_reader = tokio::spawn(async move {
            // Read just one frame on the first UniStream, then abort it with STOP_SENDING and stop
            // draining any subsequent stream to simulate a broken/stalled stream mid-session!
            if let Ok(mut rx) = conn_uni.accept_uni().await {
                if let Ok(f) = HostSession::recv_sequenced_input(&mut rx).await {
                    let _ = frame_tx.send((f, false));
                }
                let _ = rx.stop(1u32.into());
            }
        });

        let mut sender = DualPathInputSender::new(vs.conn.clone(), vs.input_tx);

        // Send initial move + click, wait briefly for STOP_SENDING to hit, then send moves + wheel + click + key.
        tokio::time::timeout(Duration::from_millis(500), async {
            sender
                .send(InputEvent::MouseMove {
                    norm_x: 1000,
                    norm_y: 2000,
                })
                .await
                .unwrap();
            sender
                .send(InputEvent::MouseButton {
                    button: MouseButtonKind::Left,
                    pressed: true,
                    norm_x: 1000,
                    norm_y: 2000,
                })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            sender
                .send(InputEvent::MouseMove {
                    norm_x: 5000,
                    norm_y: 6000,
                })
                .await
                .unwrap();
            sender
                .send(InputEvent::MouseWheel {
                    delta_x: 0,
                    delta_y: 120,
                })
                .await
                .unwrap();
            sender
                .send(InputEvent::MouseButton {
                    button: MouseButtonKind::Left,
                    pressed: false,
                    norm_x: 5000,
                    norm_y: 6000,
                })
                .await
                .unwrap();
            sender
                .send(InputEvent::KeyScanCode {
                    scan_code: 0x1E,
                    extended: false,
                    pressed: true,
                })
                .await
                .unwrap();
            sender
                .send(InputEvent::KeyScanCode {
                    scan_code: 0x1E,
                    extended: false,
                    pressed: false,
                })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            sender
                .send(InputEvent::MouseMove {
                    norm_x: 9000,
                    norm_y: 9000,
                })
                .await
                .unwrap();
        })
        .await
        .expect("DualPathInputSender::send must never hang when UniStream stalls or resets");

        let mut orderer = InputOrderer::new();
        let mut admitted: Vec<InputEvent> = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(30), frame_rx.recv()).await {
                Ok(Some((f, via_dgram))) => {
                    admitted.extend(orderer.push(f, via_dgram, Instant::now()));
                }
                _ => {
                    admitted.extend(orderer.flush_expired(Instant::now()));
                    let has_final_move = admitted.iter().any(|e| {
                        matches!(
                            e,
                            InputEvent::MouseMove {
                                norm_x: 9000,
                                norm_y: 9000
                            }
                        )
                    });
                    let buttons = admitted
                        .iter()
                        .filter(|e| matches!(e, InputEvent::MouseButton { .. }))
                        .count();
                    let keys = admitted
                        .iter()
                        .filter(|e| matches!(e, InputEvent::KeyScanCode { .. }))
                        .count();
                    if has_final_move && buttons >= 2 && keys >= 2 {
                        break;
                    }
                }
            }
        }

        assert!(
            admitted.iter().any(|e| matches!(
                e,
                InputEvent::MouseMove {
                    norm_x: 9000,
                    norm_y: 9000
                }
            )),
            "expected post-stall MouseMove to arrive via datagram/stream, got {admitted:?}"
        );
        assert_eq!(
            admitted
                .iter()
                .filter(|e| matches!(e, InputEvent::MouseWheel { delta_y: 120, .. }))
                .count(),
            1,
            "expected MouseWheel to execute exactly once, got {admitted:?}"
        );
        assert_eq!(
            admitted
                .iter()
                .filter(|e| matches!(e, InputEvent::MouseButton { .. }))
                .count(),
            2,
            "expected press+release once each without deadlock, got {admitted:?}"
        );
        assert_eq!(
            admitted
                .iter()
                .filter(|e| matches!(e, InputEvent::KeyScanCode { .. }))
                .count(),
            2,
            "expected key down+up once each without deadlock, got {admitted:?}"
        );

        dgram_reader.abort();
        uni_reader.abort();
        vs.conn.close(0u32.into(), b"done");
        hs.conn.close(0u32.into(), b"done");
    }

    #[test]
    fn test_qad_pinned_cert_verifier_rejects_mismatch() {
        let cert = CertificateDer::from(b"valid-qad-cert-der".to_vec());
        let wrong_cert = CertificateDer::from(b"tampered-qad-cert-der".to_vec());
        let expected_hash = *blake3::hash(cert.as_ref()).as_bytes();

        let pinned = PinnedQadCerts::default();
        pinned.insert("119.91.57.197".to_string(), expected_hash);

        let verifier = PinnedOrWebPkiVerifier::new(
            pinned,
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .unwrap();

        let server_name = ServerName::try_from("119.91.57.197").unwrap();
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_000));
        assert!(verifier
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .is_ok());
        assert!(verifier
            .verify_server_cert(&wrong_cert, &[], &server_name, &[], now)
            .is_err());

        let v6_url = RelayUrl::from_str("http://[2001:db8::10]:3340/").unwrap();
        assert_eq!(relay_url_pin_key(&v6_url).as_deref(), Some("2001:db8::10"));
        let v6_sn = ServerName::try_from("2001:db8::10").unwrap();
        assert_eq!(server_name_pin_key(&v6_sn), "2001:db8::10");
    }

    #[tokio::test]
    async fn test_self_hosted_relay_qad_discovers_observed_addr() {
        use aether_relay::{RelayServer, RelayServerConfig};
        use std::sync::atomic::Ordering;

        let srv = RelayServer::spawn(RelayServerConfig {
            http_bind: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
        let expected_qad_port = srv.qad_addr().expect("QAD UDP port must be active").port();
        assert!(expected_qad_port > 0);
        let relay_url = format!("http://{}/", srv.local_addr());

        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind(host_id, None, Some(relay_url.clone()))
            .await
            .unwrap();
        let viewer = AetherNode::bind_viewer(viewer_id, None, Some(relay_url))
            .await
            .unwrap();

        assert_eq!(
            host.pinned_qad_certs
                .get("127.0.0.1")
                .as_ref()
                .map(hex::encode)
                .as_deref(),
            srv.qad_cert_blake3_hex(),
            "host should pin self-hosted QAD cert BLAKE3 fingerprint from /healthz"
        );

        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(host.endpoint.online(), viewer.endpoint.online());
        })
        .await
        .expect("endpoints failed to register with self-hosted relay");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if srv.stats().qad_connections.load(Ordering::Relaxed) >= 1
                && host.endpoint.addr().ip_addrs().next().is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let has_non_loopback_iface = host
            .endpoint
            .addr()
            .ip_addrs()
            .any(|addr| !addr.ip().is_loopback());
        let qad_conns = srv.stats().qad_connections.load(Ordering::Relaxed);
        if has_non_loopback_iface {
            assert!(
                qad_conns >= 1,
                "expected self-hosted QAD UDP endpoint to accept >= 1 probe, got {qad_conns}"
            );
            assert!(
                host.endpoint.addr().ip_addrs().next().is_some(),
                "expected endpoint addr to contain discovered/local IP addresses"
            );
        }

        host.endpoint.close().await;
        viewer.endpoint.close().await;
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_quic_immediate_ack_eliminates_25ms_delayed_ack_on_loopback() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id)
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let ticket = host.export_direct_ticket();
        let pass = Arc::new(RwLock::new("135790".to_string()));
        let host_accept = {
            let host = host.clone();
            let pass = pass.clone();
            tokio::spawn(async move {
                host.accept_host_session(pass, 1920, 1080, 1)
                    .await
                    .unwrap()
                    .unwrap()
            })
        };

        let vs = viewer
            .connect_viewer(&ticket, "135790")
            .await
            .expect("viewer connect_viewer");
        let hs = host_accept.await.unwrap();
        let v_conn = vs.conn;
        let h_conn = hs.conn;

        // Exchange 8 single-packet datagrams separated by 4 ms (forcing solitary packets that
        // would each suffer RFC 9000 25 ms delayed ACK if `AckFrequencyConfig` were absent).
        let mut min_rtt = Duration::MAX;
        for seq in 0..8u32 {
            v_conn
                .send_datagram(Bytes::copy_from_slice(&seq.to_le_bytes()))
                .unwrap();
            let _ = h_conn.read_datagram().await.unwrap();
            h_conn
                .send_datagram(Bytes::copy_from_slice(&seq.to_le_bytes()))
                .unwrap();
            let _ = v_conn.read_datagram().await.unwrap();
            if let Some(st) = active_path_stats(&v_conn) {
                min_rtt = min_rtt.min(st.rtt);
            }
            tokio::time::sleep(Duration::from_millis(4)).await;
        }

        let stats = active_path_stats(&v_conn).expect("active direct path stats");
        let observed_rtt = min_rtt.min(stats.rtt);
        assert!(
            observed_rtt < Duration::from_millis(20),
            "expected immediate QUIC ACK RTT < 20ms on loopback (vs 25ms+ delayed ACK), got {:?} (last {:?})",
            observed_rtt,
            stats.rtt
        );

        v_conn.close(0u32.into(), b"done");
        h_conn.close(0u32.into(), b"done");
        host.endpoint.close().await;
        viewer.endpoint.close().await;
    }

    #[tokio::test]
    async fn test_bidirectional_clipboard_image_and_nested_files_over_quic() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id)
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let ticket = host.export_direct_ticket();
        let pass = Arc::new(RwLock::new("246810".to_string()));
        let host_accept = {
            let host = host.clone();
            let pass = pass.clone();
            tokio::spawn(async move {
                host.accept_host_session(pass, 1920, 1080, 1)
                    .await
                    .unwrap()
                    .unwrap()
            })
        };

        let vs = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "246810"),
        )
        .await
        .unwrap()
        .unwrap();
        let hs = host_accept.await.unwrap();

        assert_ne!(vs.granted_caps & CAP_CLIPBOARD_MEDIA, 0);
        assert_ne!(hs.granted_caps & CAP_CLIPBOARD_MEDIA, 0);

        let tmp = std::env::temp_dir().join(format!("aether_quic_clip_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let src_dir = tmp.join("src_selection");
        let nested_sub = src_dir.join("ProjectFolder").join("sub");
        let empty_sub = src_dir.join("ProjectFolder").join("empty_dir");
        std::fs::create_dir_all(&nested_sub).unwrap();
        std::fs::create_dir_all(&empty_sub).unwrap();
        let file_top = src_dir.join("readme.txt");
        let file_zero = src_dir.join("empty.bin");
        let file_nested = nested_sub.join("code.rs");
        std::fs::write(&file_top, b"hello clipboard file sync!").unwrap();
        std::fs::write(&file_zero, b"").unwrap();
        std::fs::write(&file_nested, b"fn main() { println!(\"hi\"); }").unwrap();

        let host_cache = tmp.join("host_cache");
        let viewer_cache = tmp.join("viewer_cache");
        let dl_dir = tmp.join("downloads");

        // 1. Viewer -> Host lossless PNG clipboard image sync
        let fake_png = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4, 5, 6, 7, 8];
        let hs_conn = hs.conn.clone();
        let host_cache_clone = host_cache.clone();
        let dl_clone = dl_dir.clone();
        let host_recv_img = tokio::spawn(async move {
            let (tx, rx) = hs_conn.accept_bi().await.unwrap();
            handle_peer_bistream(tx, rx, &dl_clone, &host_cache_clone, true, true, true)
                .await
                .unwrap()
        });

        let gen = Arc::new(AtomicU64::new(1));
        let sent_ok = send_clipboard_image(&vs.conn, 320, 180, &fake_png, &gen, 1)
            .await
            .unwrap();
        assert!(sent_ok);
        match host_recv_img.await.unwrap() {
            IncomingTransferOutcome::ClipboardImage {
                width,
                height,
                png_bytes,
            } => {
                assert_eq!((width, height), (320, 180));
                assert_eq!(png_bytes, fake_png);
            }
            other => panic!("expected ClipboardImage, got {other:?}"),
        }

        // 2. Host -> Viewer multi-file + nested folder + 0-byte file clipboard sync
        let vs_conn = vs.conn.clone();
        let viewer_cache_clone = viewer_cache.clone();
        let dl_viewer = dl_dir.clone();
        let viewer_recv_files = tokio::spawn(async move {
            let (tx, rx) = vs_conn.accept_bi().await.unwrap();
            handle_peer_bistream(
                tx,
                rx,
                &dl_viewer,
                &viewer_cache_clone,
                true,
                true,
                false, // Viewer must never allow browse/pull, only clipboard offers!
            )
            .await
            .unwrap()
        });

        let selection = vec![
            file_top.clone(),
            file_zero.clone(),
            src_dir.join("ProjectFolder"),
        ];
        let count = send_clipboard_files(&hs.conn, &selection, &gen, 1, |_, _| {})
            .await
            .unwrap();
        assert_eq!(count, Some(3));

        match viewer_recv_files.await.unwrap() {
            IncomingTransferOutcome::ClipboardFiles {
                top_level_paths,
                total_bytes,
            } => {
                assert_eq!(top_level_paths.len(), 3);
                assert_eq!(
                    total_bytes,
                    (b"hello clipboard file sync!".len()
                        + b"fn main() { println!(\"hi\"); }".len()) as u64
                );
                let batch_parent = top_level_paths[0].parent().unwrap();
                assert_eq!(
                    std::fs::read(batch_parent.join("readme.txt")).unwrap(),
                    b"hello clipboard file sync!"
                );
                assert_eq!(std::fs::read(batch_parent.join("empty.bin")).unwrap(), b"");
                assert_eq!(
                    std::fs::read(
                        batch_parent
                            .join("ProjectFolder")
                            .join("sub")
                            .join("code.rs")
                    )
                    .unwrap(),
                    b"fn main() { println!(\"hi\"); }"
                );
                assert!(batch_parent
                    .join("ProjectFolder")
                    .join("empty_dir")
                    .is_dir());
            }
            other => panic!("expected ClipboardFiles, got {other:?}"),
        }

        // 3. Preemptive cancellation when a newer Ctrl+C bumps active_gen
        gen.store(2, Ordering::Relaxed);
        assert_eq!(
            send_clipboard_image(&vs.conn, 320, 180, &fake_png, &gen, 1)
                .await
                .unwrap(),
            false
        );
        assert_eq!(
            send_clipboard_files(&hs.conn, &selection, &gen, 1, |_, _| {})
                .await
                .unwrap(),
            None
        );

        // 4. Security check: Viewer (allow_browse_pull = false) refuses Host directory listing
        let vs_sec_conn = vs.conn.clone();
        let viewer_cache_sec = viewer_cache.clone();
        let dl_sec = dl_dir.clone();
        let viewer_sec_task = tokio::spawn(async move {
            let (tx, rx) = vs_sec_conn.accept_bi().await.unwrap();
            handle_peer_bistream(tx, rx, &dl_sec, &viewer_cache_sec, true, true, false)
                .await
                .unwrap()
        });
        match list_remote_dir(&hs.conn, None).await.unwrap() {
            FileTransferFrame::ListDirResponse { ok, .. } => assert!(!ok),
            other => panic!("expected declined ListDirResponse, got {other:?}"),
        }
        viewer_sec_task.await.unwrap();

        vs.conn.close(0u32.into(), b"done");
        hs.conn.close(0u32.into(), b"done");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_trusted_whitelist_empty_passcode_and_manual_approval_gate() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let expected_viewer_code = viewer_id.short_code().to_string();
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id.clone())
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let tmp = std::env::temp_dir().join(format!(
            "aether_net_whitelist_approval_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let trust_store = Arc::new(TrustedPeerStore::with_path(tmp.join("trusted_peers.json")));
        trust_store
            .trust_pubkey(&viewer_id.public_bytes(), "Whitelisted PC".into())
            .unwrap();

        let ticket = host.export_direct_ticket();
        let pass = Arc::new(RwLock::new("918273".to_string()));

        // 1. Whitelisted Viewer connects directly with empty passcode when manual approval approves.
        let expected_code_clone = expected_viewer_code.clone();
        let approve_handler: ManualApprovalHandler = Arc::new(move |req| {
            let expected = expected_code_clone.clone();
            Box::pin(async move {
                assert!(req.via_trusted_whitelist);
                assert_eq!(req.viewer_short_code, expected);
                ManualApprovalDecision::Approved
            })
        });
        let host_accept_ok = {
            let host = host.clone();
            let pass = pass.clone();
            let trust = trust_store.clone();
            tokio::spawn(async move {
                host.accept_host_session_with_policy(
                    pass,
                    None,
                    Some(trust),
                    Some(approve_handler),
                    1920,
                    1080,
                    1,
                )
                .await
                .unwrap()
                .unwrap()
            })
        };
        let vs = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, ""),
        )
        .await
        .unwrap()
        .expect("whitelisted viewer with empty passcode should succeed when approved");
        let hs = host_accept_ok.await.unwrap();
        assert_ne!(vs.granted_caps & CAP_MANUAL_APPROVAL_NOTICE, 0);
        vs.conn.close(0u32.into(), b"done");
        hs.conn.close(0u32.into(), b"done");

        // 2. When Host manual approval declines, Viewer receives AUTH_REJECT_MANUAL_DECLINED.
        let decline_handler: ManualApprovalHandler = Arc::new(|_req| {
            Box::pin(async move { ManualApprovalDecision::Declined })
        });
        let host_accept_deny = {
            let host = host.clone();
            let pass = pass.clone();
            let trust = trust_store.clone();
            tokio::spawn(async move {
                host.accept_host_session_with_policy(
                    pass,
                    None,
                    Some(trust),
                    Some(decline_handler),
                    1920,
                    1080,
                    1,
                )
                .await
            })
        };
        let denied_err = match tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, ""),
        )
        .await
        .unwrap()
        {
            Ok(_) => panic!("declined manual approval must reject viewer"),
            Err(err) => err,
        };
        assert!(
            denied_err.to_string().contains(AUTH_REJECT_MANUAL_DECLINED),
            "expected {AUTH_REJECT_MANUAL_DECLINED}, got: {denied_err}"
        );
        assert!(host_accept_deny.await.unwrap().is_err());

        host.endpoint.close().await;
        viewer.endpoint.close().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn ephemeral_viewer_transport_key_authenticates_trusted_and_pake_preserving_identity() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_ephemeral_viewer_for_test(viewer_id.clone())
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        assert_ne!(
            viewer.endpoint.id().as_bytes(),
            &viewer_id.public_bytes(),
            "viewer must use an ephemeral QUIC transport key distinct from its persistent DeviceIdentity"
        );

        let ticket = host.export_direct_ticket();
        let pass = Arc::new(RwLock::new("654321".to_string()));

        // 1. SPAKE2+ authentication succeeds and records the Viewer's persistent DeviceIdentity.
        let host_pake = {
            let host = host.clone();
            let pass = pass.clone();
            tokio::spawn(async move {
                host.accept_host_session_with_policy(pass, None, None, None, 1920, 1080, 1)
                    .await
                    .unwrap()
                    .unwrap()
            })
        };
        let vs_pake = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "654321"),
        )
        .await
        .unwrap()
        .expect("ephemeral transport viewer must authenticate via SPAKE2+");
        let hs_pake = host_pake.await.unwrap();
        assert_eq!(hs_pake.viewer_id.as_bytes(), &viewer_id.public_bytes());
        vs_pake.conn.close(0u32.into(), b"done");
        hs_pake.conn.close(0u32.into(), b"done");

        // 2. TrustedPeerStore Ed25519 zero-passcode authentication succeeds and preserves persistent identity.
        let tmp = std::env::temp_dir().join(format!(
            "aether_net_ephem_trusted_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let trust_store = Arc::new(TrustedPeerStore::with_path(tmp.join("trusted_peers.json")));
        trust_store
            .trust_pubkey(&viewer_id.public_bytes(), "Ephemeral Viewer PC".into())
            .unwrap();
        let host_trusted = {
            let host = host.clone();
            let pass = pass.clone();
            let trust = trust_store.clone();
            tokio::spawn(async move {
                host.accept_host_session_with_policy(pass, None, Some(trust), None, 1920, 1080, 1)
                    .await
                    .unwrap()
                    .unwrap()
            })
        };
        let vs_trusted = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, ""),
        )
        .await
        .unwrap()
        .expect("ephemeral transport viewer must authenticate via TrustedPeerStore");
        let hs_trusted = host_trusted.await.unwrap();
        assert_eq!(hs_trusted.viewer_id.as_bytes(), &viewer_id.public_bytes());
        vs_trusted.conn.close(0u32.into(), b"done");
        hs_trusted.conn.close(0u32.into(), b"done");

        host.shutdown().await;
        viewer.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_dual_pake_unattended_and_temp_passcode_roundtrip() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id)
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let ticket = host.export_direct_ticket();
        assert!(
            ticket.starts_with("aether://") && ticket.len() <= 96,
            "expected compact encrypted ticket <= 96 chars, got {} ({ticket})",
            ticket.len()
        );

        let temp_pass = Arc::new(RwLock::new("246810".to_string()));
        let unatt_pass = Arc::new(RwLock::new(Some("My Unattended@2026!".to_string())));

        let host_task = {
            let host = host.clone();
            let temp = temp_pass.clone();
            let unatt = unatt_pass.clone();
            tokio::spawn(async move {
                // 1. Unattended password succeeds
                let s1 = host
                    .accept_host_session_with_auth(temp.clone(), Some(unatt.clone()), None, 1920, 1080, 1)
                    .await
                    .unwrap()
                    .unwrap();
                let _ = s1.conn.closed().await;
                // 2. Temporary 6-digit password succeeds on the same DualPake host
                let s2 = host
                    .accept_host_session_with_auth(temp.clone(), Some(unatt.clone()), None, 1920, 1080, 1)
                    .await
                    .unwrap()
                    .unwrap();
                let _ = s2.conn.closed().await;
                // 3. Wrong password is explicitly rejected (never dual pake timeout!)
                let r3 = host
                    .accept_host_session_with_auth(temp, Some(unatt), None, 1920, 1080, 1)
                    .await;
                assert!(r3.is_err());
            })
        };

        let vs1 = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "My Unattended@2026!"),
        )
        .await
        .expect("unattended connect timed out")
        .expect("unattended passcode must succeed");
        assert_ne!(vs1.granted_caps & CAP_AV1_CODEC, 0);
        assert_ne!(vs1.granted_caps & CAP_INTRA_REFRESH, 0);
        assert_ne!(vs1.granted_caps & CAP_VIDEO_PAUSE, 0);
        vs1.conn.close(0u32.into(), b"done1");
        drop(vs1);

        let vs2 = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "246810"),
        )
        .await
        .expect("temp connect timed out")
        .expect("temp passcode must succeed on DualPake host");
        vs2.conn.close(0u32.into(), b"done2");
        drop(vs2);

        let err3 = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "wrong-password"),
        )
        .await
        .expect("wrong passcode timed out")
        .err()
        .expect("wrong passcode must be rejected");
        let msg3 = format!("{err3:#}");
        assert!(
            msg3.contains(AUTH_REJECT_INVALID_DUAL_PASSCODE),
            "expected explicit dual-pake rejection, got: {msg3}"
        );

        tokio::time::timeout(Duration::from_secs(5), host_task)
            .await
            .expect("host task timed out")
            .unwrap();
        host.shutdown().await;
        viewer.shutdown().await;
    }

    #[tokio::test]
    async fn test_pure_lan_ip_direct_connect_roundtrip() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id.clone())
            .await
            .unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id)
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let ep_lan = host.endpoint().clone();
        let disc_addr = lan_discovery::spawn_host_responder_on_addr(
            "127.0.0.1:0".parse().unwrap(),
            host.endpoint().clone(),
            host_id.short_code().to_string(),
            hex::encode(host_id.public_bytes()),
            move || ep_lan.addr().ip_addrs().copied().collect(),
        )
        .await
        .unwrap();

        let temp_pass = Arc::new(RwLock::new("777888".to_string()));
        let unatt_pass = Arc::new(RwLock::new(Some("LanDirectSecret".to_string())));
        let host_task = {
            let host = host.clone();
            tokio::spawn(async move {
                let hs = host
                    .accept_host_session_with_auth(temp_pass, Some(unatt_pass), None, 2560, 1440, 1)
                    .await
                    .unwrap()
                    .unwrap();
                let _ = hs.conn.closed().await;
            })
        };

        let target_ip_str = format!("127.0.0.1:{}", disc_addr.port());
        let vs = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&target_ip_str, "LanDirectSecret"),
        )
        .await
        .expect("pure LAN IP connect timed out")
        .expect("pure LAN IP connect must succeed with unattended password");
        assert_eq!((vs.desktop_width, vs.desktop_height), (2560, 1440));
        vs.conn.close(0u32.into(), b"bye");
        drop(vs);

        tokio::time::timeout(Duration::from_secs(5), host_task)
            .await
            .expect("host task timed out")
            .unwrap();
        host.shutdown().await;
        viewer.shutdown().await;
    }

    #[tokio::test]
    async fn test_terminal_list_shells_roundtrip() {
        let host_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let viewer_id = Arc::new(DeviceIdentity::generate_ephemeral());
        let host = AetherNode::bind_direct_only_for_test(host_id).await.unwrap();
        let viewer = AetherNode::bind_direct_only_for_test(viewer_id)
            .await
            .unwrap();
        wait_for_bound_addrs(&host).await;

        let ticket = host.export_direct_ticket();
        let pass = Arc::new(RwLock::new("334455".to_string()));
        let host_task = {
            let host = host.clone();
            let pass = pass.clone();
            tokio::spawn(async move {
                let hs = host
                    .accept_host_session_with_auth(pass, None, None, 1920, 1080, 1)
                    .await
                    .unwrap()
                    .unwrap();
                let (tx, rx) = hs.conn.accept_bi().await.unwrap();
                let tmp = std::env::temp_dir();
                match handle_peer_bistream_or_terminal(
                    tx, rx, &tmp, &tmp, true, true, true, true,
                )
                .await
                .unwrap()
                {
                    PeerBiStreamDispatch::TerminalListShells { mut tx } => {
                        write_file_frame(
                            &mut tx,
                            &FileTransferFrame::TerminalShellsResponse {
                                ok: true,
                                available_shells: vec![
                                    ("zsh".into(), "zsh".into()),
                                    ("bash".into(), "bash".into()),
                                ],
                                os_name: "Linux".into(),
                                error: None,
                            },
                        )
                        .await
                        .unwrap();
                        let _ = tx.finish();
                    }
                    _ => panic!("expected PeerBiStreamDispatch::TerminalListShells"),
                }
                let _ = hs.conn.closed().await;
            })
        };

        let vs = tokio::time::timeout(
            Duration::from_secs(10),
            viewer.connect_viewer(&ticket, "334455"),
        )
        .await
        .unwrap()
        .unwrap();
        let (shells, os) = list_remote_terminal_shells(&vs.conn).await.unwrap();
        assert_eq!(os, "Linux");
        assert_eq!(
            shells,
            vec![
                ("zsh".to_string(), "zsh".to_string()),
                ("bash".to_string(), "bash".to_string()),
            ]
        );
        vs.conn.close(0u32.into(), b"done");
        drop(vs);
        host_task.await.unwrap();
        host.shutdown().await;
        viewer.shutdown().await;
    }

    #[tokio::test]
    async fn test_clipboard_step_cancels_on_superseded_gen_and_enforces_timeout() {
        // 1. Superseded generation cancels a pending step cleanly without waiting for timeout.
        let gen = Arc::new(AtomicU64::new(1));
        let gen_bump = gen.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            gen_bump.store(2, Ordering::Relaxed);
        });
        let cancelled = await_clipboard_step(
            std::future::pending::<anyhow::Result<()>>(),
            &gen,
            1,
            Duration::from_secs(5),
        )
        .await
        .expect("superseded step must return Ok(None)");
        assert!(cancelled.is_none());

        // 2. Stalled step hits bounded timeout instead of hanging indefinitely.
        let gen2 = AtomicU64::new(7);
        let timed_out = await_clipboard_step(
            std::future::pending::<anyhow::Result<()>>(),
            &gen2,
            7,
            Duration::from_millis(200),
        )
        .await;
        assert!(timed_out.is_err());
    }
}


/// Decodes a raw `aether-proto` datagram frame (shared by QUIC datagrams and UDP Fast-Path).
pub fn parse_incoming_datagram(raw: Bytes) -> anyhow::Result<IncomingDatagram> {
    if raw.is_empty() {
        return Ok(IncomingDatagram::Other(raw));
    }
    match raw[0] {
        PACKET_TYPE_VIDEO => Ok(IncomingDatagram::VideoShard(raw)),
        PACKET_TYPE_CURSOR_POS => {
            let pos = CursorPosDatagram::from_bytes(&raw)?;
            Ok(IncomingDatagram::CursorPos(pos))
        }
        PACKET_TYPE_AUDIO => {
            let audio = AudioDatagram::decode(&raw)?;
            Ok(IncomingDatagram::AudioPacket(audio))
        }
        PACKET_TYPE_URGENT_INPUT => {
            let urgent = SequencedInputFrame::decode_urgent_datagram(&raw)?;
            Ok(IncomingDatagram::UrgentInput(urgent))
        }
        PACKET_TYPE_VIDEO_NACK => {
            let nack = VideoNackDatagram::decode(&raw)?;
            Ok(IncomingDatagram::VideoNack(nack))
        }
        PACKET_TYPE_RECEIVER_FEEDBACK => {
            let fb = ReceiverFeedbackDatagram::from_bytes(&raw)?;
            Ok(IncomingDatagram::ReceiverFeedback(fb))
        }
        _ => Ok(IncomingDatagram::Other(raw)),
    }
}

#[cfg(test)]
mod realtime_cc_tests {
    use super::*;

    #[test]
    fn realtime_cc_decays_relay_cwnd_after_idle_and_caps_delay_bloat() {
        let t0 = Instant::now();
        let mut cc = AetherRealtimeCc::new(t0, 1200);
        let min_rtt = Duration::from_millis(45);
        let clean_srtt = Duration::from_millis(48);

        // 1. Active media streaming over a lossless WebSocket Relay grows cwnd up to the 768 KiB WAN cap
        //    (never multi-megabyte unbounded inflation).
        let mut now = t0;
        for step in 1..=900u64 {
            now = t0 + Duration::from_millis(step * 5);
            cc.on_sent(now, 1200, step);
            cc.on_ack_with_rtt(
                now,
                now - clean_srtt,
                24_000,
                false,
                clean_srtt,
                min_rtt,
            );
        }
        assert_eq!(cc.window(), CC_WAN_MAX_WINDOW_BYTES);

        // 2. TCP send-buffer bloat (+130 ms standing queue, 0% packet loss) triggers 0.80x delay-gradient backoff.
        now += Duration::from_millis(60);
        cc.on_sent(now, 1200, 901);
        cc.on_ack_with_rtt(
            now,
            now - Duration::from_millis(180),
            1200,
            false,
            Duration::from_millis(180),
            min_rtt,
        );
        assert!(
            cc.window() <= (CC_WAN_MAX_WINDOW_BYTES * 80) / 100,
            "expected delay-gradient backoff below 80% of cap, got {}",
            cc.window()
        );

        // 3. 5 seconds of desktop idle where ONLY 80-byte Ping/Pong/Feedback frames flow every 500 ms:
        //    cwnd MUST decay to 36 KiB (CC_RELAY_IDLE_FLOOR_BYTES) so resuming motion cannot dump
        //    hundreds of KB into a slow-start-reset TCP socket!
        for tick in 1..=10u64 {
            now += Duration::from_millis(500);
            cc.on_sent(now, 84, 1000 + tick);
            cc.on_ack_with_rtt(now, now - clean_srtt, 84, true, clean_srtt, min_rtt);
            cc.on_end_acks(now, 0, true, Some(1000 + tick));
        }
        assert_eq!(cc.window(), CC_RELAY_IDLE_FLOOR_BYTES);
    }

    #[test]
    fn realtime_cc_preserves_256kib_burst_floor_on_gigabit_lan() {
        let t0 = Instant::now();
        let mut cc = AetherRealtimeCc::new(t0, 1200);
        let lan_min = Duration::from_micros(600);
        let lan_srtt = Duration::from_micros(900);
        let mut now = t0;
        for step in 1..=100u64 {
            now = t0 + Duration::from_millis(step * 2);
            cc.on_sent(now, 1200, step);
            cc.on_ack_with_rtt(now, now - lan_srtt, 16_000, false, lan_srtt, lan_min);
        }
        assert!(cc.window() > 1024 * 1024);

        // After 5 s of idle Pings on <6 ms LAN, floor remains 256 KiB for instant 4K keyframes.
        now += Duration::from_secs(5);
        cc.on_sent(now, 80, 200);
        cc.on_ack_with_rtt(now, now - lan_srtt, 80, true, lan_srtt, lan_min);
        assert_eq!(cc.window(), CC_LAN_IDLE_FLOOR_BYTES);
    }

    #[test]
    fn fast_direct_path_filter_rejects_degraded_high_rtt_p2p_hijack() {
        let lan = ActivePathStats {
            is_direct: true,
            rtt: Duration::from_millis(2),
            mode_label: "LAN",
            peer_addr: "192.168.1.25:54954".into(),
        };
        let good_p2p = ActivePathStats {
            is_direct: true,
            rtt: Duration::from_millis(38),
            mode_label: "P2P-v6",
            peer_addr: "[240e::1]:54956".into(),
        };
        let bloated_p2p = ActivePathStats {
            is_direct: true,
            rtt: Duration::from_millis(520),
            mode_label: "P2P-v6",
            peer_addr: "[240e::2]:54956".into(),
        };
        let relay = ActivePathStats {
            is_direct: false,
            rtt: Duration::from_millis(45),
            mode_label: "Relay",
            peer_addr: "http://47.107.85.52:3340/".into(),
        };
        let slow_vpn = ActivePathStats {
            is_direct: true,
            rtt: Duration::from_millis(150),
            mode_label: "VPN-Direct",
            peer_addr: "100.80.1.9:51820".into(),
        };
        let medium_vpn = ActivePathStats {
            is_direct: true,
            rtt: Duration::from_millis(32),
            mode_label: "VPN-Direct",
            peer_addr: "100.80.1.9:51820".into(),
        };
        let fast_vpn = ActivePathStats {
            is_direct: true,
            rtt: Duration::from_millis(16),
            mode_label: "VPN-Direct",
            peer_addr: "100.80.1.9:51820".into(),
        };
        let slow_zerotier_rfc1918 = ActivePathStats {
            is_direct: true,
            rtt: Duration::from_millis(75),
            mode_label: "LAN",
            peer_addr: "10.147.0.8:51820".into(),
        };
        assert!(is_fast_direct_path(Some(&lan)));
        assert!(is_fast_direct_path(Some(&good_p2p)));
        assert!(!is_fast_direct_path(Some(&bloated_p2p)));
        assert!(!is_fast_direct_path(Some(&relay)));
        assert!(!is_fast_direct_path(Some(&slow_vpn)));
        assert!(is_fast_direct_path(Some(&medium_vpn)));
        assert!(is_fast_direct_path(Some(&fast_vpn)));
        assert!(!is_fast_direct_path(Some(&slow_zerotier_rfc1918)));

        // Relay-vs-Direct arbitration: 32 ms Tailscale MUST NOT displace a 22 ms XDP Relay!
        assert!(!should_prefer_quic_direct(
            Some(&medium_vpn),
            Some(Duration::from_millis(22)),
            0
        ));
        assert!(!should_prefer_quic_direct(
            Some(&slow_vpn),
            Some(Duration::from_millis(22)),
            0
        ));
        // 16 ms Tailscale genuinely beats a 45 ms Relay (16 + 3 <= 45)
        assert!(should_prefer_quic_direct(
            Some(&fast_vpn),
            Some(Duration::from_millis(45)),
            0
        ));
        // 38 ms P2P does NOT displace a 22 ms Relay, but beats a 45 ms Relay
        assert!(!should_prefer_quic_direct(
            Some(&good_p2p),
            Some(Duration::from_millis(22)),
            0
        ));
        assert!(should_prefer_quic_direct(
            Some(&good_p2p),
            Some(Duration::from_millis(45)),
            0
        ));
        // Real 2 ms LAN always beats a 22 ms Relay
        assert!(should_prefer_quic_direct(
            Some(&lan),
            Some(Duration::from_millis(22)),
            0
        ));
    }

    #[test]
    fn latency_path_selector_prefers_lower_rtt_between_relay_and_virtual_vpn() {
        let ts_ip: SocketAddr = "100.80.1.9:51820".parse().unwrap();
        let radmin_ip: SocketAddr = "26.1.2.3:51820".parse().unwrap();
        let zt_ip: SocketAddr = "10.147.0.5:51820".parse().unwrap();
        let lan_ip: SocketAddr = "192.168.1.20:51820".parse().unwrap();
        let p2p_ip: SocketAddr = "203.0.113.10:51820".parse().unwrap();

        // 1. User enables Tailscale mid-session (160 ms DERP or 30 ms VPN) while on 25 ms Relay:
        //    MUST keep Relay (None = no switch).
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(25)),
                    (true, Some(ts_ip), Duration::from_millis(160)),
                ],
                Some(0)
            ),
            None
        );
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(25)),
                    (true, Some(ts_ip), Duration::from_millis(30)),
                ],
                Some(0)
            ),
            None
        );
        // Within 5 ms hysteresis (22 ms VPN vs 25 ms Relay): keep Relay, avoid flapping.
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(25)),
                    (true, Some(ts_ip), Duration::from_millis(22)),
                ],
                Some(0)
            ),
            None
        );

        // 2. Tailscale achieves direct 18 ms WireGuard while Relay is 60 ms -> switch to VPN!
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(60)),
                    (true, Some(ts_ip), Duration::from_millis(18)),
                ],
                Some(0)
            ),
            Some(1)
        );

        // 3. ZeroTier RFC1918 (85 ms) and Radmin VPN (120 ms) MUST NOT displace 25 ms Relay.
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(25)),
                    (true, Some(zt_ip), Duration::from_millis(85)),
                    (true, Some(radmin_ip), Duration::from_millis(120)),
                ],
                Some(0)
            ),
            None
        );

        // 4. Real 1 ms physical LAN and 24 ms native P2P DO upgrade from 25 ms Relay.
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(25)),
                    (true, Some(lan_ip), Duration::from_millis(1)),
                ],
                Some(0)
            ),
            Some(1)
        );
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(25)),
                    (true, Some(p2p_ip), Duration::from_millis(24)),
                ],
                Some(0)
            ),
            Some(1)
        );
        // High-RTT cross-ISP P2P (60 ms) MUST NOT displace 25 ms Relay.
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(25)),
                    (true, Some(p2p_ip), Duration::from_millis(60)),
                ],
                Some(0)
            ),
            None
        );

        // 5. Active Tailscale degrades from 18 ms to 45 ms while Relay is 25 ms -> switch back!
        assert_eq!(
            choose_quic_path_index(
                &[
                    (false, None, Duration::from_millis(25)),
                    (true, Some(ts_ip), Duration::from_millis(45)),
                ],
                Some(1)
            ),
            Some(0)
        );

        // 6. Initial selection (no current path) picks lower-RTT Relay over 150 ms Tailscale.
        assert_eq!(
            choose_quic_path_index(
                &[
                    (true, Some(ts_ip), Duration::from_millis(150)),
                    (false, None, Duration::from_millis(25)),
                ],
                None
            ),
            Some(1)
        );
    }

    #[tokio::test]
    async fn default_dir_listing_shows_drives_and_roots_not_single_folder() {
        for req in [None, Some(""), Some("   ")] {
            let resp = dir_browse::build_dir_listing_response(req).await;
            match resp {
                FileTransferFrame::ListDirResponse {
                    ok,
                    resolved_path,
                    parent_path,
                    entries,
                    error,
                } => {
                    assert!(ok, "expected ok listing, got error={error:?}");
                    assert_eq!(resolved_path, "This PC");
                    assert_eq!(parent_path, None);
                    assert!(!entries.is_empty(), "expected at least one root/drive entry");
                    assert!(entries.iter().all(|e| e.is_dir));
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    }

    #[test]
    fn auth_rate_limiter_enforces_backoff_lockout_and_temp_passcode_rotation() {
        let mut rl = AuthRateLimiter::default();
        let t0 = Instant::now();
        let key = "ip:203.0.113.7";

        // First 2 failures: no delay, no rotation.
        for expected in 1..=2 {
            let (fails, rotate) = rl.record_failure(key, t0);
            assert_eq!(fails, expected);
            assert!(!rotate);
            assert!(rl.check_allowed(key, t0).is_ok());
        }
        // 3rd failure triggers exponential backoff.
        let (fails, rotate) = rl.record_failure(key, t0);
        assert_eq!(fails, 3);
        assert!(!rotate);
        assert!(rl.check_allowed(key, t0).is_err());

        // 4th and 5th failure: 5th triggers automatic 6-digit passcode rotation!
        let _ = rl.record_failure(key, t0 + Duration::from_secs(10));
        let (fails5, rotate5) = rl.record_failure(key, t0 + Duration::from_secs(20));
        assert_eq!(fails5, 5);
        assert!(rotate5, "5th consecutive failure must rotate temp passcode");

        let pass = Arc::new(RwLock::new("123456".to_string()));
        rotate_temp_passcode_if_6digit(&pass);
        assert_eq!(pass.read().len(), 6);
        assert!(pass.read().bytes().all(|b| b.is_ascii_digit()));

        // 8th failure imposes full 10-minute lockout.
        let t_lock = t0 + Duration::from_secs(60);
        for _ in 6..=8 {
            rl.record_failure(key, t_lock);
        }
        let rem = rl
            .check_allowed(key, t_lock + Duration::from_secs(1))
            .expect_err("8th failure must lock out peer");
        assert!(rem >= Duration::from_secs(590));

        // Success clears entry and resets counter.
        rl.record_success(key);
        assert!(rl.check_allowed(key, t_lock).is_ok());
    }

    #[test]
    fn unc_and_device_paths_are_rejected() {
        assert!(is_unsafe_unc_or_device_path(Path::new(r"\\attacker\share\file.txt")));
        assert!(is_unsafe_unc_or_device_path(Path::new("//attacker/share/file.txt")));
        assert!(is_unsafe_unc_or_device_path(Path::new(r"\\.\PhysicalDrive0")));
        assert!(is_unsafe_unc_or_device_path(Path::new(r"\\?\C:\Windows\System32")));
        assert!(is_unsafe_unc_or_device_path(Path::new("foo\0bar")));
        assert!(!is_unsafe_unc_or_device_path(Path::new(r"C:\Users\alice\Downloads")));
        assert!(!is_unsafe_unc_or_device_path(Path::new("/home/alice/Downloads")));
    }

    // --- Phase 3 V-B: race_two_direct_candidates_against_fallback -----------------------------

    #[tokio::test(start_paused = true)]
    async fn race_lan_winner_wins_before_fallback_ever_spawns() {
        let fallback_spawned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fallback_spawned_check = fallback_spawned.clone();
        let result = race_two_direct_candidates_against_fallback(
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Some(1u32)
            },
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Some(2u32)
            },
            Duration::from_millis(60),
            move || {
                fallback_spawned_check.store(true, Ordering::SeqCst);
                async { Ok::<u32, anyhow::Error>(3) }
            },
        )
        .await
        .unwrap();
        assert_eq!(result, 1, "LAN must win: it resolves well before the 60ms head start");
        assert!(
            !fallback_spawned.load(Ordering::SeqCst),
            "fallback must never spawn when LAN wins before the head start elapses"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_biased_prefers_lan_over_v6_when_both_qualify() {
        // Both resolve at the exact same virtual instant; `biased` must still pick LAN.
        let result = race_two_direct_candidates_against_fallback(
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Some(1u32)
            },
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Some(2u32)
            },
            Duration::from_millis(60),
            move || async { Ok::<u32, anyhow::Error>(3) },
        )
        .await
        .unwrap();
        assert_eq!(result, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn race_fallback_starts_as_soon_as_both_direct_attempts_are_done_not_after_full_head_start(
    ) {
        let start = tokio::time::Instant::now();
        let result = race_two_direct_candidates_against_fallback(
            async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                None::<u32>
            },
            async {
                tokio::time::sleep(Duration::from_millis(8)).await;
                None::<u32>
            },
            Duration::from_millis(60),
            move || async { Ok::<u32, anyhow::Error>(9) },
        )
        .await
        .unwrap();
        assert_eq!(result, 9);
        assert!(
            start.elapsed() < Duration::from_millis(60),
            "fallback must start right after both direct attempts finish (~8ms), not wait out \
             the full 60ms head start: took {:?}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_fallback_wins_when_direct_attempts_are_slower_than_head_start() {
        let result = race_two_direct_candidates_against_fallback(
            async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Some(1u32)
            },
            async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Some(2u32)
            },
            Duration::from_millis(60),
            move || async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                Ok::<u32, anyhow::Error>(9)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            result, 9,
            "fallback must win once it resolves, even though both direct attempts would \
             eventually succeed later -- still in-flight attempts are dropped, not awaited"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_direct_attempt_can_still_win_after_fallback_has_started() {
        let result = race_two_direct_candidates_against_fallback(
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Some(1u32)
            },
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                None::<u32>
            },
            Duration::from_millis(60),
            move || async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok::<u32, anyhow::Error>(9)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            result, 1,
            "a direct attempt merely slower than the head start, not disqualified, must still \
             be able to win against a slower fallback already in flight"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_propagates_fallback_error_when_both_direct_attempts_fail() {
        let err = race_two_direct_candidates_against_fallback(
            async { None::<u32> },
            async { None::<u32> },
            Duration::from_millis(60),
            move || async { anyhow::bail!("fallback exhausted") },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("fallback exhausted"));
    }
}

