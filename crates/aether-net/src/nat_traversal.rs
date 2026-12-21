//! Pure-Rust, zero-external-dependency NAT traversal & hole-punching engine.
//!
//! Combines five complementary techniques to maximize direct P2P UDP success across domestic and
//! enterprise NATs (Full Cone, Restricted Cone, Port-Restricted Cone, Sequential-Delta Symmetric,
//! RFC 6888 Carrier PBA CGNAT, and Dual-Stack IPv6 SPI firewalls):
//!
//! 1. **RFC 5389 Multi-Server STUN Client & Multiplex Demuxer** running directly on the live media
//!    UDP socket against domestic + global STUN servers and self-hosted `aether-relay:3478/udp`.
//! 2. **NAT Mapping Behavior Classifier** (`EndpointIndependent`, `SequentialDelta(Δ)`, `RandomSymmetric`).
//! 3. **Zero-Dependency Gateway Port Mapper**: `NAT-PMP` (RFC 6886), `PCP` (RFC 6887), and `UPnP IGD`
//!    (SSDP + HTTP SOAP `AddPortMapping` with strict RFC1918 SSRF validation & 15-min cache).
//! 4. **Multi-Interface Local/VPN/IPv6 Candidate Harvester**.
//! 5. **Delta-Port Prediction & RFC 6888 Carrier PBA 512-Port Block Birthday Sweep Generators**.

use parking_lot::Mutex;
use rand::{rngs::OsRng, RngCore};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::OnceLock,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
};
use url::Url;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_MAGIC_BYTES: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Domestic low-RTT + global anycast RFC 5389 STUN endpoints queried concurrently for NAT
/// characterization (2+ distinct server IPs suffice to distinguish Cone vs Delta vs Random Symmetric).
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.miwifi.com:3478",
    "stun.qq.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.hitv.com:3478",
    "stun.cloudflare.com:3478",
    "stun.l.google.com:19302",
];

/// Classified outbound NAT port-mapping behavior of a UDP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NatMappingKind {
    /// Open Internet, Full/Restricted/Port-Restricted Cone, or active UPnP/PCP/NAT-PMP port forward.
    EndpointIndependent = 0,
    /// Symmetric NAT allocating ports sequentially with a predictable stride (`P + k * delta`).
    SequentialDelta = 1,
    /// Symmetric NAT / Carrier PBA CGNAT randomizing ports per destination.
    RandomSymmetric = 2,
    /// Fewer than 2 distinct STUN servers answered; treat conservatively with mild neighborhood fallback.
    Unknown = 3,
}

impl NatMappingKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::EndpointIndependent,
            1 => Self::SequentialDelta,
            2 => Self::RandomSymmetric,
            _ => Self::Unknown,
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::EndpointIndependent => "Cone/EIM",
            Self::SequentialDelta => "Delta-Symmetric",
            Self::RandomSymmetric => "Random-Symmetric",
            Self::Unknown => "Unknown",
        }
    }
}

/// Verified RFC 5389 STUN Binding Response observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunObservation {
    pub tx_id: [u8; 12],
    pub server_addr: SocketAddr,
    pub mapped_addr: SocketAddr,
}

/// Fast RFC 5389 §6 demultiplexing predicate (top 2 bits == `00` and magic cookie `0x2112A442`).
#[inline]
pub fn is_likely_stun_packet(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && (pkt[0] & 0xC0) == 0 && pkt[4..8] == STUN_MAGIC_BYTES
}

/// Builds a bare 20-byte RFC 5389 STUN Binding Request with a CSPRNG 96-bit transaction ID.
pub fn build_stun_binding_request() -> ([u8; 12], [u8; 20]) {
    let mut tx_id = [0u8; 12];
    OsRng.fill_bytes(&mut tx_id);
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // Length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_BYTES);
    pkt[8..20].copy_from_slice(&tx_id);
    (tx_id, pkt)
}

/// Parses an RFC 5389 STUN Binding Success Response (`0x0101`), extracting `XOR-MAPPED-ADDRESS`
/// (`0x0020`, preferred) or legacy `MAPPED-ADDRESS` (`0x0001`) for both IPv4 and IPv6.
pub fn try_parse_stun_binding_response(
    pkt: &[u8],
    server_addr: SocketAddr,
) -> Option<StunObservation> {
    if !is_likely_stun_packet(pkt) {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    if msg_type != 0x0101 {
        return None;
    }
    let msg_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let end = 20usize.checked_add(msg_len)?;
    if end > pkt.len() {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);

    let mut xor_mapped: Option<SocketAddr> = None;
    let mut plain_mapped: Option<SocketAddr> = None;
    let mut offset = 20usize;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]));
        let val_start = offset + 4;
        let val_end = val_start.checked_add(attr_len)?;
        if val_end > end {
            break;
        }
        let val = &pkt[val_start..val_end];
        if attr_type == 0x0020 && val.len() >= 8 {
            // XOR-MAPPED-ADDRESS
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 && val.len() >= 8 {
                let ip = Ipv4Addr::new(
                    val[4] ^ STUN_MAGIC_BYTES[0],
                    val[5] ^ STUN_MAGIC_BYTES[1],
                    val[6] ^ STUN_MAGIC_BYTES[2],
                    val[7] ^ STUN_MAGIC_BYTES[3],
                );
                xor_mapped = Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            } else if family == 0x02 && val.len() >= 20 {
                let mut octets = [0u8; 16];
                for i in 0..4 {
                    octets[i] = val[4 + i] ^ STUN_MAGIC_BYTES[i];
                }
                for i in 0..12 {
                    octets[4 + i] = val[8 + i] ^ tx_id[i];
                }
                xor_mapped = Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    0,
                    0,
                )));
            }
        } else if attr_type == 0x0001 && val.len() >= 8 && plain_mapped.is_none() {
            // MAPPED-ADDRESS
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 && val.len() >= 8 {
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                plain_mapped = Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            } else if family == 0x02 && val.len() >= 20 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&val[4..20]);
                plain_mapped = Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    0,
                    0,
                )));
            }
        }
        let padded = (attr_len + 3) & !3;
        offset = val_start.saturating_add(padded);
    }

    let mapped_addr = xor_mapped.or(plain_mapped)?;
    if mapped_addr.port() == 0 || mapped_addr.ip().is_unspecified() {
        return None;
    }
    Some(StunObservation {
        tx_id,
        server_addr,
        mapped_addr,
    })
}

/// Concurrently resolves domestic + global STUN server addresses (plus an optional self-hosted
/// `aether-relay:3478/udp` address) within `timeout`, returning up to 6 distinct server IPs.
pub async fn resolve_stun_targets(
    extra_relay_udp: Option<SocketAddr>,
    want_ipv6: bool,
    timeout: Duration,
) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::with_capacity(6);
    let mut seen_ips: HashSet<IpAddr> = HashSet::new();

    if let Some(relay) = extra_relay_udp {
        if relay.is_ipv6() == want_ipv6 && seen_ips.insert(relay.ip()) {
            out.push(relay);
        }
    }

    let mut set = JoinSet::new();
    for &host_port in DEFAULT_STUN_SERVERS {
        set.spawn(async move {
            let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host(host_port))
                .await
                .ok()?
                .ok()?;
            addrs
                .into_iter()
                .find(|a| a.is_ipv6() == want_ipv6 && !a.ip().is_loopback() && !a.ip().is_unspecified())
        });
    }

    let deadline = tokio::time::Instant::now() + timeout;
    while out.len() < 6 {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout_at(deadline, set.join_next()).await {
            Ok(Some(Ok(Some(sock)))) => {
                if seen_ips.insert(sock.ip()) {
                    out.push(sock);
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    out
}

/// Returns `true` if `ip` is a routable public IPv4 address (not RFC1918, loopback, link-local,
/// multicast, unspecified, Clash Fake-IP `198.18.0.0/15`, overlay VPN `100.64.0.0/10` / Hamachi
/// `25.0.0.0/8` / Radmin `26.0.0.0/8`).
pub fn is_public_routable_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_private = o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168);
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_overlay_vpn = o[0] == 25 || o[0] == 26;
    let is_fake_ip = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    !is_private
        && !is_cgnat
        && !is_overlay_vpn
        && !is_fake_ip
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

pub fn is_private_rfc1918_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// Classifies local NAT port-mapping behavior from `(stun_server_ip, observed_mapped_addr)` pairs
/// gathered on the same UDP socket.
///
/// Returns `(nat_kind, port_delta, ordered_reflexive_addrs)` where the most recently observed
/// external address comes first (critical for sequential-delta port prediction).
pub fn classify_nat_observations(
    local_ips: &[IpAddr],
    obs: &[(IpAddr, SocketAddr)],
) -> (NatMappingKind, i16, Vec<SocketAddr>) {
    let mut per_server: Vec<(IpAddr, SocketAddr)> = Vec::new();
    let mut seen_servers: HashSet<IpAddr> = HashSet::new();
    for &(srv_ip, mapped) in obs {
        if mapped.port() == 0 || mapped.ip().is_unspecified() || mapped.ip().is_multicast() {
            continue;
        }
        if seen_servers.insert(srv_ip) {
            per_server.push((srv_ip, mapped));
        }
    }

    if per_server.is_empty() {
        return (NatMappingKind::Unknown, 0, Vec::new());
    }

    // Collect unique mapped addresses with the latest observation first.
    let mut unique_mapped: Vec<SocketAddr> = Vec::new();
    for &(_, m) in per_server.iter().rev() {
        if !unique_mapped.contains(&m) {
            unique_mapped.push(m);
        }
    }

    // Direct public host (no NAT at all).
    if per_server.iter().any(|(_, m)| local_ips.contains(&m.ip())) {
        return (NatMappingKind::EndpointIndependent, 0, unique_mapped);
    }

    // Separate IPv4 observations (IPv6 rarely does port-rewriting NAT).
    let v4_obs: Vec<SocketAddrV4> = per_server
        .iter()
        .filter_map(|(_, m)| match m {
            SocketAddr::V4(v4) => Some(*v4),
            SocketAddr::V6(_) => None,
        })
        .collect();

    if v4_obs.len() < 2 {
        return (NatMappingKind::Unknown, 0, unique_mapped);
    }

    let first_ip = *v4_obs[0].ip();
    let first_port = v4_obs[0].port();
    let same_ip = v4_obs.iter().all(|a| *a.ip() == first_ip);
    let same_port = v4_obs.iter().all(|a| a.port() == first_port);

    if same_ip && same_port {
        return (NatMappingKind::EndpointIndependent, 0, unique_mapped);
    }

    if same_ip {
        let mut diffs: Vec<i32> = Vec::with_capacity(v4_obs.len() - 1);
        for pair in v4_obs.windows(2) {
            let d = i32::from(pair[1].port()) - i32::from(pair[0].port());
            if d != 0 {
                diffs.push(d);
            }
        }
        if !diffs.is_empty() {
            let first_sign = diffs[0].signum();
            let same_direction = diffs.iter().all(|&d| d.signum() == first_sign);
            let max_abs = diffs.iter().map(|d| d.abs()).max().unwrap_or(0);
            let min_abs = diffs.iter().map(|d| d.abs()).min().unwrap_or(1);
            if same_direction && max_abs <= 64 {
                let stride = (min_abs.clamp(1, 16) * first_sign) as i16;
                return (NatMappingKind::SequentialDelta, stride, unique_mapped);
            }
        }
    }

    (NatMappingKind::RandomSymmetric, 0, unique_mapped)
}

/// Detects the OS default-route outbound IPv4 address using zero-packet UDP `connect()` routing
/// table probes (never picks an idle WSL2/Hyper-V/Docker virtual switch over the physical LAN NIC).
pub fn detect_default_route_ipv4() -> Option<Ipv4Addr> {
    const V4_ROUTE_PROBES: &[&str] = &["223.5.5.5:80", "119.29.29.29:80", "1.1.1.1:80"];
    for &target in V4_ROUTE_PROBES {
        if let Ok(dst) = target.parse::<SocketAddr>() {
            if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
                if sock.connect(dst).is_ok() {
                    if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                        let ip = *local.ip();
                        let o = ip.octets();
                        let is_fake_ip = o[0] == 198 && (o[1] == 18 || o[1] == 19);
                        if !ip.is_unspecified()
                            && !ip.is_loopback()
                            && !ip.is_link_local()
                            && !ip.is_multicast()
                            && !is_fake_ip
                        {
                            return Some(ip);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Returns `true` for RFC1918 `.1` host addresses commonly assigned to local hypervisor virtual
/// switches (WSL2 `172.16..31.*.1`, Docker `172.17.0.1`, VMware `192.168.*.1`, Hyper-V).
#[inline]
pub fn is_likely_virtual_switch_host_v4(ip: Ipv4Addr) -> bool {
    is_private_rfc1918_v4(ip) && ip.octets()[3] == 1
}

/// Orders private RFC1918 candidate LAN IPv4 addresses for router gateway mapping (UPnP/PCP/NAT-PMP),
/// placing the OS default-route physical LAN IP first and virtual-switch `.1` NICs last.
pub fn select_candidate_lan_v4s(
    default_route: Option<Ipv4Addr>,
    extra: &[IpAddr],
) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::with_capacity(4);
    let mut push_unique = |ip: Ipv4Addr| {
        if is_private_rfc1918_v4(ip) && !out.contains(&ip) {
            out.push(ip);
        }
    };
    if let Some(def) = default_route {
        push_unique(def);
    }
    // Non-`.1` RFC1918 DHCP/LAN addresses next (real Wi-Fi/Ethernet adapters).
    for ip in extra {
        if let IpAddr::V4(v4) = *ip {
            if is_private_rfc1918_v4(v4) && !is_likely_virtual_switch_host_v4(v4) {
                push_unique(v4);
            }
        }
    }
    // `.1` RFC1918 addresses last (avoid WSL2/Hyper-V/VMware/Docker vNICs stealing priority).
    for ip in extra {
        if let IpAddr::V4(v4) = *ip {
            if is_likely_virtual_switch_host_v4(v4) {
                push_unique(v4);
            }
        }
    }
    out
}

/// Convenience wrapper combining OS default-route detection with `extra` interface IPs.
pub fn collect_candidate_lan_v4s(extra: &[IpAddr]) -> Vec<Ipv4Addr> {
    select_candidate_lan_v4s(detect_default_route_ipv4(), extra)
}

/// Returns `true` only when a router gateway port mapping can safely upgrade our NAT classification
/// to `EndpointIndependent`.
///
/// If STUN observed the same public IPv4 with jumping/different outbound ports (`SequentialDelta`
/// or `RandomSymmetric`), a router UPnP lease may be inbound-only or behind carrier NAT rewriting:
/// we keep `mapped_wan` as the top candidate in `cands`, WITHOUT suppressing Symmetric punching!
pub fn should_trust_gateway_mapping_as_eim(
    mapped_wan: SocketAddr,
    stun_nat: NatMappingKind,
    stun_addrs: &[SocketAddr],
) -> bool {
    let v4_stun: Vec<SocketAddrV4> = stun_addrs
        .iter()
        .filter_map(|a| match *a {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(_) => None,
        })
        .collect();
    if v4_stun.is_empty() {
        return true;
    }
    let SocketAddr::V4(mapped_v4) = mapped_wan else {
        return false;
    };
    let same_public_ip = v4_stun.iter().any(|s| s.ip() == mapped_v4.ip());
    if !same_public_ip {
        // Double-NAT: router WAN IP differs from actual STUN public internet IP.
        return false;
    }
    if matches!(
        stun_nat,
        NatMappingKind::RandomSymmetric | NatMappingKind::SequentialDelta
    ) && v4_stun.iter().any(|s| s.port() != mapped_v4.port())
    {
        return false;
    }
    true
}

/// Harvests deduplicated, routable local interface IPs (combining `extra` from `iroh`'s live
/// netwatch interface list with zero-packet OS routing-table UDP connect probes).
pub fn harvest_local_interface_ips(extra: &[IpAddr]) -> Vec<IpAddr> {
    let default_v4 = detect_default_route_ipv4();
    let mut raw: Vec<IpAddr> = Vec::with_capacity(extra.len() + 6);
    if let Some(def) = default_v4 {
        raw.push(IpAddr::V4(def));
    }
    raw.extend_from_slice(extra);

    const ROUTE_PROBES: &[&str] = &[
        "223.5.5.5:80",
        "119.29.29.29:80",
        "1.1.1.1:80",
        "[2400:3200::1]:80",
        "[2606:4700:4700::1111]:80",
    ];
    for &target in ROUTE_PROBES {
        if let Ok(dst) = target.parse::<SocketAddr>() {
            let bind_any: SocketAddr = if dst.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            if let Ok(sock) = std::net::UdpSocket::bind(bind_any) {
                if sock.connect(dst).is_ok() {
                    if let Ok(local) = sock.local_addr() {
                        raw.push(local.ip());
                    }
                }
            }
        }
    }

    let mut clean: Vec<IpAddr> = Vec::new();
    let mut seen: HashSet<IpAddr> = HashSet::new();
    for ip in raw {
        let keep = match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                !v4.is_unspecified()
                    && !v4.is_loopback()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && !(o[0] == 169 && o[1] == 254)
                    && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
            }
            IpAddr::V6(v6) => {
                let s0 = v6.segments()[0];
                !v6.is_unspecified()
                    && !v6.is_loopback()
                    && !v6.is_multicast()
                    && (s0 & 0xffc0) != 0xfe80 // link-local
                    && (s0 & 0xffc0) != 0xfec0 // deprecated site-local
                    && !(s0 == 0x2001 && v6.segments()[1] == 0) // Teredo
            }
        };
        if keep && seen.insert(ip) {
            clean.push(ip);
        }
    }

    clean.sort_by_key(|ip| match ip {
        IpAddr::V4(v4) if default_v4 == Some(*v4) && is_private_rfc1918_v4(*v4) => 0u8,
        IpAddr::V4(v4) if is_private_rfc1918_v4(*v4) && !is_likely_virtual_switch_host_v4(*v4) => {
            1u8
        }
        IpAddr::V4(v4) if is_private_rfc1918_v4(*v4) => 2u8,
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if (o[0] == 100 && (64..=127).contains(&o[1])) || o[0] == 25 || o[0] == 26 {
                3u8
            } else {
                5u8
            }
        }
        IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xfe00) == 0xfc00 {
                3u8
            } else {
                4u8
            }
        }
    });
    clean
}

/// Generates a tight, rate-friendly port-prediction sequence for `SequentialDelta` Symmetric NAT:
/// exact `base_port + k * delta` (`k = 1..=24`) followed by the immediate neighborhood `-6..=32`
/// to tolerate interleaved background DNS/HTTPS port allocations.
pub fn generate_delta_predicted_ports(base_port: u16, delta: i16) -> Vec<u16> {
    let mut out = Vec::with_capacity(64);
    let mut seen = HashSet::with_capacity(64);
    let mut push_port = |candidate: i32| {
        if (1024..=65535).contains(&candidate) {
            let p = candidate as u16;
            if p != base_port && seen.insert(p) {
                out.push(p);
            }
        }
    };

    let step = if delta == 0 { 1 } else { i32::from(delta) };
    for k in 1..=24i32 {
        push_port(i32::from(base_port) + k * step);
    }
    for off in 1..=32i32 {
        push_port(i32::from(base_port) + off);
    }
    for off in 1..=6i32 {
        push_port(i32::from(base_port) - off);
    }
    out
}

/// Generates a bounded (`<= limit`) port sweep tuned for **RFC 6888 Carrier-Grade NAT Port Block
/// Allocation (PBA)** + Birthday-Paradox multi-socket punching:
/// 1. Immediate neighborhood `[base - 24 .. base + 56]` (catches low-churn sequential/clustered NATs).
/// 2. Aligned 512-port subscriber PBA block `(base & !511) .. +512` (covers domestic China Telecom/
///    Unicom/Mobile CGNAT per-subscriber port blocks with >99.9% Birthday hit rate alongside 48 aux sockets!).
/// 3. Pseudo-random high-port spread across `1024..=65535` for remaining budget (non-PBA pure random NATs).
pub fn generate_pba_birthday_ports(base_port: u16, limit: usize) -> Vec<u16> {
    if limit == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(limit);
    let mut seen = HashSet::with_capacity(limit);
    let push = |out: &mut Vec<u16>, seen: &mut HashSet<u16>, p_i32: i32| -> bool {
        if out.len() >= limit {
            return false;
        }
        if (1024..=65535).contains(&p_i32) {
            let p = p_i32 as u16;
            if p != base_port && seen.insert(p) {
                out.push(p);
            }
        }
        out.len() < limit
    };

    // 1. Immediate cluster around `base_port`
    for off in 1..=56i32 {
        if !push(&mut out, &mut seen, i32::from(base_port) + off) {
            return out;
        }
    }
    for off in 1..=24i32 {
        if !push(&mut out, &mut seen, i32::from(base_port) - off) {
            return out;
        }
    }

    // 2. RFC 6888 aligned 512-port Carrier PBA block (strided by 3, then 2 to maximize coverage)
    let pba_start = i32::from(base_port & !511);
    let pba_end = (pba_start + 511).min(65535);
    for phase in [0i32, 1, 2] {
        let mut p = pba_start + phase;
        while p <= pba_end {
            if !push(&mut out, &mut seen, p) {
                return out;
            }
            p += 3;
        }
    }

    // 3. Deterministic LCG high-port spread if budget remains
    let mut state: u64 = (u64::from(base_port) << 16) ^ 0x9E37_79B9_7F4A_7C15;
    while out.len() < limit {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let p = 1024 + ((state >> 32) as usize % (65535 - 1024));
        if !push(&mut out, &mut seen, p as i32) {
            break;
        }
    }
    out
}

/// Generates Stage-2 wide Birthday-Paradox ports for wide carrier PBA blocks (1024/2048/4096-port
/// subscriber ranges where STUN ports jump across 512-port boundaries, e.g. `29327..30064`) AND
/// full-range `1024..=65535` Random Symmetric NATs, skipping all ports in `already_probed`:
///
/// 1. First ~40% of `limit`: strided coverage across the aligned 2048-port PBA block(s) and
///    observed STUN span `[min_obs - 128 .. max_obs + 256]`.
/// 2. Remaining ~60% of `limit`: CSPRNG-seeded uniform random ports across `1024..=65535` to
///    maximize full-range Birthday-Paradox collision probability alongside a 192-socket aux pool.
pub fn generate_wide_birthday_ports(
    observed_ports: &[u16],
    already_probed: &HashSet<u16>,
    limit: usize,
) -> Vec<u16> {
    if limit == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(limit);
    let mut seen: HashSet<u16> = HashSet::with_capacity(already_probed.len() + limit);
    seen.extend(already_probed.iter().copied());
    for &p in observed_ports {
        seen.insert(p);
    }

    let push = |out: &mut Vec<u16>, seen: &mut HashSet<u16>, p_i32: i32, cap: usize| -> bool {
        if out.len() >= cap {
            return false;
        }
        if (1024..=65535).contains(&p_i32) {
            let p = p_i32 as u16;
            if seen.insert(p) {
                out.push(p);
            }
        }
        out.len() < cap
    };

    let pba_budget = ((limit * 2) / 5).min(limit);
    if !observed_ports.is_empty() && pba_budget > 0 {
        let min_obs = *observed_ports.iter().min().unwrap_or(&1024);
        let max_obs = *observed_ports.iter().max().unwrap_or(&1024);

        // 1a. Span around all observed STUN ports (catches wide cluster / cross-512 boundary jumps)
        if max_obs.saturating_sub(min_obs) <= 4096 {
            let span_start = (i32::from(min_obs) - 128).max(1024);
            let span_end = (i32::from(max_obs) + 256).min(65535);
            let step = (((span_end - span_start) / (pba_budget as i32 / 2).max(1)).max(5)) | 1;
            let mut p = span_start;
            while p <= span_end {
                if !push(&mut out, &mut seen, p, pba_budget) {
                    break;
                }
                p += step;
            }
        }

        // 1b. Aligned 2048-port Carrier PBA block(s) for each observed STUN port
        let mut seen_blocks: Vec<i32> = Vec::new();
        for &obs in observed_ports {
            let blk = i32::from(obs & !2047);
            if !seen_blocks.contains(&blk) {
                seen_blocks.push(blk);
            }
        }
        for blk_start in seen_blocks {
            let blk_end = (blk_start + 2047).min(65535);
            for phase in [0i32, 7, 13, 3, 11] {
                let mut p = blk_start + phase;
                while p <= blk_end {
                    if !push(&mut out, &mut seen, p, pba_budget) {
                        break;
                    }
                    p += 17;
                }
                if out.len() >= pba_budget {
                    break;
                }
            }
            if out.len() >= pba_budget {
                break;
            }
        }
    }

    // 2. CSPRNG-seeded uniform spread across `1024..=65535` for full-range Random Symmetric NAT
    let mut state: u64 = OsRng.next_u64() ^ 0xD1B5_4A32_D192_ED03;
    let mut attempts = 0usize;
    let max_attempts = limit.saturating_mul(16).max(64);
    while out.len() < limit && attempts < max_attempts {
        attempts += 1;
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let p = 1024 + ((state >> 32) as usize % (65535 - 1024 + 1));
        if !push(&mut out, &mut seen, p as i32, limit) {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Zero-Dependency Gateway Port Mapper: NAT-PMP (RFC 6886), PCP (RFC 6887), UPnP IGD (UDP + TCP)
// ---------------------------------------------------------------------------

/// Transport protocol for router gateway port mappings (NAT-PMP / PCP / UPnP IGD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortProtocol {
    Udp,
    Tcp,
}

impl PortProtocol {
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }

    /// RFC 6886 NAT-PMP opcode (`1` = MAP UDP, `2` = MAP TCP).
    #[inline]
    pub const fn nat_pmp_opcode(self) -> u8 {
        match self {
            Self::Udp => 1,
            Self::Tcp => 2,
        }
    }

    /// RFC 6886 NAT-PMP response opcode (`129` = UDP, `130` = TCP).
    #[inline]
    pub const fn nat_pmp_resp_opcode(self) -> u8 {
        128 + self.nat_pmp_opcode()
    }

    /// IANA transport protocol number for RFC 6887 PCP (`17` = UDP, `6` = TCP).
    #[inline]
    pub const fn pcp_protocol_num(self) -> u8 {
        match self {
            Self::Udp => 17,
            Self::Tcp => 6,
        }
    }
}

/// Gateway port-mapping protocol that established an active lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayProtocol {
    NatPmp,
    Pcp,
    UpnpIgd,
}

impl GatewayProtocol {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NatPmp => "NAT-PMP",
            Self::Pcp => "PCP",
            Self::UpnpIgd => "UPnP-IGD",
        }
    }
}

/// Active router UDP/TCP port-mapping lease with protocol metadata enabling zero-rediscovery
/// renewal at 75% TTL and clean shutdown unmapping (`DeletePortMapping` / `lifetime = 0`).
#[derive(Debug, Clone)]
pub struct GatewayPortLease {
    pub protocol: GatewayProtocol,
    pub transport: PortProtocol,
    pub local_v4: Ipv4Addr,
    pub local_port: u16,
    pub external_addr: SocketAddr,
    pub lease_secs: u32,
    pub mapped_at: Instant,
    gateway_sock: Option<SocketAddr>,
    pcp_nonce: Option<[u8; 12]>,
    upnp_ctrl: Option<(Ipv4Addr, u16, String, String)>,
}

impl GatewayPortLease {
    /// Returns how long to wait before proactively renewing this router mapping (75% of TTL).
    pub fn renewal_interval(&self) -> Duration {
        lease_renewal_interval(self.lease_secs)
    }

    /// Concise human-readable diagnostic summary.
    pub fn summary(&self) -> String {
        format!(
            "{} {} {}:{} -> {} (TTL {}s, age {}s)",
            self.protocol.label(),
            self.transport.label(),
            self.local_v4,
            self.local_port,
            self.external_addr,
            self.lease_secs,
            self.mapped_at.elapsed().as_secs()
        )
    }
}

/// Computes proactive gateway lease renewal cadence (75% of lease TTL, bounded to `60s..=3600s`).
pub const fn lease_renewal_interval(lease_secs: u32) -> Duration {
    let renew = ((lease_secs as u64) * 3) / 4;
    let clamped = if renew < 60 {
        60
    } else if renew > 3600 {
        3600
    } else {
        renew
    };
    Duration::from_secs(clamped)
}

/// Builds a 12-byte RFC 6886 NAT-PMP UDP or TCP mapping packet (`lease_secs = 0` deletes mapping).
pub fn build_nat_pmp_map_packet_for(
    transport: PortProtocol,
    local_port: u16,
    ext_port: u16,
    lease_secs: u32,
) -> [u8; 12] {
    let mut req = [0u8; 12];
    req[0] = 0;
    req[1] = transport.nat_pmp_opcode();
    req[4..6].copy_from_slice(&local_port.to_be_bytes());
    req[6..8].copy_from_slice(&ext_port.to_be_bytes());
    req[8..12].copy_from_slice(&lease_secs.to_be_bytes());
    req
}

/// Builds a 12-byte RFC 6886 NAT-PMP UDP mapping packet (`lease_secs = 0` deletes the mapping).
pub fn build_nat_pmp_map_packet(local_port: u16, ext_port: u16, lease_secs: u32) -> [u8; 12] {
    build_nat_pmp_map_packet_for(PortProtocol::Udp, local_port, ext_port, lease_secs)
}

/// Builds a 60-byte RFC 6887 PCP v2 UDP or TCP `MAP` packet (`lease_secs = 0` deletes mapping).
pub fn build_pcp_map_packet_for(
    transport: PortProtocol,
    local_v4: Ipv4Addr,
    local_port: u16,
    ext_port: u16,
    lease_secs: u32,
    nonce: [u8; 12],
) -> [u8; 60] {
    let mut req = [0u8; 60];
    req[0] = 2; // PCP v2
    req[1] = 1; // Opcode MAP
    req[4..8].copy_from_slice(&lease_secs.to_be_bytes());
    req[18] = 0xFF;
    req[19] = 0xFF;
    req[20..24].copy_from_slice(&local_v4.octets());
    req[24..36].copy_from_slice(&nonce);
    req[36] = transport.pcp_protocol_num();
    req[40..42].copy_from_slice(&local_port.to_be_bytes());
    req[42..44].copy_from_slice(&ext_port.to_be_bytes());
    req[54] = 0xFF;
    req[55] = 0xFF;
    req
}

/// Builds a 60-byte RFC 6887 PCP v2 UDP `MAP` packet (`lease_secs = 0` deletes the mapping).
pub fn build_pcp_map_packet(
    local_v4: Ipv4Addr,
    local_port: u16,
    ext_port: u16,
    lease_secs: u32,
    nonce: [u8; 12],
) -> [u8; 60] {
    build_pcp_map_packet_for(
        PortProtocol::Udp,
        local_v4,
        local_port,
        ext_port,
        lease_secs,
        nonce,
    )
}

/// Builds an HTTP/1.1 SOAP `AddPortMapping` request for UPnP IGD (UDP or TCP).
#[allow(clippy::too_many_arguments)]
pub fn build_upnp_add_port_mapping_request(
    transport: PortProtocol,
    ctrl_ip: Ipv4Addr,
    ctrl_port: u16,
    ctrl_path: &str,
    service_type: &str,
    ext_port: u16,
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
) -> String {
    let proto = transport.label();
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:AddPortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{ext_port}</NewExternalPort>\
         <NewProtocol>{proto}</NewProtocol>\
         <NewInternalPort>{local_port}</NewInternalPort>\
         <NewInternalClient>{local_v4}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>AetherDesk</NewPortMappingDescription>\
         <NewLeaseDuration>{lease_secs}</NewLeaseDuration>\
         </u:AddPortMapping></s:Body></s:Envelope>"
    );
    format!(
        "POST {ctrl_path} HTTP/1.1\r\nHost: {ctrl_ip}:{ctrl_port}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service_type}#AddPortMapping\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Builds an HTTP/1.1 SOAP `DeletePortMapping` request for UPnP IGD teardown cleanup (UDP or TCP).
pub fn build_upnp_delete_port_mapping_request_for(
    transport: PortProtocol,
    ctrl_ip: Ipv4Addr,
    ctrl_port: u16,
    ctrl_path: &str,
    service_type: &str,
    ext_port: u16,
) -> String {
    let proto = transport.label();
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:DeletePortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{ext_port}</NewExternalPort>\
         <NewProtocol>{proto}</NewProtocol>\
         </u:DeletePortMapping></s:Body></s:Envelope>"
    );
    format!(
        "POST {ctrl_path} HTTP/1.1\r\nHost: {ctrl_ip}:{ctrl_port}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service_type}#DeletePortMapping\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Builds an HTTP/1.1 SOAP `DeletePortMapping` request for UPnP IGD UDP teardown cleanup.
pub fn build_upnp_delete_port_mapping_request(
    ctrl_ip: Ipv4Addr,
    ctrl_port: u16,
    ctrl_path: &str,
    service_type: &str,
    ext_port: u16,
) -> String {
    build_upnp_delete_port_mapping_request_for(
        PortProtocol::Udp,
        ctrl_ip,
        ctrl_port,
        ctrl_path,
        service_type,
        ext_port,
    )
}

static MAPPED_PORTS_CACHE: OnceLock<
    Mutex<HashMap<(PortProtocol, Ipv4Addr, u16), GatewayPortLease>>,
> = OnceLock::new();

fn port_map_cache() -> &'static Mutex<HashMap<(PortProtocol, Ipv4Addr, u16), GatewayPortLease>> {
    MAPPED_PORTS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns a concise diagnostic summary of all currently active gateway UDP/TCP port mappings.
pub fn active_gateway_mapping_summary() -> String {
    let guard = port_map_cache().lock();
    if guard.is_empty() {
        return "none (no active UPnP/PCP/NAT-PMP lease)".to_string();
    }
    guard
        .values()
        .map(GatewayPortLease::summary)
        .collect::<Vec<_>>()
        .join("; ")
}

fn candidate_gateways(local_v4: Ipv4Addr) -> Vec<Ipv4Addr> {
    let o = local_v4.octets();
    let mut gws = Vec::with_capacity(3);
    for last in [1u8, 254] {
        let gw = Ipv4Addr::new(o[0], o[1], o[2], last);
        if gw != local_v4 && !gws.contains(&gw) {
            gws.push(gw);
        }
    }
    if o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) {
        let gw0 = Ipv4Addr::new(o[0], o[1], 0, 1);
        if gw0 != local_v4 && !gws.contains(&gw0) {
            gws.push(gw0);
        }
    }
    gws
}

/// Binds a UDP socket on `local_v4:0` when contacting a real LAN gateway (prevents Windows
/// multi-NIC routing to WSL2/Hyper-V), falling back to `0.0.0.0:0` for loopback mock tests.
async fn bind_udp_for_gateway(local_v4: Ipv4Addr, gateway: SocketAddr) -> std::io::Result<UdpSocket> {
    if !local_v4.is_unspecified() && !gateway.ip().is_loopback() {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local_v4, 0))).await {
            return Ok(sock);
        }
    }
    UdpSocket::bind("0.0.0.0:0").await
}

/// Sets `IP_MULTICAST_IF` on a bound IPv4 UDP socket so Windows/Linux/macOS multi-NIC hosts
/// transmit SSDP `239.255.255.250:1900` out of the exact `local_v4` physical LAN interface.
fn set_ipv4_multicast_interface(std_sock: &std::net::UdpSocket, local_v4: Ipv4Addr) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let addr = local_v4.octets();
        unsafe {
            let _ = libc::setsockopt(
                std_sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MULTICAST_IF,
                addr.as_ptr().cast(),
                addr.len() as libc::socklen_t,
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        let addr = local_v4.octets();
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
            }
            // IPPROTO_IP = 0, IP_MULTICAST_IF = 9 (Winsock2 ws2ipdef.h)
            let _ = setsockopt(
                std_sock.as_raw_socket() as usize,
                0,
                9,
                addr.as_ptr(),
                addr.len() as i32,
            );
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (std_sock, local_v4);
    }
}

/// Binds an SSDP multicast discovery socket explicitly pinned to `local_v4` (`bind` +
/// `IP_MULTICAST_IF`) so Windows multi-NIC hosts always transmit `239.255.255.250:1900` on the
/// intended physical LAN interface rather than a virtual switch.
fn bind_ssdp_udp_for_lan(local_v4: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local_v4, 0)))?;
    std_sock.set_nonblocking(true)?;
    set_ipv4_multicast_interface(&std_sock, local_v4);
    let _ = std_sock.set_multicast_ttl_v4(2);
    UdpSocket::from_std(std_sock)
}

/// Attempts to open (or proactively renew) a UDP or TCP port mapping on the local LAN gateway via
/// NAT-PMP (RFC 6886), PCP (RFC 6887), and UPnP IGD concurrently.
pub async fn try_map_gateway_port(
    transport: PortProtocol,
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    budget: Duration,
) -> Option<SocketAddr> {
    try_acquire_gateway_lease(transport, local_v4, local_port, lease_secs, budget)
        .await
        .map(|l| l.external_addr)
}

/// Attempts to open (or proactively renew) a UDP port mapping on the local LAN gateway via
/// NAT-PMP (RFC 6886), PCP (RFC 6887), and UPnP IGD (SSDP + SOAP `AddPortMapping`) concurrently.
///
/// Returns `Some(public_wan_addr)` ONLY when the router returns a genuinely publicly routable
/// IPv4 address (filtering out double-NAT private/CGNAT external IPs). Active leases are cached
/// and automatically renewed at 75% TTL, and cleanly unmapped on [`release_all_gateway_leases`].
pub async fn try_map_gateway_udp_port(
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    budget: Duration,
) -> Option<SocketAddr> {
    try_map_gateway_port(PortProtocol::Udp, local_v4, local_port, lease_secs, budget).await
}

/// Opens (or renews) a TCP port mapping on the local LAN gateway via UPnP/PCP/NAT-PMP so a
/// NAT3/router-firewalled TCP listening socket can accept direct inbound connections from NAT4.
pub async fn try_open_tcp_port(
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    budget: Duration,
) -> Option<GatewayPortLease> {
    try_acquire_gateway_lease(PortProtocol::Tcp, local_v4, local_port, lease_secs, budget).await
}

/// Resolves a publicly routable TCP external address for `local_port` via UPnP/PCP/NAT-PMP.
/// When `local_v4` is `None`, automatically prefers the OS default-route physical LAN interface.
pub async fn resolve_tcp_public_addr(
    local_v4: Option<Ipv4Addr>,
    local_port: u16,
    lease_secs: u32,
    budget: Duration,
) -> Option<SocketAddr> {
    if let Some(ip) = local_v4 {
        return try_open_tcp_port(ip, local_port, lease_secs, budget)
            .await
            .map(|l| l.external_addr);
    }
    try_map_gateway_port_best_lan(PortProtocol::Tcp, &[], local_port, lease_secs, budget)
        .await
        .map(|l| l.external_addr)
}

/// Multi-NIC safe gateway mapper: prefers the OS default-route physical LAN interface first (never
/// letting WSL2/Hyper-V/Docker `.1` virtual switches hijack UPnP/PCP/NAT-PMP), and races up to 3
/// candidate private LAN interfaces concurrently within `budget`.
pub async fn try_map_gateway_port_best_lan(
    transport: PortProtocol,
    extra_local_ips: &[IpAddr],
    local_port: u16,
    lease_secs: u32,
    budget: Duration,
) -> Option<GatewayPortLease> {
    if local_port == 0 {
        return None;
    }
    let lans = collect_candidate_lan_v4s(extra_local_ips);
    if lans.is_empty() {
        return None;
    }
    // Fast-path: return an already-valid cached lease immediately on any candidate LAN.
    for &lan_v4 in &lans {
        if let Some(lease) = port_map_cache()
            .lock()
            .get(&(transport, lan_v4, local_port))
            .cloned()
        {
            if lease.mapped_at.elapsed() < lease.renewal_interval() {
                return Some(lease);
            }
        }
    }
    if lans.len() == 1 {
        return try_acquire_gateway_lease(transport, lans[0], local_port, lease_secs, budget).await;
    }
    let mut set = JoinSet::new();
    for (idx, lan_v4) in lans.into_iter().take(3).enumerate() {
        set.spawn(async move {
            // Give the default-route physical LAN interface a brief head-start over fallback NICs.
            if idx > 0 {
                tokio::time::sleep(Duration::from_millis(35 * idx as u64)).await;
            }
            try_acquire_gateway_lease(transport, lan_v4, local_port, lease_secs, budget).await
        });
    }
    let deadline = tokio::time::Instant::now() + budget;
    let mut winner: Option<GatewayPortLease> = None;
    while winner.is_none() {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        match tokio::time::timeout_at(deadline, set.join_next()).await {
            Ok(Some(Ok(Some(lease)))) => winner = Some(lease),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    winner
}

/// Acquires (or renews at 75% TTL) a tracked UDP [`GatewayPortLease`] across NAT-PMP, PCP, and UPnP IGD.
pub async fn try_acquire_gateway_udp_lease(
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    budget: Duration,
) -> Option<GatewayPortLease> {
    try_acquire_gateway_lease(PortProtocol::Udp, local_v4, local_port, lease_secs, budget).await
}

/// Acquires (or renews at 75% TTL) a tracked UDP or TCP [`GatewayPortLease`] across NAT-PMP, PCP,
/// and UPnP IGD concurrently.
pub async fn try_acquire_gateway_lease(
    transport: PortProtocol,
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    budget: Duration,
) -> Option<GatewayPortLease> {
    if !is_private_rfc1918_v4(local_v4) || local_port == 0 {
        return None;
    }

    let existing = port_map_cache()
        .lock()
        .get(&(transport, local_v4, local_port))
        .cloned();
    if let Some(mut lease) = existing {
        if lease.mapped_at.elapsed() < lease.renewal_interval() {
            return Some(lease);
        }
        // Proactively renew directly against the winning gateway/protocol before expiry!
        if renew_gateway_lease(&mut lease, budget).await {
            port_map_cache()
                .lock()
                .insert((transport, local_v4, local_port), lease.clone());
            return Some(lease);
        }
    }

    let gws = candidate_gateways(local_v4);
    let mut set = JoinSet::new();

    for gw in gws {
        let gw_sock = SocketAddr::V4(SocketAddrV4::new(gw, 5351));
        set.spawn(async move {
            try_nat_pmp_lease_on_gateway(
                transport, gw_sock, local_v4, local_port, lease_secs, budget,
            )
            .await
        });
        set.spawn(async move {
            try_pcp_lease_on_gateway(transport, gw_sock, local_v4, local_port, lease_secs, budget)
                .await
        });
    }
    set.spawn(async move {
        try_upnp_igd_lease(transport, local_v4, local_port, lease_secs, budget).await
    });

    let deadline = tokio::time::Instant::now() + budget;
    let mut winner: Option<GatewayPortLease> = None;
    while winner.is_none() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout_at(deadline, set.join_next()).await {
            Ok(Some(Ok(Some(lease)))) => {
                if let SocketAddr::V4(v4) = lease.external_addr {
                    if is_public_routable_v4(*v4.ip()) && v4.port() >= 1024 {
                        winner = Some(lease);
                    }
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();

    if let Some(ref lease) = winner {
        tracing::info!(
            "Gateway {} port mapping active ({}): {}:{} -> {} (lease={}s, next_renew={}s)",
            transport.label(),
            lease.protocol.label(),
            local_v4,
            local_port,
            lease.external_addr,
            lease.lease_secs,
            lease.renewal_interval().as_secs()
        );
        port_map_cache()
            .lock()
            .insert((transport, local_v4, local_port), lease.clone());
    }
    winner
}

/// Proactively renews an existing UDP [`GatewayPortLease`] directly against its winning gateway.
pub async fn renew_gateway_udp_lease(lease: &mut GatewayPortLease, budget: Duration) -> bool {
    renew_gateway_lease(lease, budget).await
}

/// Proactively renews an existing UDP or TCP [`GatewayPortLease`] directly against its winning gateway.
pub async fn renew_gateway_lease(lease: &mut GatewayPortLease, budget: Duration) -> bool {
    match lease.protocol {
        GatewayProtocol::NatPmp => {
            let Some(gw) = lease.gateway_sock else {
                return false;
            };
            if let Some(renewed) = try_nat_pmp_lease_on_gateway(
                lease.transport,
                gw,
                lease.local_v4,
                lease.local_port,
                lease.lease_secs,
                budget,
            )
            .await
            {
                *lease = renewed;
                return true;
            }
            false
        }
        GatewayProtocol::Pcp => {
            let Some(gw) = lease.gateway_sock else {
                return false;
            };
            let nonce = lease.pcp_nonce.unwrap_or_else(|| {
                let mut n = [0u8; 12];
                OsRng.fill_bytes(&mut n);
                n
            });
            if let Some(renewed) = try_pcp_lease_with_nonce(
                lease.transport,
                gw,
                lease.local_v4,
                lease.local_port,
                lease.external_addr.port(),
                lease.lease_secs,
                nonce,
                budget,
            )
            .await
            {
                *lease = renewed;
                return true;
            }
            false
        }
        GatewayProtocol::UpnpIgd => {
            let Some((ctrl_ip, ctrl_port, ref ctrl_path, ref service_type)) = lease.upnp_ctrl else {
                return false;
            };
            let deadline = tokio::time::Instant::now() + budget;
            let map_req = build_upnp_add_port_mapping_request(
                lease.transport,
                ctrl_ip,
                ctrl_port,
                ctrl_path,
                service_type,
                lease.external_addr.port(),
                lease.local_v4,
                lease.local_port,
                lease.lease_secs,
            );
            if let Some(resp) = upnp_http_exchange(ctrl_ip, ctrl_port, &map_req, deadline).await {
                if resp.lines().next().unwrap_or_default().contains(" 200") {
                    lease.mapped_at = Instant::now();
                    return true;
                }
            }
            false
        }
    }
}

/// Cleanly deletes an active UDP port mapping from the router (`DeletePortMapping` SOAP / `lifetime = 0`).
pub async fn unmap_gateway_udp_lease(lease: &GatewayPortLease, budget: Duration) -> bool {
    unmap_gateway_lease(lease, budget).await
}

/// Cleanly deletes an active UDP or TCP port mapping from the router (`DeletePortMapping` SOAP / `lifetime = 0`).
pub async fn unmap_gateway_lease(lease: &GatewayPortLease, budget: Duration) -> bool {
    port_map_cache()
        .lock()
        .remove(&(lease.transport, lease.local_v4, lease.local_port));
    match lease.protocol {
        GatewayProtocol::NatPmp => {
            let Some(gw) = lease.gateway_sock else {
                return false;
            };
            let Ok(sock) = bind_udp_for_gateway(lease.local_v4, gw).await else {
                return false;
            };
            let pkt = build_nat_pmp_map_packet_for(lease.transport, lease.local_port, 0, 0);
            if sock.send_to(&pkt, gw).await.is_err() {
                return false;
            }
            let expected_op = lease.transport.nat_pmp_resp_opcode();
            let mut buf = [0u8; 32];
            matches!(
                tokio::time::timeout(budget, sock.recv_from(&mut buf)).await,
                Ok(Ok((n, _))) if n >= 16 && buf[0] == 0 && buf[1] == expected_op
            )
        }
        GatewayProtocol::Pcp => {
            let Some(gw) = lease.gateway_sock else {
                return false;
            };
            let Some(nonce) = lease.pcp_nonce else {
                return false;
            };
            let Ok(sock) = bind_udp_for_gateway(lease.local_v4, gw).await else {
                return false;
            };
            let pkt = build_pcp_map_packet_for(
                lease.transport,
                lease.local_v4,
                lease.local_port,
                0,
                0,
                nonce,
            );
            if sock.send_to(&pkt, gw).await.is_err() {
                return false;
            }
            let mut resp = [0u8; 64];
            matches!(
                tokio::time::timeout(budget, sock.recv_from(&mut resp)).await,
                Ok(Ok((n, _))) if n >= 60 && resp[0] == 2 && resp[1] == 0x81 && resp[3] == 0
            )
        }
        GatewayProtocol::UpnpIgd => {
            let Some((ctrl_ip, ctrl_port, ref ctrl_path, ref service_type)) = lease.upnp_ctrl else {
                return false;
            };
            let deadline = tokio::time::Instant::now() + budget;
            let req = build_upnp_delete_port_mapping_request_for(
                lease.transport,
                ctrl_ip,
                ctrl_port,
                ctrl_path,
                service_type,
                lease.external_addr.port(),
            );
            upnp_http_exchange(ctrl_ip, ctrl_port, &req, deadline)
                .await
                .is_some_and(|r| r.lines().next().unwrap_or_default().contains(" 200"))
        }
    }
}

/// Gracefully removes all active router UDP/TCP port mappings during node shutdown.
pub async fn release_all_gateway_leases(budget: Duration) -> usize {
    let leases: Vec<GatewayPortLease> = {
        let mut guard = port_map_cache().lock();
        guard.drain().map(|(_, v)| v).collect()
    };
    let mut released = 0usize;
    for lease in leases {
        if unmap_gateway_lease(&lease, budget).await {
            released += 1;
        }
    }
    released
}

/// RFC 6886 NAT-PMP external IP query + UDP or TCP port map request (`gateway:5351/udp`).
pub async fn try_nat_pmp_on_gateway_for(
    transport: PortProtocol,
    gateway: SocketAddr,
    local_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<SocketAddr> {
    try_nat_pmp_lease_on_gateway(
        transport,
        gateway,
        Ipv4Addr::UNSPECIFIED,
        local_port,
        lease_secs,
        timeout,
    )
    .await
    .map(|l| l.external_addr)
}

/// RFC 6886 NAT-PMP external IP query + UDP port map request (`gateway:5351/udp`).
pub async fn try_nat_pmp_on_gateway(
    gateway: SocketAddr,
    local_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<SocketAddr> {
    try_nat_pmp_on_gateway_for(PortProtocol::Udp, gateway, local_port, lease_secs, timeout).await
}

async fn try_nat_pmp_lease_on_gateway(
    transport: PortProtocol,
    gateway: SocketAddr,
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<GatewayPortLease> {
    let sock = bind_udp_for_gateway(local_v4, gateway).await.ok()?;
    let deadline = tokio::time::Instant::now() + timeout;

    // 1. Public Address Request (2 bytes: ver=0, op=0)
    let _ = sock.send_to(&[0u8, 0u8], gateway).await.ok()?;
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n < 12 || buf[0] != 0 || buf[1] != 128 || u16::from_be_bytes([buf[2], buf[3]]) != 0 {
        return None;
    }
    let ext_ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);

    // 2. UDP/TCP Mapping Request (12 bytes: ver=0, op=1|2, res=0, int_port, ext_port, lifetime)
    let req = build_nat_pmp_map_packet_for(transport, local_port, local_port, lease_secs);
    let _ = sock.send_to(&req, gateway).await.ok()?;

    let (n2, _) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let expected_op = transport.nat_pmp_resp_opcode();
    if n2 < 16 || buf[0] != 0 || buf[1] != expected_op || u16::from_be_bytes([buf[2], buf[3]]) != 0
    {
        return None;
    }
    let ext_port = u16::from_be_bytes([buf[10], buf[11]]);
    if ext_port == 0 {
        return None;
    }
    let granted_lease = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]).max(60);
    Some(GatewayPortLease {
        protocol: GatewayProtocol::NatPmp,
        transport,
        local_v4,
        local_port,
        external_addr: SocketAddr::V4(SocketAddrV4::new(ext_ip, ext_port)),
        lease_secs: granted_lease,
        mapped_at: Instant::now(),
        gateway_sock: Some(gateway),
        pcp_nonce: None,
        upnp_ctrl: None,
    })
}

/// RFC 6887 Port Control Protocol (PCP v2) `MAP` request for UDP or TCP (`gateway:5351/udp`).
pub async fn try_pcp_on_gateway_for(
    transport: PortProtocol,
    gateway: SocketAddr,
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<SocketAddr> {
    try_pcp_lease_on_gateway(transport, gateway, local_v4, local_port, lease_secs, timeout)
        .await
        .map(|l| l.external_addr)
}

/// RFC 6887 Port Control Protocol (PCP v2) `MAP` request for UDP (`gateway:5351/udp`).
pub async fn try_pcp_on_gateway(
    gateway: SocketAddr,
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<SocketAddr> {
    try_pcp_on_gateway_for(
        PortProtocol::Udp,
        gateway,
        local_v4,
        local_port,
        lease_secs,
        timeout,
    )
    .await
}

async fn try_pcp_lease_on_gateway(
    transport: PortProtocol,
    gateway: SocketAddr,
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<GatewayPortLease> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    try_pcp_lease_with_nonce(
        transport, gateway, local_v4, local_port, local_port, lease_secs, nonce, timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn try_pcp_lease_with_nonce(
    transport: PortProtocol,
    gateway: SocketAddr,
    local_v4: Ipv4Addr,
    local_port: u16,
    suggested_ext_port: u16,
    lease_secs: u32,
    nonce: [u8; 12],
    timeout: Duration,
) -> Option<GatewayPortLease> {
    let sock = bind_udp_for_gateway(local_v4, gateway).await.ok()?;
    let req = build_pcp_map_packet_for(
        transport,
        local_v4,
        local_port,
        suggested_ext_port,
        lease_secs,
        nonce,
    );

    let _ = sock.send_to(&req, gateway).await.ok()?;
    let mut resp = [0u8; 128];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut resp))
        .await
        .ok()?
        .ok()?;
    // Response: ver=2, opcode=0x81 (MAP response), result=0, matching nonce, ext_port + ext_ip
    if n < 60
        || resp[0] != 2
        || resp[1] != 0x81
        || resp[3] != 0
        || resp[24..36] != nonce
    {
        return None;
    }
    let ext_port = u16::from_be_bytes([resp[42], resp[43]]);
    if ext_port == 0 {
        return None;
    }
    let granted_lease = u32::from_be_bytes([resp[4], resp[5], resp[6], resp[7]]).max(60);
    // Check IPv4-mapped IPv6 `::ffff:a.b.c.d` at bytes 44..60
    if resp[44..54].iter().all(|&b| b == 0) && resp[54] == 0xFF && resp[55] == 0xFF {
        let ext_ip = Ipv4Addr::new(resp[56], resp[57], resp[58], resp[59]);
        return Some(GatewayPortLease {
            protocol: GatewayProtocol::Pcp,
            transport,
            local_v4,
            local_port,
            external_addr: SocketAddr::V4(SocketAddrV4::new(ext_ip, ext_port)),
            lease_secs: granted_lease,
            mapped_at: Instant::now(),
            gateway_sock: Some(gateway),
            pcp_nonce: Some(nonce),
            upnp_ctrl: None,
        });
    }
    None
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

fn extract_upnp_service_control_url(xml: &str) -> Option<(&'static str, String)> {
    const SERVICE_TYPES: &[&str] = &[
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for &st in SERVICE_TYPES {
        if let Some(pos) = xml.find(st) {
            let tail = &xml[pos..];
            let block_end = tail.find("</service>").unwrap_or(tail.len());
            if let Some(ctrl) = extract_xml_tag(&tail[..block_end], "controlURL") {
                if !ctrl.is_empty() {
                    return Some((st, ctrl.to_string()));
                }
            }
        }
    }
    None
}

async fn upnp_http_exchange(
    host: Ipv4Addr,
    port: u16,
    request: &str,
    deadline: tokio::time::Instant,
) -> Option<String> {
    let mut stream =
        tokio::time::timeout_at(deadline, TcpStream::connect((host, port)))
            .await
            .ok()?
            .ok()?;
    let _ = stream.set_nodelay(true);
    tokio::time::timeout_at(deadline, stream.write_all(request.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::with_capacity(4096);
    let mut limited = stream.take(32 * 1024);
    let _ = tokio::time::timeout_at(deadline, limited.read_to_end(&mut buf)).await;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Zero-dependency UPnP IGD SSDP `M-SEARCH` (pinned to `local_v4` + `IP_MULTICAST_IF`) +
/// HTTP SOAP `AddPortMapping` (UDP or TCP) & `GetExternalIPAddress`.
async fn try_upnp_igd_lease(
    transport: PortProtocol,
    local_v4: Ipv4Addr,
    local_port: u16,
    lease_secs: u32,
    budget: Duration,
) -> Option<GatewayPortLease> {
    let deadline = tokio::time::Instant::now() + budget;
    let ssdp_dst: SocketAddr = "239.255.255.250:1900".parse().ok()?;
    let sock = bind_ssdp_udp_for_lan(local_v4).ok()?;

    const TARGETS: &[&str] = &[
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    ];
    for &st in TARGETS {
        let req = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(req.as_bytes(), ssdp_dst).await;
    }

    let ssdp_deadline =
        (tokio::time::Instant::now() + Duration::from_millis(280)).min(deadline);
    let mut location_url: Option<Url> = None;
    let mut buf = [0u8; 2048];
    while tokio::time::Instant::now() < ssdp_deadline {
        let Ok(Ok((n, from))) =
            tokio::time::timeout_at(ssdp_deadline, sock.recv_from(&mut buf)).await
        else {
            break;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("location") {
                    if let Ok(parsed) = Url::parse(v.trim()) {
                        // Strict SSRF guard: UPnP LOCATION MUST be HTTP on the EXACT RFC1918 IPv4
                        // that sent the SSDP reply (prevents LAN third-party SSRF).
                        if parsed.scheme() == "http" {
                            if let Some(url::Host::Ipv4(ip)) = parsed.host() {
                                if is_private_rfc1918_v4(ip)
                                    && IpAddr::V4(ip) == from.ip().to_canonical()
                                {
                                    location_url = Some(parsed);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        if location_url.is_some() {
            break;
        }
    }

    let loc = location_url?;
    let host_ip = match loc.host()? {
        url::Host::Ipv4(ip) => ip,
        _ => return None,
    };
    let host_port = loc.port_or_known_default().unwrap_or(80);
    let desc_path = if let Some(q) = loc.query() {
        format!("{}?{q}", loc.path())
    } else {
        loc.path().to_string()
    };

    let get_req = format!(
        "GET {desc_path} HTTP/1.1\r\nHost: {host_ip}:{host_port}\r\nConnection: close\r\n\r\n"
    );
    let desc_resp = upnp_http_exchange(host_ip, host_port, &get_req, deadline).await?;
    let (service_type, raw_ctrl) = extract_upnp_service_control_url(&desc_resp)?;
    let ctrl_url = loc.join(&raw_ctrl).ok()?;
    let ctrl_ip = match ctrl_url.host()? {
        url::Host::Ipv4(ip) if is_private_rfc1918_v4(ip) && ip == host_ip => ip,
        _ => return None,
    };
    let ctrl_port = ctrl_url.port_or_known_default().unwrap_or(80);
    let ctrl_path = if let Some(q) = ctrl_url.query() {
        format!("{}?{q}", ctrl_url.path())
    } else {
        ctrl_url.path().to_string()
    };

    // 1. SOAP AddPortMapping (UDP or TCP)
    let map_req = build_upnp_add_port_mapping_request(
        transport,
        ctrl_ip,
        ctrl_port,
        &ctrl_path,
        service_type,
        local_port,
        local_v4,
        local_port,
        lease_secs,
    );
    let map_resp = upnp_http_exchange(ctrl_ip, ctrl_port, &map_req, deadline).await?;
    if !map_resp.lines().next().unwrap_or_default().contains(" 200") {
        return None;
    }

    // 2. SOAP GetExternalIPAddress
    let ext_body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:GetExternalIPAddress xmlns:u=\"{service_type}\"/></s:Body></s:Envelope>"
    );
    let ext_req = format!(
        "POST {ctrl_path} HTTP/1.1\r\nHost: {ctrl_ip}:{ctrl_port}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service_type}#GetExternalIPAddress\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ext_body}",
        ext_body.len()
    );
    let ext_resp = upnp_http_exchange(ctrl_ip, ctrl_port, &ext_req, deadline).await?;
    let ext_ip_str = extract_xml_tag(&ext_resp, "NewExternalIPAddress")?;
    let ext_ip: Ipv4Addr = ext_ip_str.parse().ok()?;
    Some(GatewayPortLease {
        protocol: GatewayProtocol::UpnpIgd,
        transport,
        local_v4,
        local_port,
        external_addr: SocketAddr::V4(SocketAddrV4::new(ext_ip, local_port)),
        lease_secs: lease_secs.max(60),
        mapped_at: Instant::now(),
        gateway_sock: None,
        pcp_nonce: None,
        upnp_ctrl: Some((ctrl_ip, ctrl_port, ctrl_path, service_type.to_string())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_rfc5389_request_and_xor_mapped_v4_v6_parse() {
        let (tx_id, req) = build_stun_binding_request();
        assert_eq!(req.len(), 20);
        assert!(is_likely_stun_packet(&req));
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[4..8], &STUN_MAGIC_BYTES);
        assert_eq!(&req[8..20], &tx_id);

        // IPv4 XOR-MAPPED-ADDRESS response
        let expected_v4: SocketAddr = "36.157.231.112:3081".parse().unwrap();
        let mut resp4 = [0u8; 32];
        resp4[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        resp4[2..4].copy_from_slice(&12u16.to_be_bytes());
        resp4[4..8].copy_from_slice(&STUN_MAGIC_BYTES);
        resp4[8..20].copy_from_slice(&tx_id);
        resp4[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
        resp4[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp4[25] = 0x01;
        resp4[26..28].copy_from_slice(&(3081u16 ^ 0x2112).to_be_bytes());
        let ip4 = [36u8, 157, 231, 112];
        for i in 0..4 {
            resp4[28 + i] = ip4[i] ^ STUN_MAGIC_BYTES[i];
        }
        let srv: SocketAddr = "47.107.85.52:3478".parse().unwrap();
        let obs4 = try_parse_stun_binding_response(&resp4, srv).expect("parse v4 stun");
        assert_eq!(obs4.tx_id, tx_id);
        assert_eq!(obs4.mapped_addr, expected_v4);

        // IPv6 XOR-MAPPED-ADDRESS response
        let expected_v6: SocketAddr = "[2409:8a50:480:4f90::1]:54322".parse().unwrap();
        let mut resp6 = [0u8; 44];
        resp6[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        resp6[2..4].copy_from_slice(&24u16.to_be_bytes());
        resp6[4..8].copy_from_slice(&STUN_MAGIC_BYTES);
        resp6[8..20].copy_from_slice(&tx_id);
        resp6[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
        resp6[22..24].copy_from_slice(&20u16.to_be_bytes());
        resp6[25] = 0x02;
        resp6[26..28].copy_from_slice(&(54322u16 ^ 0x2112).to_be_bytes());
        let v6_bytes = match expected_v6.ip() {
            IpAddr::V6(v6) => v6.octets(),
            _ => unreachable!(),
        };
        for i in 0..4 {
            resp6[28 + i] = v6_bytes[i] ^ STUN_MAGIC_BYTES[i];
        }
        for i in 0..12 {
            resp6[32 + i] = v6_bytes[4 + i] ^ tx_id[i];
        }
        let obs6 = try_parse_stun_binding_response(&resp6, srv).expect("parse v6 stun");
        assert_eq!(obs6.mapped_addr, expected_v6);
    }

    #[test]
    fn nat_classifier_distinguishes_eim_delta_and_random_symmetric() {
        let local = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))];
        let s1: IpAddr = "1.1.1.1".parse().unwrap();
        let s2: IpAddr = "8.8.8.8".parse().unwrap();
        let s3: IpAddr = "119.29.29.29".parse().unwrap();

        // 1. Cone / Endpoint-Independent Mapping
        let (kind, delta, addrs) = classify_nat_observations(
            &local,
            &[
                (s1, "42.48.43.55:12123".parse().unwrap()),
                (s2, "42.48.43.55:12123".parse().unwrap()),
            ],
        );
        assert_eq!(kind, NatMappingKind::EndpointIndependent);
        assert_eq!(delta, 0);
        assert_eq!(addrs, vec!["42.48.43.55:12123".parse::<SocketAddr>().unwrap()]);

        // 2. Sequential Delta Symmetric (+2 stride)
        let (kind_d, delta_d, addrs_d) = classify_nat_observations(
            &local,
            &[
                (s1, "36.157.231.112:3081".parse().unwrap()),
                (s2, "36.157.231.112:3083".parse().unwrap()),
                (s3, "36.157.231.112:3085".parse().unwrap()),
            ],
        );
        assert_eq!(kind_d, NatMappingKind::SequentialDelta);
        assert_eq!(delta_d, 2);
        assert_eq!(addrs_d[0].port(), 3085); // latest observed port first

        // 3. Random Symmetric (wide jump)
        let (kind_r, delta_r, _) = classify_nat_observations(
            &local,
            &[
                (s1, "36.157.231.112:14200".parse().unwrap()),
                (s2, "36.157.231.112:51892".parse().unwrap()),
            ],
        );
        assert_eq!(kind_r, NatMappingKind::RandomSymmetric);
        assert_eq!(delta_r, 0);
    }

    #[test]
    fn port_prediction_and_pba_block_sweep_coverage() {
        let delta_ports = generate_delta_predicted_ports(3085, 2);
        assert!(delta_ports.contains(&3087));
        assert!(delta_ports.contains(&3089));
        assert!(delta_ports.contains(&3133)); // 3085 + 24*2
        assert!(delta_ports.iter().all(|&p| p >= 1024 && p != 3085));

        let pba_ports = generate_pba_birthday_ports(12123, 256);
        assert_eq!(pba_ports.len(), 256);
        assert!(pba_ports.iter().all(|&p| p >= 1024 && p != 12123));
        // Verify uniqueness and aligned 512-port block (`11776..=12287`) high density
        let uniq: HashSet<u16> = pba_ports.iter().copied().collect();
        assert_eq!(uniq.len(), pba_ports.len());
        let in_pba = pba_ports
            .iter()
            .filter(|&&p| (11776..=12287).contains(&p))
            .count();
        assert!(in_pba >= 200, "expected >=200 probes inside 512-port PBA block, got {in_pba}");
    }

    #[tokio::test]
    async fn nat_pmp_and_pcp_mock_gateway_mapping_roundtrip() {
        // Mock NAT-PMP gateway
        let pmp_gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pmp_addr = pmp_gw.local_addr().unwrap();
        let pmp_srv = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            for _ in 0..2 {
                let (n, src) = pmp_gw.recv_from(&mut buf).await.unwrap();
                if n == 2 && buf[0] == 0 && buf[1] == 0 {
                    let mut resp = [0u8; 12];
                    resp[1] = 128;
                    resp[8..12].copy_from_slice(&[36, 157, 231, 112]);
                    let _ = pmp_gw.send_to(&resp, src).await;
                } else if n == 12 && buf[0] == 0 && buf[1] == 1 {
                    let mut resp = [0u8; 16];
                    resp[1] = 129;
                    resp[8..10].copy_from_slice(&buf[4..6]);
                    resp[10..12].copy_from_slice(&45678u16.to_be_bytes());
                    resp[12..16].copy_from_slice(&3600u32.to_be_bytes());
                    let _ = pmp_gw.send_to(&resp, src).await;
                }
            }
        });

        let mapped = try_nat_pmp_on_gateway(pmp_addr, 54321, 3600, Duration::from_secs(1))
            .await
            .expect("NAT-PMP map");
        assert_eq!(mapped, "36.157.231.112:45678".parse::<SocketAddr>().unwrap());
        pmp_srv.await.unwrap();

        // Mock PCP v2 gateway
        let pcp_gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pcp_addr = pcp_gw.local_addr().unwrap();
        let pcp_srv = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, src) = pcp_gw.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 60);
            let mut resp = [0u8; 60];
            resp[0] = 2;
            resp[1] = 0x81;
            resp[3] = 0;
            resp[24..36].copy_from_slice(&buf[24..36]); // echo nonce
            resp[42..44].copy_from_slice(&55111u16.to_be_bytes());
            resp[54] = 0xFF;
            resp[55] = 0xFF;
            resp[56..60].copy_from_slice(&[42, 48, 43, 55]);
            let _ = pcp_gw.send_to(&resp, src).await;
        });

        let pcp_mapped = try_pcp_on_gateway(
            pcp_addr,
            Ipv4Addr::new(192, 168, 1, 20),
            54321,
            3600,
            Duration::from_secs(1),
        )
        .await
        .expect("PCP map");
        assert_eq!(pcp_mapped, "42.48.43.55:55111".parse::<SocketAddr>().unwrap());
        pcp_srv.await.unwrap();
    }

    #[tokio::test]
    async fn gateway_lease_renewal_and_unmap_cleanup_lifecycle() {
        assert_eq!(lease_renewal_interval(1800), Duration::from_secs(1350));
        assert_eq!(lease_renewal_interval(30), Duration::from_secs(60));
        assert_eq!(lease_renewal_interval(86400), Duration::from_secs(3600));

        let del_req = build_upnp_delete_port_mapping_request(
            Ipv4Addr::new(192, 168, 1, 1),
            5000,
            "/ctl/IPConn",
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            45678,
        );
        assert!(del_req.contains("SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#DeletePortMapping\""));
        assert!(del_req.contains("<NewExternalPort>45678</NewExternalPort>"));
        assert!(del_req.contains("<NewProtocol>UDP</NewProtocol>"));

        // Mock PCP gateway: acquire -> renew (same nonce!) -> unmap (lifetime = 0)
        let pcp_gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pcp_addr = pcp_gw.local_addr().unwrap();
        let pcp_srv = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let mut expected_nonce = [0u8; 12];
            for step in 0..3 {
                let (n, src) = pcp_gw.recv_from(&mut buf).await.unwrap();
                assert_eq!(n, 60);
                let life = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if step == 0 {
                    expected_nonce.copy_from_slice(&buf[24..36]);
                    assert_eq!(life, 1800);
                } else if step == 1 {
                    assert_eq!(&buf[24..36], &expected_nonce);
                    assert_eq!(life, 1800);
                } else {
                    assert_eq!(&buf[24..36], &expected_nonce);
                    assert_eq!(life, 0); // explicit delete!
                }
                let mut resp = [0u8; 60];
                resp[0] = 2;
                resp[1] = 0x81;
                resp[3] = 0;
                resp[4..8].copy_from_slice(&life.to_be_bytes());
                resp[24..36].copy_from_slice(&buf[24..36]);
                resp[42..44].copy_from_slice(&55112u16.to_be_bytes());
                resp[54] = 0xFF;
                resp[55] = 0xFF;
                resp[56..60].copy_from_slice(&[42, 48, 43, 55]);
                let _ = pcp_gw.send_to(&resp, src).await;
            }
        });

        let mut lease = try_pcp_lease_on_gateway(
            PortProtocol::Udp,
            pcp_addr,
            Ipv4Addr::new(192, 168, 1, 20),
            54322,
            1800,
            Duration::from_secs(1),
        )
        .await
        .expect("acquire PCP lease");
        assert_eq!(lease.protocol, GatewayProtocol::Pcp);
        assert_eq!(lease.transport, PortProtocol::Udp);
        assert!(renew_gateway_udp_lease(&mut lease, Duration::from_secs(1)).await);
        assert!(unmap_gateway_udp_lease(&lease, Duration::from_secs(1)).await);
        pcp_srv.await.unwrap();
    }

    #[test]
    fn test_multi_nic_lan_selection_deprioritizes_wsl2_virtual_switches() {
        let wsl2: IpAddr = "172.31.208.1".parse().unwrap();
        let docker: IpAddr = "172.17.0.1".parse().unwrap();
        let vmware: IpAddr = "192.168.58.1".parse().unwrap();
        let wifi = Ipv4Addr::new(192, 168, 78, 206);
        let extra = vec![wsl2, docker, vmware, IpAddr::V4(wifi)];

        // With OS default route detected, physical Wi-Fi LAN MUST come first ahead of WSL2/Docker.
        let ordered_with_def = select_candidate_lan_v4s(Some(wifi), &extra);
        assert_eq!(ordered_with_def[0], wifi);
        assert_eq!(ordered_with_def.len(), 4);

        // Even when OS default route is unavailable, non-`.1` DHCP LAN MUST beat `.1` hypervisor switches!
        let ordered_no_def = select_candidate_lan_v4s(None, &extra);
        assert_eq!(ordered_no_def[0], wifi);
        assert!(ordered_no_def[1..].iter().all(|ip| is_likely_virtual_switch_host_v4(*ip)));
    }

    #[test]
    fn test_gateway_mapping_does_not_suppress_symmetric_nat_when_stun_ports_jump() {
        let mapped_wan: SocketAddr = "42.48.43.55:62983".parse().unwrap();
        let jumping_stun: Vec<SocketAddr> = vec![
            "42.48.43.55:29328".parse().unwrap(),
            "42.48.43.55:29327".parse().unwrap(),
            "42.48.43.55:30027".parse().unwrap(),
            "42.48.43.55:30064".parse().unwrap(),
        ];
        // Real forensic scenario: router reported 42.48.43.55:62983 via UPnP while STUN observed
        // jumping ports (29327..30064) -> MUST NOT clobber RandomSymmetric into Cone/EIM!
        assert!(!should_trust_gateway_mapping_as_eim(
            mapped_wan,
            NatMappingKind::RandomSymmetric,
            &jumping_stun
        ));

        // Double-NAT: router WAN IP differs from STUN public IP -> MUST NOT claim EIM!
        let double_nat_wan: SocketAddr = "36.157.231.112:62983".parse().unwrap();
        assert!(!should_trust_gateway_mapping_as_eim(
            double_nat_wan,
            NatMappingKind::EndpointIndependent,
            &["42.48.43.55:62983".parse().unwrap()]
        ));

        // Genuine single-NAT UPnP matching STUN IP & EIM -> trusted!
        assert!(should_trust_gateway_mapping_as_eim(
            mapped_wan,
            NatMappingKind::EndpointIndependent,
            &[mapped_wan]
        ));
    }

    #[tokio::test]
    async fn test_tcp_and_udp_dual_protocol_nat_pmp_pcp_and_upnp_builders_and_roundtrip() {
        // 1. UPnP SOAP AddPortMapping & DeletePortMapping emit TCP vs UDP accurately
        let tcp_add = build_upnp_add_port_mapping_request(
            PortProtocol::Tcp,
            Ipv4Addr::new(192, 168, 78, 1),
            5000,
            "/ctl/IPConn",
            "urn:schemas-upnp-org:service:WANIPConnection:2",
            44321,
            Ipv4Addr::new(192, 168, 78, 206),
            44321,
            3600,
        );
        assert!(tcp_add.contains("<NewProtocol>TCP</NewProtocol>"));
        assert!(tcp_add.contains("<NewInternalClient>192.168.78.206</NewInternalClient>"));
        let tcp_del = build_upnp_delete_port_mapping_request_for(
            PortProtocol::Tcp,
            Ipv4Addr::new(192, 168, 78, 1),
            5000,
            "/ctl/IPConn",
            "urn:schemas-upnp-org:service:WANIPConnection:2",
            44321,
        );
        assert!(tcp_del.contains("<NewProtocol>TCP</NewProtocol>"));

        // 2. Mock NAT-PMP gateway verifies TCP opcode=2 -> resp=130 + TCP unmap (lifetime=0)
        let pmp_gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pmp_addr = pmp_gw.local_addr().unwrap();
        let pmp_srv = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            for step in 0..3 {
                let (n, src) = pmp_gw.recv_from(&mut buf).await.unwrap();
                if step == 0 {
                    assert_eq!(&buf[..n], &[0, 0]);
                    let mut resp = [0u8; 12];
                    resp[1] = 128;
                    resp[8..12].copy_from_slice(&[36, 157, 231, 112]);
                    let _ = pmp_gw.send_to(&resp, src).await;
                } else {
                    assert_eq!(n, 12);
                    assert_eq!(buf[0], 0);
                    assert_eq!(buf[1], 2, "expected NAT-PMP TCP opcode 2");
                    let life = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                    if step == 1 {
                        assert_eq!(life, 1800);
                    } else {
                        assert_eq!(life, 0);
                    }
                    let mut resp = [0u8; 16];
                    resp[1] = 130; // MAP TCP response
                    resp[8..10].copy_from_slice(&buf[4..6]);
                    resp[10..12].copy_from_slice(&51234u16.to_be_bytes());
                    resp[12..16].copy_from_slice(&life.to_be_bytes());
                    let _ = pmp_gw.send_to(&resp, src).await;
                }
            }
        });
        let tcp_pmp_lease = try_nat_pmp_lease_on_gateway(
            PortProtocol::Tcp,
            pmp_addr,
            Ipv4Addr::new(192, 168, 78, 206),
            51234,
            1800,
            Duration::from_secs(1),
        )
        .await
        .expect("NAT-PMP TCP lease");
        assert_eq!(tcp_pmp_lease.transport, PortProtocol::Tcp);
        assert_eq!(
            tcp_pmp_lease.external_addr,
            "36.157.231.112:51234".parse::<SocketAddr>().unwrap()
        );
        assert!(unmap_gateway_lease(&tcp_pmp_lease, Duration::from_secs(1)).await);
        pmp_srv.await.unwrap();

        // 3. Mock PCP v2 gateway verifies TCP protocol byte = 6 across acquire -> renew -> unmap
        let pcp_gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pcp_addr = pcp_gw.local_addr().unwrap();
        let pcp_srv = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let mut nonce = [0u8; 12];
            for step in 0..3 {
                let (n, src) = pcp_gw.recv_from(&mut buf).await.unwrap();
                assert_eq!(n, 60);
                assert_eq!(buf[36], 6, "expected IANA protocol 6 (TCP) in PCP MAP");
                let life = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if step == 0 {
                    nonce.copy_from_slice(&buf[24..36]);
                    assert_eq!(life, 1800);
                } else if step == 1 {
                    assert_eq!(&buf[24..36], &nonce);
                    assert_eq!(life, 1800);
                } else {
                    assert_eq!(&buf[24..36], &nonce);
                    assert_eq!(life, 0);
                }
                let mut resp = [0u8; 60];
                resp[0] = 2;
                resp[1] = 0x81;
                resp[3] = 0;
                resp[4..8].copy_from_slice(&life.to_be_bytes());
                resp[24..36].copy_from_slice(&buf[24..36]);
                resp[36] = 6;
                resp[42..44].copy_from_slice(&52345u16.to_be_bytes());
                resp[54] = 0xFF;
                resp[55] = 0xFF;
                resp[56..60].copy_from_slice(&[42, 48, 43, 55]);
                let _ = pcp_gw.send_to(&resp, src).await;
            }
        });
        let mut tcp_pcp_lease = try_pcp_lease_on_gateway(
            PortProtocol::Tcp,
            pcp_addr,
            Ipv4Addr::new(192, 168, 78, 206),
            52345,
            1800,
            Duration::from_secs(1),
        )
        .await
        .expect("PCP TCP lease");
        assert_eq!(tcp_pcp_lease.transport, PortProtocol::Tcp);
        assert!(tcp_pcp_lease.summary().contains("PCP TCP"));
        assert!(renew_gateway_lease(&mut tcp_pcp_lease, Duration::from_secs(1)).await);
        assert!(unmap_gateway_lease(&tcp_pcp_lease, Duration::from_secs(1)).await);
        pcp_srv.await.unwrap();
    }

    #[test]
    fn test_wide_2048_pba_and_full_64k_birthday_paradox_hit_rate_simulation() {
        // Replicate exact cross-512-block jump observed in domestic CGNAT (`29327..30064`).
        let observed = [29328u16, 29327, 30027, 30064];
        let stage1 = generate_pba_birthday_ports(observed[0], 256);
        let mut already: HashSet<u16> = stage1.iter().copied().collect();
        for &p in &observed {
            already.insert(p);
        }
        let stage2 = generate_wide_birthday_ports(&observed, &already, 320);
        assert_eq!(stage2.len(), 320);
        assert!(
            stage2.iter().all(|p| !already.contains(p) && *p >= 1024),
            "Stage-2 ports must never duplicate Stage-1 or observed ports"
        );
        let combined: HashSet<u16> = stage1.iter().chain(stage2.iter()).copied().collect();
        assert_eq!(combined.len(), 576);

        // Deterministic PRNG Monte Carlo (100 trials each):
        let mut rng: u64 = 0xA37E_2026_5190_0001;
        let next_u64 = |s: &mut u64| -> u64 {
            *s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *s
        };

        // Scenario A: Wide 2048-port Carrier PBA block (`28672..30719`) with 192 pinholes
        let mut pba2048_hits = 0usize;
        for _ in 0..100 {
            let mut hit = false;
            for _ in 0..192 {
                let p = 28672 + ((next_u64(&mut rng) >> 32) as u16 % 2048);
                if combined.contains(&p) {
                    hit = true;
                    break;
                }
            }
            if hit {
                pba2048_hits += 1;
            }
        }
        assert!(
            pba2048_hits >= 99,
            "expected >=99/100 hits on 2048-port Carrier PBA with 192 pinholes + 576 probes, got {pba2048_hits}/100"
        );

        // Scenario B: Full-range `1024..=65535` pure Random Symmetric NAT4 (192 pinholes vs 576 probes)
        // Theoretical hit rate = 1 - exp(-192 * 576 / 64512) = 82.0% (vs old 48*256 -> 17.3%).
        let mut full_64k_hits = 0usize;
        for _ in 0..100 {
            let mut hit = false;
            for _ in 0..192 {
                let p = 1024 + ((next_u64(&mut rng) >> 32) as usize % (65535 - 1024 + 1)) as u16;
                if combined.contains(&p) {
                    hit = true;
                    break;
                }
            }
            if hit {
                full_64k_hits += 1;
            }
        }
        assert!(
            full_64k_hits >= 68,
            "expected >=68/100 hits on full 64k Random Symmetric NAT4 with 192x576 Birthday punch, got {full_64k_hits}/100"
        );
    }
}
