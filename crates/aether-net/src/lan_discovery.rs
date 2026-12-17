//! Zero-config Tier 1 LAN peer discovery over UDP multicast (`239.255.174.116:3479`),
//! subnet broadcast (`255.255.255.255:3479`), and direct unicast IP probing (`<lan-ip>:3479`).
//!
//! Supports:
//! 1. Discovering a LAN Host by its 9-digit short code in <5 ms even when the cloud signal server
//!    is offline or unreachable.
//! 2. Pure LAN IP direct connection (`192.168.1.50` / `10.0.0.8` / `fd00::5`): unicast `ProbeDirect`
//!    retrieves the Host's Ed25519 `EndpointId`, short code, and live QUIC UDP port so the Viewer
//!    dials directly over Zero-Trust QUIC + SPAKE2+ with zero signal server and zero relay.

use crate::KnownPeerRecord;
use aether_proto::{derive_short_code_from_pubkey, normalize_short_code};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

pub const LAN_DISCOVERY_PORT: u16 = 3479;
pub const LAN_DISCOVERY_MCAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 174, 116);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum LanPacket {
    Probe {
        code: String,
    },
    /// Unicast direct-IP discovery request sent when a Viewer dials a raw LAN IP (`192.168.x.y`).
    ProbeDirect,
    Announce {
        code: String,
        node: String,
        addrs: Vec<SocketAddr>,
    },
}

fn is_lan_advertisable(sock: &SocketAddr) -> bool {
    match sock.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat_vpn = o[0] == 100 && (64..=127).contains(&o[1]);
            v4.is_private() || v4.is_loopback() || is_cgnat_vpn
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xe000) == 0x2000
        }
    }
}

fn is_lan_or_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat_vpn = o[0] == 100 && (64..=127).contains(&o[1]);
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || is_cgnat_vpn
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn verify_announced_node_binding(norm_code: &str, node_id_hex: &str) -> bool {
    if node_id_hex.len() != 64 {
        return false;
    }
    let Ok(bytes) = hex::decode(node_id_hex) else {
        return false;
    };
    let Ok(pk): Result<[u8; 32], _> = bytes.try_into() else {
        return false;
    };
    derive_short_code_from_pubkey(&pk, 0) == norm_code
}

async fn run_responder_socket<F, S>(
    sock: UdpSocket,
    norm_code: String,
    node_id_hex: String,
    addrs_fn: F,
    shutdown: S,
) where
    F: Fn() -> Vec<SocketAddr> + Send + Sync + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    let mut buf = [0u8; 1024];
    let mut rate_window_start = Instant::now();
    let mut replies_in_window: u32 = 0;
    const MAX_REPLIES_PER_SEC: u32 = 20;
    tokio::pin!(shutdown);
    loop {
        let recv_res = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            r = sock.recv_from(&mut buf) => r,
        };
        let Ok((n, peer)) = recv_res else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // Never answer LAN discovery probes from public/routable WAN IPs (blocks UDP reflection
        // amplification and internet-wide device fingerprinting).
        if !is_lan_or_private_ip(peer.ip()) {
            continue;
        }
        let Ok(pkt) = serde_json::from_slice::<LanPacket>(&buf[..n]) else {
            continue;
        };
        let allowed = match pkt {
            LanPacket::Probe { code } => {
                normalize_short_code(&code).ok().as_deref() == Some(norm_code.as_str())
            }
            LanPacket::ProbeDirect => true,
            LanPacket::Announce { .. } => false,
        };
        if !allowed {
            continue;
        }
        if rate_window_start.elapsed() >= Duration::from_secs(1) {
            rate_window_start = Instant::now();
            replies_in_window = 0;
        }
        if replies_in_window >= MAX_REPLIES_PER_SEC {
            continue;
        }
        let all_addrs = addrs_fn();
        let lan_addrs: Vec<SocketAddr> = all_addrs
            .into_iter()
            .filter(is_lan_advertisable)
            .take(8)
            .collect();
        if lan_addrs.is_empty() {
            continue;
        }
        let reply = LanPacket::Announce {
            code: norm_code.clone(),
            node: node_id_hex.clone(),
            addrs: lan_addrs,
        };
        if let Ok(payload) = serde_json::to_vec(&reply) {
            replies_in_window += 1;
            let _ = sock.send_to(&payload, peer).await;
        }
    }
}

/// Spawns lightweight background UDP listeners on `0.0.0.0:3479` (joining multicast group
/// `239.255.174.116`) and `[::]:3479` that answer both short-code `Probe` and unicast `ProbeDirect`
/// LAN IP requests. Exits cleanly as soon as `endpoint` closes so service takeover never leaks port `3479`.
pub fn spawn_host_responder<F>(
    endpoint: iroh::Endpoint,
    short_code: String,
    node_id_hex: String,
    addrs_fn: F,
) where
    F: Fn() -> Vec<SocketAddr> + Send + Sync + 'static,
{
    let Ok(norm_code) = normalize_short_code(&short_code) else {
        return;
    };
    let addrs_fn = std::sync::Arc::new(addrs_fn);

    // IPv4 multicast + broadcast + unicast direct-IP responder
    {
        let ep = endpoint.clone();
        let code = norm_code.clone();
        let node = node_id_hex.clone();
        let afn = std::sync::Arc::clone(&addrs_fn);
        tokio::spawn(async move {
            let Ok(sock) =
                UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, LAN_DISCOVERY_PORT)))
                    .await
            else {
                tracing::debug!("LAN discovery IPv4 listener skipped (UDP {LAN_DISCOVERY_PORT} busy)");
                return;
            };
            let _ = sock.join_multicast_v4(LAN_DISCOVERY_MCAST_V4, Ipv4Addr::UNSPECIFIED);
            let _ = sock.set_broadcast(true);
            tracing::debug!("LAN Tier-1 discovery IPv4 responder active on UDP {LAN_DISCOVERY_PORT}");
            run_responder_socket(
                sock,
                code,
                node,
                move || afn(),
                async move { ep.closed().await },
            )
            .await;
        });
    }

    // Best-effort IPv6 unicast direct-IP responder (for `fd00::x` / `::1` pure IPv6 LAN dials)
    tokio::spawn(async move {
        let Ok(sock) = bind_ipv6_only_udp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, LAN_DISCOVERY_PORT))).await
        else {
            return;
        };
        tracing::debug!("LAN Tier-1 discovery IPv6 responder active on UDP {LAN_DISCOVERY_PORT}");
        run_responder_socket(
            sock,
            norm_code,
            node_id_hex,
            move || addrs_fn(),
            async move { endpoint.closed().await },
        )
        .await;
    });
}

async fn bind_ipv6_only_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    #[cfg(unix)]
    {
        use std::os::unix::io::FromRawFd;
        unsafe {
            let fd = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let mut sin6: libc::sockaddr_in6 = std::mem::zeroed();
            #[cfg(target_os = "macos")]
            {
                sin6.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            }
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = addr.port().to_be();
            if let IpAddr::V6(v6) = addr.ip() {
                sin6.sin6_addr.s6_addr = v6.octets();
            }
            if libc::bind(
                fd,
                (&sin6 as *const libc::sockaddr_in6).cast(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ) != 0
            {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
            let std_sock = std::net::UdpSocket::from_raw_fd(fd);
            return UdpSocket::from_std(std_sock);
        }
    }
    #[cfg(not(unix))]
    {
        UdpSocket::bind(addr).await
    }
}

/// Spawns a direct LAN responder bound to an explicit `bind_addr` (e.g. `127.0.0.1:0` in tests),
/// returning the bound `SocketAddr`.
pub async fn spawn_host_responder_on_addr<F>(
    bind_addr: SocketAddr,
    endpoint: iroh::Endpoint,
    short_code: String,
    node_id_hex: String,
    addrs_fn: F,
) -> std::io::Result<SocketAddr>
where
    F: Fn() -> Vec<SocketAddr> + Send + Sync + 'static,
{
    let norm_code = normalize_short_code(&short_code).unwrap_or(short_code);
    let sock = UdpSocket::bind(bind_addr).await?;
    let local = sock.local_addr()?;
    tokio::spawn(run_responder_socket(
        sock,
        norm_code,
        node_id_hex,
        addrs_fn,
        async move { endpoint.closed().await },
    ));
    Ok(local)
}

/// Actively probes the local LAN for a Host matching `target_short_code` using UDP multicast
/// and broadcast. Returns within `timeout` (typically <5 ms on a healthy LAN).
pub async fn probe_lan_peer(target_short_code: &str, timeout: Duration) -> Option<KnownPeerRecord> {
    let norm_code = normalize_short_code(target_short_code).ok()?;
    let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .await
        .ok()?;
    let _ = sock.set_broadcast(true);

    let probe = LanPacket::Probe {
        code: norm_code.clone(),
    };
    let payload = serde_json::to_vec(&probe).ok()?;

    let mcast_dst = SocketAddr::from((LAN_DISCOVERY_MCAST_V4, LAN_DISCOVERY_PORT));
    let bcast_dst = SocketAddr::from((Ipv4Addr::BROADCAST, LAN_DISCOVERY_PORT));
    let _ = sock.send_to(&payload, mcast_dst).await;
    let _ = sock.send_to(&payload, bcast_dst).await;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
        else {
            return None;
        };
        if !is_lan_or_private_ip(from.ip()) {
            continue;
        }
        if let Ok(LanPacket::Announce { code, node, addrs }) =
            serde_json::from_slice::<LanPacket>(&buf[..n])
        {
            let safe_addrs: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(is_lan_advertisable)
                .take(8)
                .collect();
            if normalize_short_code(&code).ok().as_deref() == Some(norm_code.as_str())
                && verify_announced_node_binding(&norm_code, &node)
                && !safe_addrs.is_empty()
            {
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                return Some(KnownPeerRecord {
                    short_code: norm_code,
                    node_id_hex: node,
                    home_relay_url: None,
                    direct_addrs: safe_addrs,
                    updated_at_unix: now_unix,
                    alias: String::new(),
                    favorite: false,
                    last_status: "LAN-mDNS".into(),
                });
            }
        }
    }
}

/// Probes a specific LAN / VPN / loopback IP address directly via unicast UDP (`discovery_port`,
/// default `3479`) to resolve the remote AetherDesk Host's Ed25519 `EndpointId`, short code, and
/// live QUIC UDP port without touching any cloud signal or relay server.
pub async fn probe_lan_ip(
    target_ip: IpAddr,
    discovery_port: u16,
    timeout: Duration,
) -> Option<KnownPeerRecord> {
    let bind_addr: SocketAddr = match target_ip {
        IpAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    let dst = SocketAddr::new(target_ip, discovery_port);
    let payload = serde_json::to_vec(&LanPacket::ProbeDirect).ok()?;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    let mut attempts = 0u32;

    loop {
        if attempts < 3 {
            let _ = sock.send_to(&payload, dst).await;
            attempts += 1;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let step_deadline = (now + Duration::from_millis(220)).min(deadline);
        match tokio::time::timeout_at(step_deadline, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                // Reject off-path UDP spoofers whose source IP does not match the probed target.
                if from.ip().to_canonical() != target_ip.to_canonical() {
                    continue;
                }
                if let Ok(LanPacket::Announce { code, node, addrs }) =
                    serde_json::from_slice::<LanPacket>(&buf[..n])
                {
                    let safe_addrs: Vec<SocketAddr> = addrs
                        .into_iter()
                        .filter(is_lan_advertisable)
                        .take(8)
                        .collect();
                    if let Ok(norm_code) = normalize_short_code(&code) {
                        if verify_announced_node_binding(&norm_code, &node) && !safe_addrs.is_empty()
                        {
                            // Ensure the exact dialed IP + host's matching-family QUIC port is FIRST
                            // so routed VLANs / VPNs / multi-NIC hosts connect on the exact IP typed.
                            let inferred_port = safe_addrs
                                .iter()
                                .find(|a| a.ip().is_ipv4() == target_ip.is_ipv4())
                                .or_else(|| safe_addrs.first())
                                .map(SocketAddr::port)
                                .unwrap_or(0);
                            let mut ordered = Vec::with_capacity(safe_addrs.len() + 1);
                            if inferred_port != 0 {
                                ordered.push(SocketAddr::new(target_ip, inferred_port));
                            }
                            for a in safe_addrs {
                                if !ordered.contains(&a) {
                                    ordered.push(a);
                                }
                            }
                            let now_unix = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            return Some(KnownPeerRecord {
                                short_code: norm_code,
                                node_id_hex: node,
                                home_relay_url: None,
                                direct_addrs: ordered,
                                updated_at_unix: now_unix,
                                alias: String::new(),
                                favorite: false,
                                last_status: "LAN-IP".into(),
                            });
                        }
                    }
                }
            }
            Ok(Err(_)) => return None,
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lan_packet_roundtrip() {
        let pkt = LanPacket::Announce {
            code: "123-456-789".into(),
            node: "a".repeat(64),
            addrs: vec!["192.168.1.42:55123".parse().unwrap()],
        };
        let bytes = serde_json::to_vec(&pkt).unwrap();
        let decoded: LanPacket = serde_json::from_slice(&bytes).unwrap();
        match decoded {
            LanPacket::Announce { code, node, addrs } => {
                assert_eq!(code, "123-456-789");
                assert_eq!(node.len(), 64);
                assert_eq!(addrs.len(), 1);
            }
            _ => panic!("expected Announce"),
        }

        let probe_bytes = serde_json::to_vec(&LanPacket::ProbeDirect).unwrap();
        assert!(matches!(
            serde_json::from_slice::<LanPacket>(&probe_bytes).unwrap(),
            LanPacket::ProbeDirect
        ));
    }

    #[tokio::test]
    async fn test_unicast_lan_ip_probe_roundtrip() {
        let host_id = aether_crypto::DeviceIdentity::generate_ephemeral();
        let short_code = host_id.short_code().to_string();
        let node_hex = hex::encode(host_id.public_bytes());
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bound = sock.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let srv = tokio::spawn(run_responder_socket(
            sock,
            short_code.clone(),
            node_hex.clone(),
            || vec!["127.0.0.1:54321".parse().unwrap()],
            async move {
                let _ = stop_rx.await;
            },
        ));

        let rec = probe_lan_ip(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            bound.port(),
            Duration::from_secs(2),
        )
        .await
        .expect("unicast LAN IP probe must resolve host");
        assert_eq!(rec.short_code, short_code);
        assert_eq!(rec.node_id_hex, node_hex);
        assert_eq!(
            rec.direct_addrs.first().copied(),
            Some("127.0.0.1:54321".parse().unwrap())
        );

        let _ = stop_tx.send(());
        let _ = srv.await;
    }
}
