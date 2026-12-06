//! Zero-config Tier 1 LAN peer discovery over UDP multicast (`239.255.174.116:3479`) +
//! subnet broadcast (`255.255.255.255:3479`).
//!
//! Allows AetherDesk viewers on the same Layer-2 LAN to discover a Host by its 9-digit short
//! code in <5 ms even when the cloud signal server is offline or unreachable.

use crate::KnownPeerRecord;
use aether_proto::normalize_short_code;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

pub const LAN_DISCOVERY_PORT: u16 = 3479;
pub const LAN_DISCOVERY_MCAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 174, 116);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum LanPacket {
    Probe {
        code: String,
    },
    Announce {
        code: String,
        node: String,
        addrs: Vec<SocketAddr>,
    },
}

fn is_lan_advertisable(sock: &SocketAddr) -> bool {
    match sock.ip() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

/// Spawns a lightweight background UDP listener on `0.0.0.0:3479` (joining multicast group
/// `239.255.174.116`) that answers matching `Probe` requests with the Host's current LAN
/// socket addresses. Fails silently if UDP 3479 is unavailable or blocked by local firewall.
pub fn spawn_host_responder<F>(short_code: String, node_id_hex: String, addrs_fn: F)
where
    F: Fn() -> Vec<SocketAddr> + Send + Sync + 'static,
{
    let Ok(norm_code) = normalize_short_code(&short_code) else {
        return;
    };
    tokio::spawn(async move {
        let Ok(sock) = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, LAN_DISCOVERY_PORT)))
            .await
        else {
            tracing::debug!("LAN discovery listener skipped (UDP {LAN_DISCOVERY_PORT} busy)");
            return;
        };
        let _ = sock.join_multicast_v4(LAN_DISCOVERY_MCAST_V4, Ipv4Addr::UNSPECIFIED);
        let _ = sock.set_broadcast(true);
        tracing::debug!("LAN Tier-1 discovery responder active on UDP {LAN_DISCOVERY_PORT}");

        let mut buf = [0u8; 1024];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            let Ok(LanPacket::Probe { code }) = serde_json::from_slice::<LanPacket>(&buf[..n])
            else {
                continue;
            };
            if normalize_short_code(&code).ok().as_deref() != Some(norm_code.as_str()) {
                continue;
            }
            let lan_addrs: Vec<SocketAddr> = addrs_fn()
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
                let _ = sock.send_to(&payload, peer).await;
            }
        }
    });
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
        let Ok(Ok((n, _from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
        else {
            return None;
        };
        if let Ok(LanPacket::Announce { code, node, addrs }) =
            serde_json::from_slice::<LanPacket>(&buf[..n])
        {
            if normalize_short_code(&code).ok().as_deref() == Some(norm_code.as_str())
                && node.len() == 64
                && !addrs.is_empty()
            {
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                return Some(KnownPeerRecord {
                    short_code: norm_code,
                    node_id_hex: node,
                    home_relay_url: None,
                    direct_addrs: addrs,
                    updated_at_unix: now_unix,
                    alias: String::new(),
                    favorite: false,
                    last_status: "LAN-mDNS".into(),
                });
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
    }
}
