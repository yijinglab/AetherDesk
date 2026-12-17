//! Strict-firewall TCP / TLS-443 passthrough tunnel server sharing [`crate::udp_relay::UdpRelayTable`].
//!
//! When corporate/campus firewalls completely blackhole outbound UDP (`3478/udp` & QUIC), clients
//! connect to `aether-relay`'s optional `--tcp-tunnel-bind` port (e.g. `0.0.0.0:443` or `:3479`
//! behind an Nginx/Caddy TLS-443 terminator) using ultra-lightweight 2-byte big-endian length
//! framing (`[len: u16 BE][24B SipHash-signed header + E2EE ciphertext]`).
//!
//! Security & low-latency properties:
//! - Reuses the exact 5-layer `UdpRelayTable` security engine (Zero-Trust E2EE, SipHash-2-4 MAC,
//!   2048-packet sliding anti-replay window, per-session token bucket, TTL expiry).
//! - `TCP_NODELAY = true` + Linux `TCP_NOTSENT_LOWAT` (16 KiB) + bounded per-peer outbound queue
//!   (`128` frames, drop-on-full) prevents bufferbloat and OOM on congested TCP links.

use crate::{
    socket,
    udp_relay::{UdpRelayTable, UDP_RELAY_HEADER_LEN},
};
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Notify},
    task::JoinSet,
};

/// Maximum single framed tunnel datagram payload (`u16 BE` length prefix).
pub const MAX_TCP_TUNNEL_FRAME_LEN: usize = 4096;
/// Bounded per-peer outbound frame queue (tail-drops stale video frames instead of bloating TCP).
const TUNNEL_PEER_QUEUE_DEPTH: usize = 128;
/// Read timeout for idle TCP tunnel connections (clients heartbeat every 5-15s).
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Default)]
pub struct TcpTunnelStats {
    pub active_connections: AtomicU64,
    pub frames_forwarded: AtomicU64,
    pub bytes_forwarded: AtomicU64,
    pub frames_dropped_auth: AtomicU64,
    pub frames_dropped_full: AtomicU64,
}

#[derive(Clone)]
struct TunnelPeerSlot {
    conn_id: u64,
    tx: mpsc::Sender<Bytes>,
}

/// Shared TCP-443 tunnel routing hub backed by [`UdpRelayTable`].
pub struct TcpTunnelHub {
    table: Arc<UdpRelayTable>,
    /// Keyed by the `session_id` whose destination is this TCP connection.
    /// When peer A sends a packet with `session_id = A->B`, peer A registers itself under
    /// `peer_session_id = B->A` and forwards to `peers.get(&(A->B))`.
    peers: DashMap<u64, TunnelPeerSlot>,
    next_conn_id: AtomicU64,
    stats: Arc<TcpTunnelStats>,
}

impl TcpTunnelHub {
    pub fn new(table: Arc<UdpRelayTable>) -> Self {
        Self {
            table,
            peers: DashMap::new(),
            next_conn_id: AtomicU64::new(1),
            stats: Arc::new(TcpTunnelStats::default()),
        }
    }

    pub fn stats(&self) -> &Arc<TcpTunnelStats> {
        &self.stats
    }

    fn register_peer(&self, recv_session_id: u64, conn_id: u64, tx: mpsc::Sender<Bytes>) {
        self.peers.insert(recv_session_id, TunnelPeerSlot { conn_id, tx });
    }

    fn unregister_peer(&self, recv_session_id: u64, conn_id: u64) {
        self.peers
            .remove_if(&recv_session_id, |_, slot| slot.conn_id == conn_id);
    }

    fn forward_to_peer(&self, send_session_id: u64, framed: Bytes) {
        if let Some(peer) = self.peers.get(&send_session_id) {
            let len = framed.len() as u64;
            if peer.tx.try_send(framed).is_ok() {
                self.stats.frames_forwarded.fetch_add(1, Ordering::Relaxed);
                self.stats.bytes_forwarded.fetch_add(len, Ordering::Relaxed);
            } else {
                self.stats
                    .frames_dropped_full
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Encodes a length-prefixed (`u16 BE`) tunnel frame around a signed FastPath packet.
pub fn encode_tunnel_frame(signed_packet: &[u8]) -> Option<Bytes> {
    if signed_packet.len() < UDP_RELAY_HEADER_LEN || signed_packet.len() > MAX_TCP_TUNNEL_FRAME_LEN
    {
        return None;
    }
    let mut out = BytesMut::with_capacity(2 + signed_packet.len());
    out.put_u16(signed_packet.len() as u16);
    out.extend_from_slice(signed_packet);
    Some(out.freeze())
}

/// Running TCP/TLS-443 passthrough tunnel listener.
pub struct TcpTunnelServer {
    local_addr: SocketAddr,
    hub: Arc<TcpTunnelHub>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl TcpTunnelServer {
    pub async fn spawn(
        bind_addr: SocketAddr,
        table: Arc<UdpRelayTable>,
        tcp_notsent_lowat: u32,
        socket_buf_kb: usize,
    ) -> anyhow::Result<Self> {
        let listener = socket::bind_tcp_listener(bind_addr, socket_buf_kb)?;
        let local_addr = listener.local_addr()?;
        let hub = Arc::new(TcpTunnelHub::new(table));
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let hub_task = Arc::clone(&hub);
        let sd_flag = Arc::clone(&shutdown);
        let sd_notify = Arc::clone(&shutdown_notify);
        let accept_task = tokio::spawn(async move {
            run_tunnel_accept_loop(
                listener,
                hub_task,
                tcp_notsent_lowat,
                socket_buf_kb,
                sd_flag,
                sd_notify,
            )
            .await;
        });

        Ok(Self {
            local_addr,
            hub,
            shutdown,
            shutdown_notify,
            accept_task: Some(accept_task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stats(&self) -> &Arc<TcpTunnelStats> {
        self.hub.stats()
    }

    pub async fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(handle) = self.accept_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for TcpTunnelServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

/// Maximum concurrent TCP tunnel connections per relay process.
const MAX_TUNNEL_CONNECTIONS: usize = 2048;

async fn run_tunnel_accept_loop(
    listener: TcpListener,
    hub: Arc<TcpTunnelHub>,
    tcp_notsent_lowat: u32,
    socket_buf_kb: usize,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(MAX_TUNNEL_CONNECTIONS));
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown_notify.notified() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        socket::tune_accepted_socket(&stream, tcp_notsent_lowat, socket_buf_kb);
                        let hub_c = Arc::clone(&hub);
                        let sd_c = Arc::clone(&shutdown);
                        let sdn_c = Arc::clone(&shutdown_notify);
                        conns.spawn(async move {
                            let _permit = permit;
                            handle_tunnel_conn(stream, hub_c, sd_c, sdn_c).await;
                        });
                    }
                    Err(err) => {
                        tracing::debug!("TCP tunnel accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
        while conns.try_join_next().is_some() {}
    }
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}

async fn handle_tunnel_conn(
    stream: TcpStream,
    hub: Arc<TcpTunnelHub>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    let conn_id = hub.next_conn_id.fetch_add(1, Ordering::Relaxed);
    hub.stats.active_connections.fetch_add(1, Ordering::Relaxed);
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Bytes>(TUNNEL_PEER_QUEUE_DEPTH);

    let sd_wr = Arc::clone(&shutdown);
    let sdn_wr = Arc::clone(&shutdown_notify);
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = sdn_wr.notified() => break,
                maybe_frame = rx.recv() => {
                    let Some(frame) = maybe_frame else { break; };
                    if sd_wr.load(Ordering::Acquire) {
                        break;
                    }
                    if tokio::time::timeout(Duration::from_secs(5), wr.write_all(&frame))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .is_none()
                    {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });

    let mut registered_recv_sid: Option<u64> = None;
    let mut len_buf = [0u8; 2];
    let mut payload_buf = vec![0u8; MAX_TCP_TUNNEL_FRAME_LEN];

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let read_len = tokio::select! {
            biased;
            _ = shutdown_notify.notified() => break,
            res = tokio::time::timeout(TUNNEL_IDLE_TIMEOUT, rd.read_exact(&mut len_buf)) => res,
        };
        let Ok(Ok(_)) = read_len else {
            break;
        };
        let frame_len = usize::from(u16::from_be_bytes(len_buf));
        if !(UDP_RELAY_HEADER_LEN..=MAX_TCP_TUNNEL_FRAME_LEN).contains(&frame_len) {
            hub.stats.frames_dropped_auth.fetch_add(1, Ordering::Relaxed);
            break;
        }
        let read_body = tokio::time::timeout(
            Duration::from_secs(10),
            rd.read_exact(&mut payload_buf[..frame_len]),
        )
        .await;
        let Ok(Ok(_)) = read_body else {
            break;
        };

        let pkt = &payload_buf[..frame_len];
        let Some((send_sid, recv_sid)) = hub.table.authenticate_tunnel_packet(pkt) else {
            hub.stats.frames_dropped_auth.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if registered_recv_sid != Some(recv_sid) {
            if let Some(old) = registered_recv_sid {
                hub.unregister_peer(old, conn_id);
            }
            hub.register_peer(recv_sid, conn_id, tx.clone());
            registered_recv_sid = Some(recv_sid);
        }
        if let Some(framed) = encode_tunnel_frame(pkt) {
            hub.forward_to_peer(send_sid, framed);
        }
    }

    if let Some(sid) = registered_recv_sid {
        hub.unregister_peer(sid, conn_id);
    }
    drop(tx);
    writer_task.abort();
    hub.stats.active_connections.fetch_sub(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp_relay::encode_signed_packet;

    #[tokio::test]
    async fn tcp_tunnel_forwards_signed_frames_bidirectionally_and_drops_bad_mac() {
        let table = Arc::new(UdpRelayTable::new(100, Duration::from_secs(60)));
        let pair = table.allocate_session_pair(None, None);
        let srv = TcpTunnelServer::spawn("127.0.0.1:0".parse().unwrap(), Arc::clone(&table), 16_384, 0)
            .await
            .unwrap();
        let addr = srv.local_addr();

        let mut peer_a = TcpStream::connect(addr).await.unwrap();
        let mut peer_b = TcpStream::connect(addr).await.unwrap();
        let _ = peer_a.set_nodelay(true);
        let _ = peer_b.set_nodelay(true);

        // Both peers send an initial authenticated registration/keepalive frame.
        let mut raw = [0u8; 256];
        let n_b = encode_signed_packet(&pair.secret, pair.session_b_to_a, 1, b"hello_from_b", &mut raw).unwrap();
        peer_b.write_all(&encode_tunnel_frame(&raw[..n_b]).unwrap()).await.unwrap();
        let n_a = encode_signed_packet(&pair.secret, pair.session_a_to_b, 1, b"hello_from_a", &mut raw).unwrap();
        peer_a.write_all(&encode_tunnel_frame(&raw[..n_a]).unwrap()).await.unwrap();

        tokio::time::sleep(Duration::from_millis(40)).await;

        // Send a forged MAC packet from A -> must be silently dropped!
        let mut forged = raw[..n_a].to_vec();
        forged[16] ^= 0xFF;
        peer_a.write_all(&encode_tunnel_frame(&forged).unwrap()).await.unwrap();

        // Send valid data packet seq=2 from A -> B must receive it cleanly!
        let n_a2 = encode_signed_packet(&pair.secret, pair.session_a_to_b, 2, b"video_frame_4k", &mut raw).unwrap();
        peer_a.write_all(&encode_tunnel_frame(&raw[..n_a2]).unwrap()).await.unwrap();

        let mut got_payload = None;
        for _ in 0..3 {
            let mut lbuf = [0u8; 2];
            if tokio::time::timeout(Duration::from_secs(2), peer_b.read_exact(&mut lbuf))
                .await
                .is_err()
            {
                break;
            }
            let flen = usize::from(u16::from_be_bytes(lbuf));
            let mut body = vec![0u8; flen];
            peer_b.read_exact(&mut body).await.unwrap();
            if &body[UDP_RELAY_HEADER_LEN..] == b"video_frame_4k" {
                got_payload = Some(body);
                break;
            }
        }
        assert!(got_payload.is_some(), "peer B must receive A's authenticated frame over TCP tunnel");
        assert!(srv.stats().frames_dropped_auth.load(Ordering::Relaxed) >= 1);

        srv.shutdown().await;
    }
}
