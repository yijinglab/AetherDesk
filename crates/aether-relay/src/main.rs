use aether_relay::{RelayServer, RelayServerConfig};
use clap::Parser;
use std::net::SocketAddr;

#[derive(Debug, Parser)]
#[command(
    name = "aether-relay",
    about = "AetherDesk zero-copy stateless encrypted packet passthrough relay (HTTP/WS + SO_REUSEPORT UDP)"
)]
struct Args {
    /// Socket address to bind the relay HTTP/WebSocket control & fallback forwarding listener
    #[arg(long, env = "AETHER_RELAY_HTTP_BIND", default_value = "0.0.0.0:3340")]
    http_bind: SocketAddr,

    /// Per-client outbound packet queue depth before tail drop
    #[arg(long, env = "AETHER_RELAY_QUEUE_DEPTH", default_value_t = 192)]
    queue_depth: usize,

    /// Linux TCP_NOTSENT_LOWAT byte ceiling to prevent kernel send-queue bloat (0 = kernel default)
    #[arg(long, env = "AETHER_RELAY_TCP_NOTSENT_LOWAT", default_value_t = 16_384)]
    tcp_notsent_lowat: u32,

    /// Fixed SO_RCVBUF/SO_SNDBUF size in KiB (0 = preserve OS dynamic BBR TCP autotuning)
    #[arg(long, env = "AETHER_RELAY_SOCKET_BUF_KB", default_value_t = 0)]
    socket_buf_kb: usize,

    /// Optional UDP bind address for QUIC Address Discovery (defaults to HTTP IP/port over UDP)
    #[arg(long, env = "AETHER_RELAY_QAD_BIND")]
    qad_bind: Option<SocketAddr>,

    /// Disable the embedded QUIC Address Discovery (QAD) UDP listener
    #[arg(long, env = "AETHER_RELAY_NO_QAD", default_value_t = false)]
    no_qad: bool,

    /// Bind address for the ultra-fast SO_REUSEPORT raw UDP passthrough relay
    #[arg(long, env = "AETHER_RELAY_UDP_BIND", default_value = "0.0.0.0:3478")]
    udp_relay_bind: SocketAddr,

    /// Disable the raw UDP passthrough relay data plane
    #[arg(long, env = "AETHER_RELAY_NO_UDP_RELAY", default_value_t = false)]
    no_udp_relay: bool,

    /// Number of SO_REUSEPORT UDP worker threads (0 = auto CPU core count)
    #[arg(long, env = "AETHER_RELAY_UDP_WORKERS", default_value_t = 0)]
    udp_workers: usize,

    /// Kernel SO_RCVBUF/SO_SNDBUF size in MiB for each UDP worker socket
    #[arg(long, env = "AETHER_RELAY_UDP_SOCK_BUF_MB", default_value_t = 16)]
    udp_sock_buf_mb: usize,

    /// Per-session token-bucket bandwidth cap in Mbps (default 60 Mbps)
    #[arg(long, env = "AETHER_RELAY_UDP_SESSION_MBPS", default_value_t = 120)]
    udp_session_mbps: u64,

    /// Bearer token required for POST/DELETE /udp/session control-plane calls (fail-closed unless --allow-anonymous)
    #[arg(long, env = "AETHER_RELAY_CONTROL_TOKEN")]
    udp_control_token: Option<String>,

    /// Explicitly allow unauthenticated POST/DELETE /udp/session when no control token is configured
    #[arg(long, env = "AETHER_RELAY_ALLOW_ANONYMOUS", default_value_t = false)]
    allow_anonymous: bool,

    /// Optional Linux network interface for Aya eBPF/XDP zero-copy forwarding ("eth0", "auto", or omit to disable)
    #[arg(long, env = "AETHER_RELAY_XDP_IFACE")]
    xdp_iface: Option<String>,

    /// Optional TCP/TLS-443 passthrough tunnel bind address (e.g. 0.0.0.0:443 or 0.0.0.0:3479)
    #[arg(long, env = "AETHER_RELAY_TCP_TUNNEL_BIND")]
    tcp_tunnel_bind: Option<SocketAddr>,
}

async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => { res?; }
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::setpriority(libc::PRIO_PROCESS, 0, -10);
    }

    let args = Args::parse();
    let cfg = RelayServerConfig {
        http_bind: args.http_bind,
        queue_depth: args.queue_depth,
        tcp_notsent_lowat: args.tcp_notsent_lowat,
        socket_buf_kb: args.socket_buf_kb,
        qad_enabled: !args.no_qad,
        qad_bind: args.qad_bind,
        udp_relay_enabled: !args.no_udp_relay,
        udp_relay_bind: args.udp_relay_bind,
        udp_workers: args.udp_workers,
        udp_sock_buf_mb: args.udp_sock_buf_mb,
        udp_session_mbps: args.udp_session_mbps,
        udp_control_token: args.udp_control_token,
        allow_anonymous_udp_control: args.allow_anonymous,
        xdp_iface: args.xdp_iface,
        tcp_tunnel_bind: args.tcp_tunnel_bind,
    };

    let server = RelayServer::spawn(cfg.clone()).await?;
    tracing::info!(
        "AetherDesk zero-copy passthrough relay listening on http://{} (queue_depth={}, tcp_notsent_lowat={}, socket_buf_kb={})",
        server.local_addr(),
        cfg.queue_depth,
        cfg.tcp_notsent_lowat,
        cfg.socket_buf_kb,
    );
    if let (Some(qad_addr), Some(cert_hash)) = (server.qad_addr(), server.qad_cert_blake3_hex()) {
        tracing::info!(
            "AetherDesk QAD UDP discovery listening on udp://{} (cert_blake3={:.16}..)",
            qad_addr,
            cert_hash,
        );
    }
    if let Some(udp_addr) = server.udp_relay_addr() {
        tracing::info!(
            "AetherDesk ultra-fast UDP relay listening on udp://{} (workers={}, sock_buf={}MiB, cap={}Mbps/session, SipHash-2-4 + anti-replay)",
            udp_addr,
            server.udp_relay_workers(),
            cfg.udp_sock_buf_mb,
            cfg.udp_session_mbps,
        );
    }

    if let Some(tun_addr) = server.tcp_tunnel_addr() {
        tracing::info!(
            "AetherDesk strict-firewall TCP-443 passthrough tunnel listening on tcp://{}",
            tun_addr,
        );
    }

    if let Some((iface, mode)) = server.xdp_status() {
        tracing::info!(
            "AetherDesk XDP kernel data plane active on iface={} (mode={})",
            iface,
            mode,
        );
    }

    wait_for_shutdown_signal().await?;
    tracing::info!("Shutting down aether-relay...");
    server.shutdown().await?;
    Ok(())
}
