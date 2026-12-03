use aether_relay::{RelayServer, RelayServerConfig};
use clap::Parser;
use std::net::SocketAddr;

#[derive(Debug, Parser)]
#[command(
    name = "aether-relay",
    about = "AetherDesk zero-copy stateless encrypted packet passthrough relay"
)]
struct Args {
    /// Socket address to bind the relay HTTP/WebSocket forwarding listener
    #[arg(long, env = "AETHER_RELAY_HTTP_BIND", default_value = "0.0.0.0:3340")]
    http_bind: SocketAddr,

    /// Per-client outbound packet queue depth before tail drop
    #[arg(long, env = "AETHER_RELAY_QUEUE_DEPTH", default_value_t = 512)]
    queue_depth: usize,

    /// Linux TCP_NOTSENT_LOWAT byte ceiling to prevent kernel send-queue bloat (0 = kernel default)
    #[arg(long, env = "AETHER_RELAY_TCP_NOTSENT_LOWAT", default_value_t = 131_072)]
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

    let args = Args::parse();
    let cfg = RelayServerConfig {
        http_bind: args.http_bind,
        queue_depth: args.queue_depth,
        tcp_notsent_lowat: args.tcp_notsent_lowat,
        socket_buf_kb: args.socket_buf_kb,
        qad_enabled: !args.no_qad,
        qad_bind: args.qad_bind,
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

    wait_for_shutdown_signal().await?;
    tracing::info!("Shutting down aether-relay...");
    server.shutdown().await?;
    Ok(())
}
