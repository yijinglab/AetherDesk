use clap::Parser;
use iroh_relay::server::{AccessConfig, Limits, RelayConfig, Server, ServerConfig};
use std::net::SocketAddr;

#[derive(Debug, Parser)]
#[command(
    name = "aether-relay",
    about = "AetherDesk self-hostable zero-knowledge stateless encrypted packet relay"
)]
struct Args {
    /// Socket address to bind the relay HTTP/WebSocket forwarding listener
    #[arg(long, env = "AETHER_RELAY_HTTP_BIND", default_value = "0.0.0.0:3340")]
    http_bind: SocketAddr,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,iroh_relay=info".into()),
        )
        .init();

    let args = Args::parse();

    let config = ServerConfig::<(), ()> {
        relay: Some(RelayConfig {
            http_bind_addr: args.http_bind,
            tls: None,
            limits: Limits::default(),
            key_cache_capacity: Some(4096),
            access: AccessConfig::Everyone,
        }),
        quic: None,
        metrics_addr: None,
    };

    let server = Server::spawn(config).await?;
    tracing::info!(
        "AetherDesk stateless blind relay listening on http://{}",
        server.http_addr().unwrap_or(args.http_bind)
    );

    tokio::signal::ctrl_c().await?;
    tracing::info!("Shutting down aether-relay...");
    server.shutdown().await?;
    Ok(())
}
