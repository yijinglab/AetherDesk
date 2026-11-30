use aether_signal::{build_signal_router, SignalServerState};
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(name = "aether-signal", about = "AetherDesk lightweight zero-trust 9-digit short-code signal server")]
struct Args {
    /// Socket address to bind HTTP API server
    #[arg(long, env = "AETHER_SIGNAL_BIND", default_value = "0.0.0.0:8440")]
    bind: SocketAddr,

    /// Path to persistent redb lease database
    #[arg(long, env = "AETHER_SIGNAL_DB_PATH", default_value = "aether_leases.redb")]
    db_path: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,aether_signal=debug".into()),
        )
        .init();

    let args = Args::parse();
    let state = SignalServerState::open_persistent(&args.db_path)?;
    let app = build_signal_router(state);

    let listener = TcpListener::bind(args.bind).await?;
    tracing::info!("AetherDesk short-code signal server listening on http://{}", args.bind);

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("Shutting down aether-signal...");
        })
        .await?;

    Ok(())
}
