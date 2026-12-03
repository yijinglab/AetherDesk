//! Embedded QUIC Address Discovery (QAD) server for `aether-relay`.
//!
//! Speaks `noq` with ALPN `"/iroh-qad/0"` and `send_observed_address_reports(true)` so peers
//! connecting through a self-hosted HTTP relay discover their reflexive public `IP:Port` and can
//! execute NAT hole punching directly instead of falling back to relay-only forwarding.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::Context;
use tokio::sync::{Notify, Semaphore};

/// ALPN negotiated by `iroh` net_report QUIC Address Discovery probes.
pub const ALPN_QUIC_ADDR_DISC: &[u8] = b"/iroh-qad/0";

const MAX_QAD_CONNECTIONS: usize = 2048;

/// Running QUIC Address Discovery (QAD) UDP server paired with [`crate::RelayServer`].
pub struct QadServer {
    local_addr: SocketAddr,
    cert_blake3_hex: String,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl QadServer {
    /// Spawns a QAD UDP endpoint on `bind_addr` with an ephemeral self-signed certificate.
    pub fn spawn(bind_addr: SocketAddr, stats: Arc<crate::RelayStats>) -> anyhow::Result<Self> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .context("failed to generate self-signed QAD certificate")?;
        let cert_der_bytes = certified.cert.der().to_vec();
        let cert_blake3_hex = blake3::hash(&cert_der_bytes).to_hex().to_string();

        let cert_der = rustls::pki_types::CertificateDer::from(cert_der_bytes);
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
        );

        let mut server_crypto = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS versions for QAD")?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .context("failed to load self-signed QAD certificate")?;
        server_crypto.alpn_protocols = vec![ALPN_QUIC_ADDR_DISC.to_vec()];

        let quic_crypto = noq::crypto::rustls::QuicServerConfig::try_from(server_crypto)
            .context("failed to build noq QUIC server crypto config for QAD")?;
        let mut server_config = noq::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let idle_timeout: noq::IdleTimeout = Duration::from_secs(45)
            .try_into()
            .context("invalid QAD idle timeout")?;
        if let Some(transport) = Arc::get_mut(&mut server_config.transport) {
            transport
                .max_concurrent_uni_streams(0_u8.into())
                .max_concurrent_bidi_streams(0_u8.into())
                .max_idle_timeout(Some(idle_timeout))
                .send_observed_address_reports(true);
        }

        let endpoint = noq::Endpoint::server(server_config, bind_addr)
            .with_context(|| format!("failed to bind QAD UDP listener on {bind_addr}"))?;
        let local_addr = endpoint.local_addr()?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let task_shutdown = shutdown.clone();
        let task_notify = shutdown_notify.clone();

        let task = tokio::spawn(async move {
            run_qad_accept_loop(endpoint, stats, task_shutdown, task_notify).await;
        });

        Ok(Self {
            local_addr,
            cert_blake3_hex,
            shutdown,
            shutdown_notify,
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn cert_blake3_hex(&self) -> &str {
        &self.cert_blake3_hex
    }

    pub async fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(handle) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }
    }
}

impl Drop for QadServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

async fn run_qad_accept_loop(
    endpoint: noq::Endpoint,
    stats: Arc<crate::RelayStats>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    let sem = Arc::new(Semaphore::new(MAX_QAD_CONNECTIONS));
    while !shutdown.load(Ordering::Acquire) {
        tokio::select! {
            biased;
            _ = shutdown_notify.notified() => break,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::debug!("QAD connection concurrency limit reached; ignoring incoming");
                    continue;
                };
                let stats = stats.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(conn) = incoming.await {
                        stats.qad_connections.fetch_add(1, Ordering::Relaxed);
                        let _ = conn.closed().await;
                    }
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
}
