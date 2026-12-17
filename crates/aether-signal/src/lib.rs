use aether_proto::{normalize_short_code, SignedNodeLease};
use anyhow::Context;
use axum::{
    extract::{DefaultBodyLimit, Path as AxumPath, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use dashmap::{mapref::entry::Entry, DashMap};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LEASES_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("aether_node_leases_v1");
const MAX_SIGNAL_BODY_BYTES: usize = 8 * 1024;
const MAX_RESOLVE_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_LEASE_DIRECT_ADDRS: usize = 16;
const MAX_RELAY_URL_LEN: usize = 256;
const MAX_HOT_LEASES: usize = 100_000;
const LEASE_EVICT_TTL_SECS: u64 = 86_400;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_REQS_PER_MIN: u32 = 60;
const MAX_RATE_LIMIT_KEYS: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub active_leases: usize,
}

pub struct SignalServerState {
    db: Option<Arc<Database>>,
    hot_leases: DashMap<String, SignedNodeLease>,
    rate_limits: DashMap<String, (Instant, u32)>,
    max_clock_skew_secs: u64,
}

impl SignalServerState {
    pub fn open_persistent(db_path: &Path) -> anyhow::Result<Arc<Self>> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let db = Database::create(db_path)
            .with_context(|| format!("failed to open redb database at {}", db_path.display()))?;

        let hot_leases = DashMap::new();
        {
            let write_txn = db.begin_write()?;
            {
                let _ = write_txn.open_table(LEASES_TABLE)?;
            }
            write_txn.commit()?;

            let read_txn = db.begin_read()?;
            let table = read_txn.open_table(LEASES_TABLE)?;
            for entry in table.iter()? {
                let (k, v) = entry?;
                if let Ok(lease) = serde_json::from_slice::<SignedNodeLease>(v.value()) {
                    hot_leases.insert(k.value().to_string(), lease);
                }
            }
        }

        Ok(Arc::new(Self {
            db: Some(Arc::new(db)),
            hot_leases,
            rate_limits: DashMap::new(),
            max_clock_skew_secs: 180,
        }))
    }

    pub fn new_in_memory() -> Arc<Self> {
        Arc::new(Self {
            db: None,
            hot_leases: DashMap::new(),
            rate_limits: DashMap::new(),
            max_clock_skew_secs: 180,
        })
    }

    fn check_rate_limit(&self, key: &str) -> bool {
        let now = Instant::now();
        if self.rate_limits.len() >= MAX_RATE_LIMIT_KEYS && !self.rate_limits.contains_key(key) {
            self.rate_limits
                .retain(|_, (start, _)| now.saturating_duration_since(*start) < RATE_LIMIT_WINDOW);
            if self.rate_limits.len() >= MAX_RATE_LIMIT_KEYS {
                return false;
            }
        }
        let mut entry = self
            .rate_limits
            .entry(key.to_string())
            .or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= RATE_LIMIT_WINDOW {
            *entry = (now, 1);
            true
        } else if entry.1 >= RATE_LIMIT_MAX_REQS_PER_MIN {
            false
        } else {
            entry.1 += 1;
            true
        }
    }

    async fn persist_lease_async(&self, lease: SignedNodeLease) -> anyhow::Result<()> {
        let Some(db) = self.db.as_ref().map(Arc::clone) else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let encoded = serde_json::to_vec(&lease)?;
            let write_txn = db.begin_write()?;
            {
                let mut table = write_txn.open_table(LEASES_TABLE)?;
                table.insert(lease.short_code.as_str(), encoded.as_slice())?;
            }
            write_txn.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow::anyhow!("redb persist task failed: {e}"))?
    }
}

pub fn build_signal_router(state: Arc<SignalServerState>) -> Router {
    Router::new()
        .route("/healthz", get(health_handler))
        .route("/v1/lease", post(upsert_lease_handler))
        .route("/v1/resolve/{short_code}", get(resolve_lease_handler))
        .layer(DefaultBodyLimit::max(MAX_SIGNAL_BODY_BYTES))
        .with_state(state)
}

async fn health_handler(State(state): State<Arc<SignalServerState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        active_leases: state.hot_leases.len(),
    })
}

async fn upsert_lease_handler(
    State(state): State<Arc<SignalServerState>>,
    Json(lease): Json<SignedNodeLease>,
) -> StatusCode {
    if lease.direct_addrs.len() > MAX_LEASE_DIRECT_ADDRS
        || lease
            .home_relay_url
            .as_deref()
            .is_some_and(|u| u.len() > MAX_RELAY_URL_LEN)
    {
        return StatusCode::BAD_REQUEST;
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if !lease.verify(now_unix, state.max_clock_skew_secs) {
        return StatusCode::UNAUTHORIZED;
    }

    if !state.check_rate_limit(&format!("put:{}", lease.short_code)) {
        return StatusCode::TOO_MANY_REQUESTS;
    }

    // Evict expired leases before checking global capacity cap.
    if state.hot_leases.len() >= MAX_HOT_LEASES && !state.hot_leases.contains_key(&lease.short_code) {
        state
            .hot_leases
            .retain(|_, v| now_unix.saturating_sub(v.issued_at_unix) <= LEASE_EVICT_TTL_SECS);
        if state.hot_leases.len() >= MAX_HOT_LEASES {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
    }

    // Atomically enforce cryptographic ownership and monotonic timestamps (no TOCTOU/rollback).
    match state.hot_leases.entry(lease.short_code.clone()) {
        Entry::Occupied(mut existing) => {
            if existing.get().node_id_hex != lease.node_id_hex {
                return StatusCode::CONFLICT;
            }
            if lease.issued_at_unix < existing.get().issued_at_unix {
                return StatusCode::BAD_REQUEST;
            }
            existing.insert(lease.clone());
        }
        Entry::Vacant(vacant) => {
            vacant.insert(lease.clone());
        }
    }

    if let Err(err) = state.persist_lease_async(lease.clone()).await {
        tracing::error!("failed to persist lease {}: {err:#}", lease.short_code);
        return StatusCode::INTERNAL_SERVER_ERROR;
    }

    StatusCode::OK
}

async fn resolve_lease_handler(
    State(state): State<Arc<SignalServerState>>,
    AxumPath(raw_short_code): AxumPath<String>,
) -> Result<Json<SignedNodeLease>, StatusCode> {
    let Ok(normalized) = normalize_short_code(&raw_short_code) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !state.check_rate_limit(&format!("get:{normalized}")) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    state
        .hot_leases
        .get(&normalized)
        .map(|entry| Json(entry.value().clone()))
        .ok_or(StatusCode::NOT_FOUND)
}

fn validate_federated_signal_base_url(raw_server: &str, default_base: &str) -> anyhow::Result<String> {
    let trimmed = raw_server.trim().trim_end_matches('/');
    let formatted = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = reqwest::Url::parse(&formatted)
        .with_context(|| format!("invalid federated signal URL: {raw_server}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("unsupported signal URL scheme: {}", parsed.scheme());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("signal URL must not contain embedded credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("signal URL must not contain query or fragment");
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        anyhow::bail!("federated signal server must be an origin without path");
    }
    let same_as_default = reqwest::Url::parse(default_base).ok().is_some_and(|def| {
        def.scheme() == parsed.scheme()
            && def.host_str() == parsed.host_str()
            && def.port_or_known_default() == parsed.port_or_known_default()
    });
    if !same_as_default {
        match parsed.host() {
            Some(url::Host::Ipv4(ip))
                if ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_multicast() =>
            {
                anyhow::bail!("refused SSRF-sensitive federated signal IPv4 {ip}");
            }
            Some(url::Host::Ipv6(ip))
                if ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || (ip.segments()[0] & 0xffc0) == 0xfe80 =>
            {
                anyhow::bail!("refused SSRF-sensitive federated signal IPv6 {ip}");
            }
            Some(url::Host::Domain(d)) => {
                let low = d.trim_end_matches('.').to_ascii_lowercase();
                if low == "localhost"
                    || low.ends_with(".localhost")
                    || low == "metadata.google.internal"
                {
                    anyhow::bail!("refused SSRF-sensitive federated signal host {d}");
                }
            }
            None => anyhow::bail!("federated signal URL missing host"),
            _ => {}
        }
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Async HTTP client for registering and resolving 9-digit short codes (supports federated `code@server` syntax).
#[derive(Clone)]
pub struct SignalClient {
    default_base_url: String,
    http: reqwest::Client,
}

impl SignalClient {
    pub fn new(default_base_url: impl Into<String>) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let base = default_base_url
            .into()
            .trim_end_matches('/')
            .to_string();
        Ok(Self {
            default_base_url: base,
            http,
        })
    }

    pub async fn register_lease(&self, lease: &SignedNodeLease) -> anyhow::Result<bool> {
        let url = format!("{}/v1/lease", self.default_base_url);
        let resp = self.http.post(&url).json(lease).send().await?;
        if resp.status() == StatusCode::CONFLICT {
            return Ok(false);
        }
        resp.error_for_status()?;
        Ok(true)
    }

    /// Resolves `382-910-447` against the default signal server, or `382-910-447@http://10.0.0.5:8440` against a federated server.
    pub async fn resolve(&self, query: &str) -> anyhow::Result<SignedNodeLease> {
        let (code_part, base_url) = if let Some((code, custom_server)) = query.split_once('@') {
            let safe_base =
                validate_federated_signal_base_url(custom_server, &self.default_base_url)?;
            (code, safe_base)
        } else {
            (query, self.default_base_url.clone())
        };

        let normalized = normalize_short_code(code_part)?;
        let url = format!("{base_url}/v1/resolve/{normalized}");
        let mut resp = self.http.get(&url).send().await?.error_for_status()?;
        let mut body = Vec::with_capacity(512);
        while let Some(chunk) = resp.chunk().await? {
            if body.len().saturating_add(chunk.len()) > MAX_RESOLVE_RESPONSE_BYTES {
                anyhow::bail!(
                    "signal resolve response exceeded {MAX_RESOLVE_RESPONSE_BYTES} byte safety cap"
                );
            }
            body.extend_from_slice(&chunk);
        }
        let lease: SignedNodeLease =
            serde_json::from_slice(&body).context("invalid JSON lease from signal server")?;

        // Verify signature client-side (zero trust in signal server).
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Allow wider window (24h) on read so cached leases remain valid between host heartbeats.
        if !lease.verify(now_unix, 86_400) || lease.short_code != normalized {
            anyhow::bail!("signal server returned lease with invalid cryptographic signature");
        }
        Ok(lease)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::derive_short_code_from_pubkey;
    use ed25519_dalek::SigningKey;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_signal_register_resolve_and_anti_hijack() {
        let state = SignalServerState::new_in_memory();
        let app = build_signal_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = SignalClient::new(format!("http://{addr}")).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let owner_key = SigningKey::from_bytes(&[11u8; 32]);
        let code = derive_short_code_from_pubkey(owner_key.verifying_key().as_bytes(), 0);
        let lease = SignedNodeLease::sign_new(
            &owner_key,
            code.clone(),
            Some("https://relay.aetherdesk.org".into()),
            vec!["127.0.0.1:9000".parse().unwrap()],
            now,
        )
        .unwrap();

        assert!(client.register_lease(&lease).await.unwrap());
        let resolved = client.resolve(&code).await.unwrap();
        assert_eq!(resolved, lease);

        // Another attacker keypair attempting to pre-squat OR overwrite the victim's derived
        // short_code must be rejected by SignedNodeLease::verify (401 Unauthorized) before
        // touching the store.
        let attacker_key = SigningKey::from_bytes(&[99u8; 32]);
        let victim2_key = SigningKey::from_bytes(&[42u8; 32]);
        let victim2_code = derive_short_code_from_pubkey(victim2_key.verifying_key().as_bytes(), 0);
        let presquat_lease = SignedNodeLease::sign_new(
            &attacker_key,
            victim2_code,
            None,
            vec![],
            now,
        )
        .unwrap();
        assert!(client.register_lease(&presquat_lease).await.is_err());

        let hijack_lease = SignedNodeLease::sign_new(
            &attacker_key,
            code.clone(),
            None,
            vec![],
            now,
        )
        .unwrap();
        assert!(client.register_lease(&hijack_lease).await.is_err());

        // Replay rollback: an older timestamp from the SAME legitimate keypair must be rejected!
        let older_lease = SignedNodeLease::sign_new(
            &owner_key,
            code.clone(),
            None,
            vec![],
            now.saturating_sub(10),
        )
        .unwrap();
        assert!(client.register_lease(&older_lease).await.is_err());

        // Oversized direct_addrs (> 16) must be rejected with 400 Bad Request!
        let bloated_addrs: Vec<std::net::SocketAddr> = (1..=20u16)
            .map(|p| std::net::SocketAddr::from(([127, 0, 0, 1], 10000 + p)))
            .collect();
        let bloated_lease = SignedNodeLease::sign_new(
            &owner_key,
            code.clone(),
            None,
            bloated_addrs,
            now + 1,
        )
        .unwrap();
        assert!(client.register_lease(&bloated_lease).await.is_err());

        // Federated SSRF guard rejects cloud metadata / loopback targets on `@server` queries.
        assert!(
            validate_federated_signal_base_url("http://169.254.169.254", "https://signal.example.com")
                .is_err()
        );
        assert!(
            validate_federated_signal_base_url("http://127.0.0.1:8440", "https://signal.example.com")
                .is_err()
        );
        assert!(
            validate_federated_signal_base_url("https://user:pass@evil.example.com", "https://signal.example.com")
                .is_err()
        );
    }
}
