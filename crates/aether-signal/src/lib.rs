use aether_proto::{normalize_short_code, SignedNodeLease};
use anyhow::Context;
use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use dashmap::DashMap;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const LEASES_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("aether_node_leases_v1");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub active_leases: usize,
}

pub struct SignalServerState {
    db: Option<Database>,
    hot_leases: DashMap<String, SignedNodeLease>,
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
            db: Some(db),
            hot_leases,
            max_clock_skew_secs: 180,
        }))
    }

    pub fn new_in_memory() -> Arc<Self> {
        Arc::new(Self {
            db: None,
            hot_leases: DashMap::new(),
            max_clock_skew_secs: 180,
        })
    }

    fn persist_lease(&self, lease: &SignedNodeLease) -> anyhow::Result<()> {
        if let Some(db) = &self.db {
            let encoded = serde_json::to_vec(lease)?;
            let write_txn = db.begin_write()?;
            {
                let mut table = write_txn.open_table(LEASES_TABLE)?;
                table.insert(lease.short_code.as_str(), encoded.as_slice())?;
            }
            write_txn.commit()?;
        }
        Ok(())
    }
}

pub fn build_signal_router(state: Arc<SignalServerState>) -> Router {
    Router::new()
        .route("/healthz", get(health_handler))
        .route("/v1/lease", post(upsert_lease_handler))
        .route("/v1/resolve/{short_code}", get(resolve_lease_handler))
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
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if !lease.verify(now_unix, state.max_clock_skew_secs) {
        return StatusCode::UNAUTHORIZED;
    }

    // Enforce cryptographic ownership: an allocated short code cannot be overwritten by a different keypair.
    if let Some(existing) = state.hot_leases.get(&lease.short_code) {
        if existing.node_id_hex != lease.node_id_hex {
            return StatusCode::CONFLICT;
        }
    }

    if let Err(err) = state.persist_lease(&lease) {
        tracing::error!("failed to persist lease {}: {err:#}", lease.short_code);
        return StatusCode::INTERNAL_SERVER_ERROR;
    }

    state.hot_leases.insert(lease.short_code.clone(), lease);
    StatusCode::OK
}

async fn resolve_lease_handler(
    State(state): State<Arc<SignalServerState>>,
    AxumPath(raw_short_code): AxumPath<String>,
) -> Result<Json<SignedNodeLease>, StatusCode> {
    let Ok(normalized) = normalize_short_code(&raw_short_code) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    state
        .hot_leases
        .get(&normalized)
        .map(|entry| Json(entry.value().clone()))
        .ok_or(StatusCode::NOT_FOUND)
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
            let formatted_server = if custom_server.starts_with("http://")
                || custom_server.starts_with("https://")
            {
                custom_server.trim_end_matches('/').to_string()
            } else {
                format!("https://{}", custom_server.trim_end_matches('/'))
            };
            (code, formatted_server)
        } else {
            (query, self.default_base_url.clone())
        };

        let normalized = normalize_short_code(code_part)?;
        let url = format!("{base_url}/v1/resolve/{normalized}");
        let lease: SignedNodeLease = self
            .http
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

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
            code,
            None,
            vec![],
            now,
        )
        .unwrap();
        assert!(client.register_lease(&hijack_lease).await.is_err());
    }
}
